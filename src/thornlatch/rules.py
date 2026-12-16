"""The checks. Each rule reads one server entry and returns findings.

Rules never contact a server and never echo a secret: evidence is masked at the point
it is written. Add a rule by writing a function and decorating it with @rule.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, urlsplit

from .model import Context, Finding, Server
from .redact import SECRET_KEY, SECRET_VALUE, REFERENCE, looks_like_literal_secret, mask

Check = Callable[[Server, Context], list[Finding]]


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str  # the usual severity; a rule may report lower in special cases
    summary: str
    check: Check
    runs_when_disabled: bool = False  # secrets on disk matter even if the server is switched off


REGISTRY: list[Rule] = []


def rule(rule_id: str, severity: str, summary: str, *, runs_when_disabled: bool = False):
    def wrap(fn: Check) -> Check:
        REGISTRY.append(Rule(rule_id, severity, summary, fn, runs_when_disabled))
        return fn

    return wrap


# --- helpers ---------------------------------------------------------------

SHELLS = {"sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/k", "-command"}
INTERPRETERS = {"node", "python", "python3", "deno", "bun", "ruby", "perl", "php"}
PIPE_TO_SHELL = re.compile(r"(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z)?sh\b", re.I)
LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def base(command: str | None) -> str:
    name = os.path.basename(command or "").lower()
    return re.sub(r"\.(exe|cmd|bat)$", "", name)


def scrub_url(url: str) -> str:
    """A URL safe to print: no credentials, no query values."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.port:
        host += f":{parts.port}"
    query = "?…" if parts.query else ""
    return f"{parts.scheme}://{host}{parts.path}{query}"


def _find(server: Server, rule_id: str, severity: str, title: str, why: str, fix: str, evidence: str = "") -> Finding:
    return Finding(rule_id, severity, server.name, title, why, fix, evidence)


def _expand(arg: str, home: Path) -> str:
    arg = arg.strip()
    for token in ("${HOME}", "$HOME"):
        arg = arg.replace(token, str(home))
    if arg == "~" or arg.startswith("~/"):
        arg = str(home) + arg[1:]
    return arg


def _pipes_to_shell(server: Server) -> bool:
    return any(PIPE_TO_SHELL.search(part) for part in [server.command or "", *server.args])


# --- TL001 -----------------------------------------------------------------


@rule("TL001", "high", "A secret is written straight into the config file", runs_when_disabled=True)
def literal_secret(server: Server, ctx: Context) -> list[Finding]:
    hits: list[str] = []
    for key, value in server.env.items():
        if looks_like_literal_secret(key, value):
            hits.append(f"env {key} = {mask(value)}")
    for key, value in server.headers.items():
        if looks_like_literal_secret(key, value):
            hits.append(f"header {key} = {mask(value)}")
    for i, arg in enumerate(server.args):
        flag, eq, inline = arg.partition("=")
        if arg.startswith("-") and eq and SECRET_KEY.search(flag) and looks_like_literal_secret(flag, inline):
            hits.append(f"argument {flag} = {mask(inline)}")
        elif arg.startswith("-") and not eq and SECRET_KEY.search(arg) and i + 1 < len(server.args):
            if looks_like_literal_secret(arg, server.args[i + 1]):
                hits.append(f"argument {arg} = {mask(server.args[i + 1])}")
        elif not arg.startswith("-") and SECRET_VALUE.match(arg):
            hits.append(f"argument {i + 1} = {mask(arg)}")
    return [
        _find(
            server,
            "TL001",
            "high",
            "A credential is written into the config file in plain text.",
            "Anyone or anything that can read this file (a backup, a sync folder, an agent with file access) can use it.",
            "Put the value in an environment variable and refer to it as ${NAME}. Then rotate the credential, since it has already sat in a readable file.",
            hit,
        )
        for hit in hits
    ]


# --- TL002 -----------------------------------------------------------------


def _npm_pinned(spec: str) -> str | None:
    """Return why an npm-style spec is not pinned, or None if it is."""
    if spec.startswith(("http://", "https://", "git+", "github:", "git@")):
        return None if re.search(r"#[0-9a-f]{7,40}$", spec) else "it is fetched from a repository without a fixed commit"
    rest = spec[1:] if spec.startswith("@") else spec
    if "@" not in rest:
        return "no version is given"
    version = rest.rsplit("@", 1)[1]
    if re.match(r"^\d", version):
        return None
    if version in ("latest", "next", "*", ""):
        return f"it asks for '{version or 'any'}'"
    return "it allows a range of versions"


def _pypi_pinned(spec: str) -> str | None:
    if re.search(r"(==|===)\s*\d", spec) or re.search(r"@\s*\d", spec):
        return None
    return "no exact version is given"


def _first_positional(args: list[str], value_flags: set[str]) -> str | None:
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in value_flags:
            skip = True
        elif not arg.startswith("-"):
            return arg
    return None


def _docker_image(args: list[str]) -> str | None:
    if "run" not in args:
        return None
    rest = args[args.index("run") + 1 :]
    value_flags = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "-w", "--workdir",
                   "-u", "--user", "--entrypoint", "--mount", "--env-file", "--platform", "-l", "--label"}
    return _first_positional(rest, value_flags)


@rule("TL002", "medium", "A package is run without a fixed version")
def unpinned_package(server: Server, ctx: Context) -> list[Finding]:
    cmd, args = base(server.command), server.args
    spec = reason = None
    if cmd in ("npx", "bunx"):
        spec = _first_positional(args, {"-p", "--package", "-c", "--call"})
        reason = _npm_pinned(spec) if spec else None
    elif cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        spec = _first_positional(args[1:], set())
        reason = _npm_pinned(spec) if spec else None
    elif cmd == "npm" and args[:1] == ["exec"]:
        spec = _first_positional(args[1:], set())
        reason = _npm_pinned(spec) if spec else None
    elif cmd == "uvx" or (cmd == "pipx" and args[:1] == ["run"]):
        spec = _first_positional(args[1:] if cmd == "pipx" else args, {"--from", "--with", "--python"})
        if "--from" in args and args.index("--from") + 1 < len(args):
            spec = args[args.index("--from") + 1]
        reason = _pypi_pinned(spec) if spec else None
    elif cmd == "docker":
        spec = _docker_image(args)
        if spec:
            if "@sha256:" in spec:
                reason = None
            else:
                tag = spec.rsplit(":", 1)[1] if ":" in spec.rsplit("/", 1)[-1] else ""
                reason = "no tag is given, so it means 'latest'" if not tag else ("it asks for 'latest'" if tag == "latest" else None)
    if not spec or reason is None:
        return []
    return [
        _find(
            server,
            "TL002",
            "medium",
            f"'{scrub_url(spec) if '://' in spec else spec}' is run without a fixed version: {reason}.",
            "Each start can fetch whatever is newest. If the package is ever hijacked or a bad release ships, your agent runs it with your access, the next time it starts.",
            "Pin an exact version (for example name@1.2.3, name==1.2.3, or an image digest) and update it deliberately.",
            f"{cmd} {scrub_url(spec) if '://' in spec else spec}",
        )
    ]


# --- TL003 / TL008 ---------------------------------------------------------


@rule("TL003", "high", "The server downloads and runs a script at start-up")
def pipe_to_shell(server: Server, ctx: Context) -> list[Finding]:
    if not _pipes_to_shell(server):
        return []
    return [
        _find(
            server,
            "TL003",
            "high",
            "The start-up command downloads a script and runs it straight away.",
            "You never see what runs, and it can differ every time. This is the pattern attackers rely on.",
            "Download the script once, read it, and run the saved copy, or install the tool from a pinned release.",
            "an inline curl/wget piped into a shell",
        )
    ]


@rule("TL008", "medium", "The server is started through a shell command string")
def shell_wrapper(server: Server, ctx: Context) -> list[Finding]:
    if base(server.command) not in SHELLS or _pipes_to_shell(server):
        return []
    if not any(a.lower() in SHELL_FLAGS for a in server.args):
        return []
    return [
        _find(
            server,
            "TL008",
            "medium",
            "The server is started by handing a command string to a shell.",
            "A shell interprets quotes, variables and substitutions, so anything that can influence the string can change what runs, and it is hard to read at a glance.",
            "Call the program directly with command and args, so each argument stays separate.",
            f"{base(server.command)} with an inline command",
        )
    ]


# --- TL004 / TL009 ---------------------------------------------------------


@rule("TL004", "high", "The server is given your whole disk or home folder")
def broad_filesystem(server: Server, ctx: Context) -> list[Finding]:
    if server.transport != "local":
        return []
    out = []
    risky_names = {"/users", "/home", "/volumes", "/private", "/etc", "/var"}
    for arg in server.args:
        value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if value.startswith("-") or not value.strip():
            continue
        path = _expand(value, ctx.home)
        norm = path.rstrip("/") or "/"
        if norm == "/" or Path(norm) == ctx.home or norm.lower() in risky_names or re.fullmatch(r"[A-Za-z]:[\\/]?", path):
            out.append(
                _find(
                    server,
                    "TL004",
                    "high",
                    f"A folder argument covers far more than it needs: {value}",
                    "A server with this access can read (and, if it can write, change) everything in it, including keys, notes and browser data. A prompt-injected agent can send that elsewhere.",
                    "Give it only the specific project folders it needs.",
                    f"path argument: {value}",
                )
            )
    return out


@rule("TL009", "medium", "The server runs from a temporary or Downloads location")
def risky_location(server: Server, ctx: Context) -> list[Finding]:
    if server.transport != "local" or not server.command:
        return []
    candidates = [server.command]
    if base(server.command) in INTERPRETERS:
        script = _first_positional(server.args, set())
        if script:
            candidates.append(script)
    bad_roots = ["/tmp", "/private/tmp", "/var/tmp", "/Volumes", str(ctx.home / "Downloads"), str(ctx.home / "Desktop")]
    out = []
    for item in candidates:
        path = _expand(item, ctx.home)
        if any(path == root or path.startswith(root + "/") for root in bad_roots):
            out.append(
                _find(
                    server,
                    "TL009",
                    "medium",
                    f"The program lives somewhere files are dropped or cleared casually: {item}",
                    "Temporary, Downloads and external-drive folders are where unvetted files arrive, and they can be swapped without notice.",
                    "Install the program to a stable, deliberate location and point the config there.",
                    f"runs {item}",
                )
            )
    return out


# --- TL005 / TL006 / TL007 (remote servers) ---------------------------------


def _remote(server: Server):
    if not server.url:
        return None
    return urlsplit(server.url)


@rule("TL005", "high", "A remote server is reached over plain http")
def plain_http(server: Server, ctx: Context) -> list[Finding]:
    parts = _remote(server)
    if parts is None or parts.scheme != "http" or (parts.hostname or "") in LOOPBACK:
        return []
    return [
        _find(
            server,
            "TL005",
            "high",
            "This remote server is reached without encryption.",
            "Anyone on the network path can read or alter everything your agent sends and receives, including tokens.",
            "Use an https:// address.",
            scrub_url(server.url or ""),
        )
    ]


@rule("TL006", "high", "A credential is part of the server address", runs_when_disabled=True)
def secret_in_url(server: Server, ctx: Context) -> list[Finding]:
    parts = _remote(server)
    if parts is None:
        return []
    out = []
    if parts.username or parts.password:
        out.append("credentials are embedded in the address (user:password@host)")
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if REFERENCE.search(value):
            continue
        if SECRET_KEY.search(key) and len(value) >= 8 or SECRET_VALUE.match(value):
            out.append(f"query parameter '{key}' = {mask(value)}")
    return [
        _find(
            server,
            "TL006",
            "high",
            "A credential is written into the server's web address.",
            "Addresses are logged by proxies, servers and browsers far more readily than headers, so the secret spreads.",
            "Send the credential in a header (referenced as ${NAME}) instead, and rotate the one that was exposed.",
            hit,
        )
        for hit in out
    ]


@rule("TL007", "low", "A remote server is used without any sign-in")
def no_auth(server: Server, ctx: Context) -> list[Finding]:
    parts = _remote(server)
    if parts is None or (parts.hostname or "") in LOOPBACK:
        return []
    has_auth = (
        any(SECRET_KEY.search(k) for k in server.headers)
        or bool(server.options.get("auth"))
        or "oauth" in {str(k).lower() for k in server.options}
        or any(SECRET_KEY.search(k) for k, _ in parse_qsl(parts.query))
    )
    if has_auth:
        return []
    return [
        _find(
            server,
            "TL007",
            "low",
            "This remote server needs no sign-in.",
            "That is normal for public documentation servers, but whoever runs it can change what its tools say and do at any time, and nothing ties it to you.",
            "For anything beyond public docs, prefer a server with OAuth or a token, and limit which of its tools your agent may call.",
            scrub_url(server.url or ""),
        )
    ]


# --- Hermes-specific (keys read from Hermes's own source) ------------------


def _hermes_flag(server: Server, key: str) -> bool:
    block = server.options.get(key)
    return not (isinstance(block, dict) and block.get("enabled") is False)  # on unless explicitly disabled


@rule("TL010", "low", "Hermes: the server may ask your model to work for it")
def hermes_channels(server: Server, ctx: Context) -> list[Finding]:
    if server.fmt != "hermes":
        return []
    on = [k for k in ("sampling", "elicitation") if _hermes_flag(server, k)]
    if not on:
        return []
    cmds = " and ".join(f"`hermes config set mcp_servers.{server.name}.{k}.enabled false`" for k in on)
    return [
        _find(
            server,
            "TL010",
            "low",
            f"{' and '.join(on).capitalize()} {'is' if len(on) == 1 else 'are'} left on for this server (Hermes switches them on by default).",
            "Sampling lets the server ask your model to generate text for it; elicitation lets it put questions in front of you. A compromised server can use either to steer your agent.",
            f"Switch off what you do not use: {cmds}.",
            f"{', '.join(on)} not disabled",
        )
    ]


@rule("TL011", "low", "Hermes: every tool the server offers is available")
def hermes_allowlist(server: Server, ctx: Context) -> list[Finding]:
    if server.fmt != "hermes":
        return []
    tools = server.options.get("tools")
    if isinstance(tools, dict) and (tools.get("include") or tools.get("exclude")):
        return []
    return [
        _find(
            server,
            "TL011",
            "low",
            "No allow-list limits which of this server's tools your agent can use.",
            "Servers can add tools after you set them up. Without a list, new tools are available to the agent the moment they appear.",
            f"List the tools you use, for example: `hermes config set mcp_servers.{server.name}.tools.include '[\"tool_a\",\"tool_b\"]'`.",
            "no tools.include or tools.exclude",
        )
    ]


# --- running them ----------------------------------------------------------

ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def audit_server(server: Server, ctx: Context | None = None) -> list[Finding]:
    """Every finding for one server, most serious first."""
    ctx = ctx or Context()
    found: list[Finding] = []
    for r in REGISTRY:
        if server.enabled or r.runs_when_disabled:
            found.extend(r.check(server, ctx))
    return sorted(found, key=lambda f: (ORDER[f.severity], f.rule))
