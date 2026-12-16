"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .discover import find_configs
from .model import SEVERITIES, Context
from .parsers import ConfigError, load_servers
from .report import FileResult, ServerResult, counts, render_json, render_text
from .rules import REGISTRY, audit_server


def audit_files(paths: list[Path], ctx: Context | None = None) -> list[FileResult]:
    ctx = ctx or Context()
    results = []
    for path in paths:
        try:
            servers = load_servers(path)
        except ConfigError as exc:
            results.append(FileResult(path, [], error=str(exc)))
            continue
        results.append(FileResult(path, [ServerResult(s, audit_server(s, ctx)) for s in servers]))
    return results


def cmd_scan(args) -> int:
    paths = [Path(p).expanduser() for p in args.paths] or find_configs()
    if not paths:
        print("No MCP config files found. Pass one explicitly: thornlatch scan path/to/config")
        return 0
    results = audit_files(paths)
    if args.server:
        for fr in results:
            fr.servers = [sr for sr in fr.servers if sr.server.name == args.server]
        results = [fr for fr in results if fr.servers or fr.error]
        if not results:
            print(f"No server named {args.server!r} in those files.")
            return 2
    print(render_json(results) if args.json else render_text(results, brief=args.brief))
    if any(fr.error for fr in results):
        return 2
    if args.fail_on == "none":
        return 0
    tally = counts(results)
    limit = SEVERITIES.index(args.fail_on)
    return 1 if any(tally[s] for s in SEVERITIES[: limit + 1]) else 0


def cmd_rules(_args) -> int:
    for r in REGISTRY:
        print(f"{r.id}  {r.severity:<7} {r.summary}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="thornlatch",
        description="A read-only audit of your AI agent's MCP server configuration, in plain language.",
    )
    p.add_argument("--version", action="version", version=f"thornlatch {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="audit config files (finds the usual ones if none are given)")
    s.add_argument("paths", nargs="*", help="config files to audit")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--brief", action="store_true", help="one line per finding, without the explanations")
    s.add_argument("--server", metavar="NAME", help="only report on the server with this name")
    s.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "none"],
        default="high",
        help="exit 1 if a finding at this level or above exists (default: high)",
    )
    s.set_defaults(fn=cmd_scan)

    sub.add_parser("rules", help="list every check").set_defaults(fn=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
