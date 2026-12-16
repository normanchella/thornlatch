"""Turn findings into text or JSON. Everything printed here has already been masked."""

from __future__ import annotations

import json
import textwrap
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__
from .model import SEVERITIES, Finding, Server

LABEL = {"high": "HIGH  ", "medium": "MEDIUM", "low": "LOW   ", "info": "INFO  "}


@dataclass
class ServerResult:
    server: Server
    findings: list[Finding]


@dataclass
class FileResult:
    path: Path
    servers: list[ServerResult]
    error: str = ""


def tilde(path: Path, home: Path | None = None) -> str:
    home = home or Path.home()
    try:
        return "~/" + str(path.relative_to(home))
    except ValueError:
        return str(path)


def counts(results: list[FileResult]) -> dict[str, int]:
    tally = {s: 0 for s in SEVERITIES}
    for fr in results:
        for sr in fr.servers:
            for f in sr.findings:
                tally[f.severity] += 1
    return tally


def _wrap(text: str, indent: str, width: int = 96) -> str:
    return textwrap.fill(text, width=width, initial_indent=indent, subsequent_indent=indent)


def render_text(results: list[FileResult], home: Path | None = None, brief: bool = False) -> str:
    lines: list[str] = []
    total_servers = sum(len(fr.servers) for fr in results)
    lines.append(f"Thornlatch {__version__}: {total_servers} MCP server(s) in {len(results)} file(s). Read-only: nothing was started or changed.")
    for fr in results:
        lines.append("")
        lines.append(tilde(fr.path, home))
        if fr.error:
            lines.append(f"  ! could not be read: {fr.error}")
            continue
        if not fr.servers:
            lines.append("  no MCP servers defined here")
            continue
        for sr in fr.servers:
            s = sr.server
            state = "" if s.enabled else ", disabled"
            lines.append(f"  {s.name}  ({s.transport}{state})")
            if not sr.findings:
                lines.append("    ✓ nothing to flag")
                continue
            for f in sr.findings:
                lines.append(f"    {LABEL[f.severity]} {f.rule}  {f.title}")
                if brief:
                    continue
                lines.append(_wrap(f.why, "              "))
                lines.append(_wrap(f"Fix: {f.fix}", "              "))
                if f.evidence:
                    lines.append(f"              Seen: {f.evidence}")
    tally = counts(results)
    lines.append("")
    if not any(tally.values()):
        lines.append("No findings. That means these rules found nothing; it is not a guarantee a server is safe.")
    else:
        parts = [f"{tally[s]} {s}" for s in SEVERITIES if tally[s]]
        lines.append("Findings: " + ", ".join(parts) + ".")
    return "\n".join(lines)


def render_json(results: list[FileResult], home: Path | None = None) -> str:
    doc = {
        "thornlatch": __version__,
        "files": [
            {
                "path": tilde(fr.path, home),
                "error": fr.error or None,
                "servers": [
                    {
                        "name": sr.server.name,
                        "transport": sr.server.transport,
                        "enabled": sr.server.enabled,
                        "findings": [asdict(f) for f in sr.findings],
                    }
                    for sr in fr.servers
                ],
            }
            for fr in results
        ],
        "summary": counts(results),
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)
