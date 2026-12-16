"""The shapes everything else passes around."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

SEVERITIES = ("high", "medium", "low", "info")  # most to least serious


@dataclass
class Server:
    """One MCP server entry, normalised from whichever config format it came from."""

    name: str
    source: Path
    fmt: str  # "json" | "toml" | "hermes"
    command: str | None = None
    args: list[str] = field(default_factory=list)
    url: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    enabled: bool = True
    options: dict = field(default_factory=dict)  # format-specific extras (Hermes: sampling, tools, trust, auth)

    @property
    def transport(self) -> str:
        return "remote" if self.url else "local"


@dataclass
class Finding:
    rule: str
    severity: str
    server: str
    title: str  # one plain sentence: what is wrong
    why: str  # why it matters
    fix: str  # what to do
    evidence: str = ""  # already redacted; never contains a secret


@dataclass
class Context:
    """Things rules need to know about the machine they are judging for."""

    home: Path = field(default_factory=Path.home)
