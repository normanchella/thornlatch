"""Read MCP server entries out of the config formats agents use.

Supported:
  JSON  {"mcpServers": {...}} (Claude Desktop, Claude Code, Cursor, Windsurf, Gemini) and {"servers": {...}} (VS Code)
  TOML  [mcp_servers.<name>] (Codex)
  YAML  mcp_servers: (Hermes)
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import yaml

from .model import Server


class ConfigError(Exception):
    """The file could not be read or parsed. The message is safe to show."""


def _load_raw(path: Path) -> tuple[dict, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read ({exc.strerror or exc})") from exc
    suffix = path.suffix.lower()
    try:
        if suffix == ".toml":
            return tomllib.loads(text), "toml"
        if suffix in (".yaml", ".yml"):
            return yaml.safe_load(text) or {}, "hermes"
        return json.loads(text), "json"
    except (json.JSONDecodeError, tomllib.TOMLDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path}: not valid {suffix.lstrip('.') or 'json'} ({type(exc).__name__})") from exc


def _str_map(value) -> dict[str, str]:
    return {str(k): str(v) for k, v in value.items()} if isinstance(value, dict) else {}


def _entry(name: str, raw: dict, path: Path, fmt: str) -> Server:
    command = raw.get("command")
    args = raw.get("args") or []
    if isinstance(command, list):  # some tools write the whole argv as one list
        command, args = (str(command[0]) if command else None), [str(a) for a in command[1:]] + list(args)
    url = raw.get("url") or raw.get("serverUrl") or raw.get("httpUrl")
    enabled = raw.get("enabled", True) is not False and raw.get("disabled", False) is not True
    known = {"command", "args", "url", "serverUrl", "httpUrl", "env", "headers", "enabled", "disabled"}
    return Server(
        name=str(name),
        source=path,
        fmt=fmt,
        command=str(command) if command else None,
        args=[str(a) for a in args] if isinstance(args, list) else [],
        url=str(url) if url else None,
        env=_str_map(raw.get("env")),
        headers=_str_map(raw.get("headers")),
        enabled=enabled,
        options={k: v for k, v in raw.items() if k not in known},
    )


def load_servers(path: Path) -> list[Server]:
    """Return every MCP server defined in one config file (an empty list if it defines none)."""
    data, fmt = _load_raw(path)
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a table of settings at the top level")
    servers: list[Server] = []

    def collect(block, label: str = "") -> None:
        if isinstance(block, dict):
            for name, raw in block.items():
                if isinstance(raw, dict):
                    servers.append(_entry(f"{name}{label}", raw, path, fmt))

    if fmt == "json":
        collect(data.get("mcpServers"))
        collect(data.get("servers"))
        # Claude Code keeps per-project servers inside ~/.claude.json
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project, body in projects.items():
                if isinstance(body, dict):
                    collect(body.get("mcpServers"), f" (project {Path(project).name})")
    else:
        collect(data.get("mcp_servers"))
    return servers
