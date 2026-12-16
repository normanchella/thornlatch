"""Find the MCP config files on this machine.

Claude Desktop, Claude Code, Codex and Hermes paths were checked on a real Mac.
The rest follow each vendor's documented location and have not been tested here.
"""

from __future__ import annotations

from pathlib import Path

HOME_RELATIVE = [
    "Library/Application Support/Claude/claude_desktop_config.json",  # Claude Desktop (macOS)
    ".claude.json",  # Claude Code
    ".codex/config.toml",  # Codex
    ".hermes/config.yaml",  # Hermes
    ".cursor/mcp.json",  # Cursor
    ".codeium/windsurf/mcp_config.json",  # Windsurf
    ".gemini/settings.json",  # Gemini CLI
    "Library/Application Support/Code/User/mcp.json",  # VS Code (user)
]
PROJECT_RELATIVE = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"]


def find_configs(home: Path | None = None, cwd: Path | None = None) -> list[Path]:
    home = home or Path.home()
    cwd = cwd or Path.cwd()
    found = [home / rel for rel in HOME_RELATIVE]
    found += sorted((home / ".hermes" / "profiles").glob("*/config.yaml"))
    found += [cwd / rel for rel in PROJECT_RELATIVE]
    seen: set[Path] = set()
    result = []
    for path in found:
        if path.is_file() and path.resolve() not in seen:
            seen.add(path.resolve())
            result.append(path)
    return result
