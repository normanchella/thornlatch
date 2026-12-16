# Thornlatch

A read-only audit of your AI agent's MCP server configuration, in plain language.

An agent's MCP config decides what code it runs and what it can reach: your files, your tokens, other people's servers. Thornlatch reads that config, flags the risky patterns, and tells you for each one why it matters and what to change. It never starts a server, never changes a file, never touches the network, and never prints a secret.

```
$ thornlatch scan examples/risky-claude.json --brief
  filesystem  (local)
    HIGH   TL004  A folder argument covers far more than it needs: ~
    MEDIUM TL002  '@modelcontextprotocol/server-filesystem' is run without a fixed version: no version is given.
  github  (local)
    HIGH   TL001  A credential is written into the config file in plain text.
  installer  (local)
    HIGH   TL003  The start-up command downloads a script and runs it straight away.
  team-notes  (remote)
    HIGH   TL005  This remote server is reached without encryption.
    HIGH   TL006  A credential is written into the server's web address.
  ...
Findings: 5 high, 2 medium, 1 low.
```

![Thornlatch scanning a synthetic risky config](docs/demo/demo.gif)

*A real recording on the synthetic files in `examples/`. Only the typing is staged (`docs/demo/record_demo.py` re-records it).*

## Why I built it

The more we move towards a form of work that requires us to connect to MCPs, the greater the risk of security breaches and/or threats that come from agent configurations, as well as from our own actions. So this is a way for me to take a look at these configurations, like server entries, and have them reported to me if there is a potential risk in there.

I thought an atomic tool like this would help with some of the fine-tuning security layers that should exist for anyone who is using a device for agentic purposes. This is especially true and useful as we venture into the unknown of a hybrid human operator and agentic relationship for work in modern society. One of the first things we should talk about is safety, which is why I created this tool.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| TL001 | high | A secret written into `env`, `headers` or an argument, instead of a `${VAR}` reference |
| TL002 | medium | A package or container image run without a fixed version (`npx pkg`, `@latest`, `uvx tool`, `image:latest`) |
| TL003 | high | A start-up command that pipes a download into a shell (`curl … \| sh`) |
| TL004 | high | A folder argument that is the whole disk, your home folder, or `/Users` |
| TL005 | high | A remote server reached over plain `http://` |
| TL006 | high | A credential inside the server's web address (query string or `user:pass@`) |
| TL007 | low | A remote server with no sign-in at all |
| TL008 | medium | A server started through a shell command string (`bash -c "…"`) |
| TL009 | medium | A program that lives in `/tmp`, Downloads, Desktop or an external drive |
| TL010 | low | Hermes: `sampling` / `elicitation` left on (Hermes enables both by default) |
| TL011 | low | Hermes: no `tools.include` allow-list, so every tool the server offers is available |

`thornlatch rules` prints the same list. A secret written as `${TOKEN}` or `Bearer ${TOKEN}` counts as safe, since the value lives elsewhere. A disabled server is skipped, except for secrets, which are still readable on disk.

## Install and use

```bash
git clone <this repo> && cd thornlatch
python3 -m venv .venv && .venv/bin/pip install -e .

thornlatch scan                          # finds the usual config files on this machine
thornlatch scan path/to/config.json      # or name the files
thornlatch scan --brief                  # one line per finding
thornlatch scan --server github          # one server, in full
thornlatch scan --json                   # machine-readable
thornlatch scan --fail-on medium         # exit 1 on medium or worse (default: high), for CI
```

Exit codes: `0` nothing at or above the threshold, `1` findings, `2` a file could not be read.

## Supported configs

| Format | Used by | How far it has been tested |
| --- | --- | --- |
| JSON `mcpServers` | Claude Desktop, Claude Code (including per-project servers), Cursor, Windsurf, Gemini CLI | Synthetic files only. Real Claude Desktop and Claude Code files were read on a real Mac but held no MCP servers. The layout follows the vendors' docs. |
| JSON `servers` | VS Code | Synthetic files only |
| TOML `[mcp_servers.*]` | Codex | A real Codex config, plus synthetic files |
| YAML `mcp_servers:` | Hermes | A real Hermes config, plus synthetic files. The Hermes-only rules use key names read from Hermes's source. |

If a format changes or yours is missing, the parser is one short file (`parsers.py`).

## How it differs from other tools

Tools in this area exist, for example [`apisec-inc/mcp-audit`](https://github.com/apisec-inc/mcp-audit), which by its description focuses on inventory and compliance reporting. I have not used it, so this is not a comparison of quality. What Thornlatch aims for instead:

- **Every finding explains itself:** what is wrong, why it matters, and the exact change to make.
- **Small enough to read in an afternoon,** under 900 lines of Python with one dependency (PyYAML).
- **Knows Hermes's own settings,** checked against its source and not guessed.

## How it works

```
config file ──► parsers.py ──► Server (one normalised shape) ──► rules.py ──► Finding ──► report.py
 json/toml/yaml                                                    11 rules      (already masked)
```

Design choices worth knowing:

- **Secrets are masked where findings are written,** not in a final filter. A finding only ever holds a 3-character hint and a length, so no later step can leak one. A test plants four secrets in a config and checks that no part of any of them appears in text or JSON output.
- **Read-only by construction.** It opens the files you point it at and nothing else. A test checks the file's bytes and modification time are unchanged after a scan.
- **No findings is not "safe".** The report says so. These are heuristics over a config file.
- **Adding a rule** is one function with a `@rule` decorator.

## What it does not do

- It reads **configuration, not code.** It cannot tell whether a server's code is malicious, and it never connects to a server, so it cannot see what tools a server really exposes.
- It cannot detect a server that **changes its tool descriptions later.** Pinning versions and using allow-lists reduces that risk, and Thornlatch flags when you have not.
- Rules are **heuristics.** Expect some noise (a public docs server will always get the TL007 note) and some misses.
- The **Hermes rules follow the config keys in the current Hermes source.** If Hermes renames them, those two rules need updating.

## Tests

```bash
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

Unit tests cover secret detection, the parsers (including malformed files), every rule's positive and negative cases, the no-leak guarantee, and the CLI's exit codes. I also checked that the tests bite by deliberately breaking the masking, the reference handling and the home-folder rule, and confirming each break fails a test. All the secrets in the tests and examples are fake, and token-shaped strings are assembled at runtime.

## Roadmap

- A suppression file for findings you have reviewed and accepted
- SARIF output for code-scanning dashboards
- More rules: servers that inherit your whole environment, container mounts of sensitive folders
- Optional diff against a saved baseline, to notice when a config changes

## Licence

MIT. See [LICENSE](LICENSE).

*Built with AI help: Norm set the direction and made the decisions, and the code was written by his AI agent, Hermes.*
