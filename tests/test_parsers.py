import json

import pytest

from thornlatch.discover import find_configs
from thornlatch.parsers import ConfigError, load_servers


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return p


def test_claude_style_json(tmp_path):
    p = write(tmp_path, "c.json", json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["-y", "x@1"], "env": {"K": "v"}}}}))
    (s,) = load_servers(p)
    assert (s.name, s.command, s.args, s.env, s.transport, s.fmt) == ("a", "npx", ["-y", "x@1"], {"K": "v"}, "local", "json")


def test_vscode_style_json_uses_servers_key(tmp_path):
    p = write(tmp_path, "mcp.json", json.dumps({"servers": {"r": {"url": "https://x.test/mcp"}}}))
    (s,) = load_servers(p)
    assert s.transport == "remote" and s.url == "https://x.test/mcp"


def test_claude_code_project_servers_are_found_and_labelled(tmp_path):
    doc = {"mcpServers": {"top": {"command": "a"}}, "projects": {"/work/site": {"mcpServers": {"p": {"command": "b"}}}}}
    names = [s.name for s in load_servers(write(tmp_path, ".claude.json", json.dumps(doc)))]
    assert names == ["top", "p (project site)"]


def test_codex_toml(tmp_path):
    p = write(tmp_path, "config.toml", '[mcp_servers.repl]\ncommand = "node"\nargs = ["a.js"]\n[mcp_servers.repl.env]\nA = "1"\n')
    (s,) = load_servers(p)
    assert (s.name, s.command, s.args, s.env, s.fmt) == ("repl", "node", ["a.js"], {"A": "1"}, "toml")


def test_hermes_yaml_keeps_its_extra_options(tmp_path):
    p = write(tmp_path, "config.yaml", "mcp_servers:\n  d:\n    url: https://x.test/mcp\n    enabled: false\n    sampling:\n      enabled: false\n")
    (s,) = load_servers(p)
    assert s.fmt == "hermes" and not s.enabled and s.options["sampling"] == {"enabled": False}


def test_disabled_flag_variants(tmp_path):
    p = write(tmp_path, "c.json", json.dumps({"mcpServers": {"a": {"command": "x", "disabled": True}, "b": {"command": "y", "enabled": False}}}))
    assert [s.enabled for s in load_servers(p)] == [False, False]


def test_command_given_as_a_list_is_split(tmp_path):
    p = write(tmp_path, "c.json", json.dumps({"mcpServers": {"a": {"command": ["npx", "-y", "pkg"]}}}))
    (s,) = load_servers(p)
    assert s.command == "npx" and s.args == ["-y", "pkg"]


def test_a_file_with_no_servers_is_fine(tmp_path):
    assert load_servers(write(tmp_path, "c.json", "{}")) == []
    assert load_servers(write(tmp_path, "c.yaml", "model: x\n")) == []


@pytest.mark.parametrize("name,text", [("bad.json", "{nope"), ("bad.toml", "= ="), ("bad.yaml", "a: [unclosed")])
def test_unparseable_files_give_a_clear_error_not_a_crash(tmp_path, name, text):
    with pytest.raises(ConfigError):
        load_servers(write(tmp_path, name, text))


def test_missing_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError):
        load_servers(tmp_path / "nope.json")


def test_error_message_never_contains_file_contents(tmp_path):
    secret = "SUPERSECRETVALUE123456"
    with pytest.raises(ConfigError) as exc:
        load_servers(write(tmp_path, "bad.json", '{"token": "' + secret + '" oops'))
    assert secret not in str(exc.value)


def test_discovery_finds_only_files_that_exist(tmp_path):
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text("{}")
    (tmp_path / ".hermes" / "profiles" / "a").mkdir(parents=True)
    (tmp_path / ".hermes" / "profiles" / "a" / "config.yaml").write_text("{}")
    found = {str(p.relative_to(tmp_path)) for p in find_configs(home=tmp_path, cwd=tmp_path / "empty")}
    assert found == {".cursor/mcp.json", ".hermes/profiles/a/config.yaml"}
