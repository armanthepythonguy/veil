"""Config-file writers for Claude Code, Codex and OpenCode.

These edit files in a user's home directory, so the bar is higher than "it
works": setup must be idempotent, unlink must be exact, and neither may destroy
settings the user already had.
"""
import json

import pytest

from veil.integrations import TOOLS, ClaudeCode, Codex, OpenCode, base_url_for, env_exports

ROOT = "http://127.0.0.1:8788"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / ".claude"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    return tmp_path


# --- Claude Code -------------------------------------------------------------
def test_claude_code_sets_the_base_url():
    tool = ClaudeCode()
    result = tool.apply(base_url_for("claude-code", ROOT))
    assert result.changed
    data = json.loads(result.path.read_text())
    assert data["env"]["ANTHROPIC_BASE_URL"] == ROOT
    assert tool.status() == ROOT


def test_claude_code_gets_the_bare_root_not_a_v1_suffix():
    """Claude Code appends /v1/messages itself; handing it a /v1 base produces
    a request to /v1/v1/messages."""
    assert base_url_for("claude-code", ROOT) == ROOT
    assert base_url_for("codex", ROOT) == ROOT + "/v1"
    assert base_url_for("opencode", ROOT) == ROOT + "/v1"


def test_claude_code_preserves_unrelated_settings():
    tool = ClaudeCode()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"model": "opus", "env": {"FOO": "bar"}, "permissions": {"allow": ["Bash"]}}))

    tool.apply(ROOT)
    data = json.loads(path.read_text())
    assert data["model"] == "opus"
    assert data["env"]["FOO"] == "bar"
    assert data["permissions"] == {"allow": ["Bash"]}


def test_claude_code_setup_is_idempotent():
    tool = ClaudeCode()
    assert tool.apply(ROOT).changed
    assert not tool.apply(ROOT).changed


def test_claude_code_unlink_restores_a_previous_gateway():
    tool = ClaudeCode()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"env": {"ANTHROPIC_BASE_URL": "https://gateway.corp"}}))

    tool.apply(ROOT)
    tool.revoke()
    assert json.loads(path.read_text())["env"]["ANTHROPIC_BASE_URL"] == "https://gateway.corp"


def test_claude_code_unlink_removes_the_key_when_there_was_nothing_before():
    tool = ClaudeCode()
    tool.apply(ROOT)
    tool.revoke()
    assert "ANTHROPIC_BASE_URL" not in json.loads(tool.config_path().read_text()).get("env", {})


def test_backup_is_written_before_any_edit():
    tool = ClaudeCode()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text('{"model": "opus"}')
    result = tool.apply(ROOT)
    assert result.backup and json.loads(result.backup.read_text()) == {"model": "opus"}


# --- Codex -------------------------------------------------------------------
def test_codex_writes_a_responses_wire_api_provider():
    """Codex removed the Chat Completions wire format, so a custom provider has
    to declare wire_api = "responses" or it will not start."""
    tool = Codex()
    result = tool.apply(base_url_for("codex", ROOT))
    text = result.path.read_text()
    assert '[model_providers.veil]' in text
    assert 'wire_api = "responses"' in text
    assert f'base_url = "{ROOT}/v1"' in text
    assert 'model_provider = "veil"' in text
    assert 'env_key = "OPENAI_API_KEY"' in text
    assert tool.status() == ROOT + "/v1"


def test_codex_preserves_existing_toml():
    tool = Codex()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text('model = "gpt-5.1"\napproval_policy = "on-request"\n')
    tool.apply(ROOT + "/v1")
    text = path.read_text()
    assert 'model = "gpt-5.1"' in text
    assert 'approval_policy = "on-request"' in text


def test_codex_setup_is_idempotent_and_unlink_is_exact():
    tool = Codex()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text('model = "gpt-5.1"\n')

    tool.apply(ROOT + "/v1")
    assert not tool.apply(ROOT + "/v1").changed
    tool.revoke()
    assert path.read_text().strip() == 'model = "gpt-5.1"'
    assert tool.status() is None


# --- OpenCode ----------------------------------------------------------------
def test_opencode_writes_both_provider_entries():
    """One proxy, two providers: Veil routes by path, so the Anthropic and
    OpenAI-compatible entries can share a base URL."""
    tool = OpenCode()
    result = tool.apply(base_url_for("opencode", ROOT))
    data = json.loads(result.path.read_text())
    assert data["$schema"] == "https://opencode.ai/config.json"
    assert data["provider"]["veil-anthropic"]["npm"] == "@ai-sdk/anthropic"
    assert data["provider"]["veil-openai"]["npm"] == "@ai-sdk/openai-compatible"
    for entry in data["provider"].values():
        assert entry["options"]["baseURL"] == ROOT + "/v1"
        assert entry["models"]


def test_opencode_leaves_other_providers_alone():
    tool = OpenCode()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"theme": "tokyonight", "provider": {"ollama": {"npm": "x"}}}))

    tool.apply(ROOT + "/v1")
    tool.revoke()
    data = json.loads(path.read_text())
    assert data["theme"] == "tokyonight"
    assert data["provider"] == {"ollama": {"npm": "x"}}


def test_opencode_project_scope_uses_the_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert OpenCode().config_path(project=True) == tmp_path / "opencode.json"


# --- shared ------------------------------------------------------------------
def test_every_tool_round_trips_cleanly():
    for name, tool in TOOLS.items():
        assert tool.apply(base_url_for(name, ROOT)).changed, name
        assert tool.status(), name
        assert tool.revoke().changed, name
        assert not tool.status(), name


def test_env_exports_cover_the_clients_with_no_config_file():
    lines = env_exports(ROOT)
    assert f"export ANTHROPIC_BASE_URL={ROOT}" in lines
    assert f"export OPENAI_BASE_URL={ROOT}/v1" in lines


def test_corrupt_config_fails_loudly_instead_of_overwriting():
    tool = ClaudeCode()
    path = tool.config_path()
    path.parent.mkdir(parents=True)
    path.write_text("{ this is not json")
    with pytest.raises(SystemExit):
        tool.apply(ROOT)


# --- atomic-write / backup hardening (veil-5 M6) -----------------------------
def test_write_is_atomic_via_tmp_and_replace(tmp_path, monkeypatch):
    """_write_json / Codex writes must go through a temp file + os.replace so a crash mid-write never leaves a truncated config."""
    import os
    import pathlib

    from veil.integrations import _write_json

    calls = {}

    orig_replace = os.replace

    def fake_replace(src, dst):
        calls["src"] = src
        calls["dst"] = dst
        assert pathlib.Path(src).parent == pathlib.Path(dst).parent, "tmp must be in same dir as target"
        return orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", fake_replace)

    path = tmp_path / "atomic.json"
    _write_json(path, {"a": 1})

    assert calls, "os.replace was not called — write is not atomic"
    assert pathlib.Path(calls["dst"]) == path
    # tmp file must have been cleaned up (replaced away)
    assert not pathlib.Path(calls["src"]).exists()
    assert json.loads(path.read_text()) == {"a": 1}


def test_backup_filenames_do_not_collide_on_rapid_successive_setups(tmp_path):
    """Second-granularity suffixes collided when two `veil setup` ran in same second; uuid suffix must make them unique."""
    from veil.integrations import _backup

    p = tmp_path / "config.json"
    p.write_text("{}")
    b1 = _backup(p)
    b2 = _backup(p)

    assert b1 is not None and b2 is not None
    assert b1 != b2, "two rapid backups got the same filename — suffix not high-resolution enough"
    assert b1.exists() and b2.exists()
    # backup must be a copy of the original at that moment
    assert b1.read_text() == "{}" and b2.read_text() == "{}"


def test_codex_atomic_write_uses_tmp_replace(tmp_path, monkeypatch):
    """Codex TOML writer also must be atomic (was direct write_text)."""
    import os

    from veil.integrations import Codex, base_url_for

    # Point Codex home to tmp_path via monkeypatched Path.home (fixture already does)
    tool = Codex()
    orig_replace = os.replace
    replaced = []

    def fake_replace(src, dst):
        replaced.append((src, dst))
        return orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", fake_replace)
    result = tool.apply(base_url_for("codex", ROOT))
    assert result.changed
    assert replaced, "Codex apply did not use os.replace (not atomic)"
    assert result.path.read_text().count("[model_providers.veil]") == 1
