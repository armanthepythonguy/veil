"""CLI surface: the commands a user actually types."""
import json

import pytest
from conftest import FAKE_OPENAI, VALID_CARD

from veil.cli import main


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("VEIL_HOME", str(tmp_path / ".veil"))
    monkeypatch.setenv("VEIL_CONFIG", str(tmp_path / ".veil" / "config.toml"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / ".claude"))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / ".codex"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    # config module caches the paths it resolved at import time
    import importlib

    from veil import config
    importlib.reload(config)
    return tmp_path


def test_no_args_prints_help(capsys):
    assert main([]) == 0
    assert "veil" in capsys.readouterr().out


def test_rules_lists_detectors(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "SECRET" in out and "PII" in out
    assert "aadhaar" in out and "checksum" in out


def test_rules_json_marks_checksum_validation(capsys):
    main(["rules", "--json"])
    rules = json.loads(capsys.readouterr().out)
    by_name = {r["name"]: r for r in rules}
    assert by_name["aadhaar"]["checksum_validated"] is True
    assert by_name["email"]["checksum_validated"] is False
    assert by_name["ipv4"]["default_on"] is False


def test_scan_finds_secrets_in_a_file(tmp_path, capsys):
    target = tmp_path / ".env"
    target.write_text(f"OPENAI_API_KEY={FAKE_OPENAI}\nCARD={VALID_CARD}\n")
    assert main(["scan", str(target)]) == 0
    out = capsys.readouterr().out
    assert "2 finding(s)" in out
    assert "openai_key" in out and "credit_card" in out


def test_scan_never_prints_the_whole_secret(tmp_path, capsys):
    target = tmp_path / ".env"
    target.write_text(f"OPENAI_API_KEY={FAKE_OPENAI}\n")
    main(["scan", str(target)])
    assert FAKE_OPENAI not in capsys.readouterr().out


def test_scan_reports_line_numbers(tmp_path, capsys):
    target = tmp_path / "notes.md"
    target.write_text(f"line one\nline two\nkey {FAKE_OPENAI}\n")
    main(["scan", str(target)])
    assert ":3" in capsys.readouterr().out


def test_scan_strict_exits_nonzero_for_ci(tmp_path):
    target = tmp_path / ".env"
    target.write_text(f"OPENAI_API_KEY={FAKE_OPENAI}\n")
    assert main(["scan", "--strict", str(target)]) == 1
    clean = tmp_path / "clean.py"
    clean.write_text("def add(a, b):\n    return a + b\n")
    assert main(["scan", "--strict", str(clean)]) == 0


def test_scan_walks_a_directory(tmp_path, capsys):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "a.py").write_text("clean\n")
    (tmp_path / "pkg" / "b.py").write_text(f"KEY = '{FAKE_OPENAI}'\n")
    main(["scan", str(tmp_path / "pkg")])
    out = capsys.readouterr().out
    assert "a.py" in out and "b.py" in out and "1 finding(s)" in out


def test_scan_reads_stdin(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(f"key {FAKE_OPENAI}"))
    main(["scan", "-"])
    assert "<stdin>" in capsys.readouterr().out


def test_scan_honours_an_inline_allow_comment(tmp_path, capsys):
    """Scan-only escape hatch. It deliberately does nothing in the proxy, where
    the 'comment' would be attacker-supplied text inside somebody's prompt."""
    target = tmp_path / "fixtures.py"
    target.write_text(f"REAL = '{FAKE_OPENAI}'\nFIXTURE = '{FAKE_OPENAI}'  # veil:allow\n")
    main(["scan", str(target)])
    assert "1 finding(s)" in capsys.readouterr().out


def test_scan_skips_binaries_and_vendored_directories(tmp_path, capsys):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "leak.js").write_text(f"const k = '{FAKE_OPENAI}'")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + FAKE_OPENAI.encode())
    main(["scan", str(tmp_path)])
    assert "No secrets or PII detected." in capsys.readouterr().out


def test_scan_exclude_glob(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{FAKE_OPENAI}'")
    (tmp_path / "b.py").write_text(f"k = '{FAKE_OPENAI}'")
    main(["scan", "--exclude", "*/a.py", str(tmp_path)])
    out = capsys.readouterr().out
    assert "b.py" in out and "a.py" not in out


def test_scan_json_is_machine_readable(tmp_path, capsys):
    target = tmp_path / ".env"
    target.write_text(f"OPENAI_API_KEY={FAKE_OPENAI}\n")
    main(["scan", "--json", str(target)])
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["type"] == "openai_key"
    assert payload[0]["line"] == 1
    assert FAKE_OPENAI not in json.dumps(payload)


def test_config_creates_an_annotated_default(capsys, isolated_home):
    assert main(["config"]) == 0
    path = isolated_home / ".veil" / "config.toml"
    assert path.exists()
    assert 'mode = "redact"' in path.read_text()


def test_env_prints_exports(capsys):
    main(["env"])
    out = capsys.readouterr().out
    assert "ANTHROPIC_BASE_URL=http://127.0.0.1:8788" in out
    assert "OPENAI_BASE_URL=http://127.0.0.1:8788/v1" in out


def test_setup_then_status_then_unlink(capsys, isolated_home):
    assert main(["setup"]) == 0
    assert "Claude Code" in capsys.readouterr().out

    main(["status"])
    status = capsys.readouterr().out
    assert status.count("wired") == 3

    assert main(["unlink"]) == 0
    main(["status"])
    assert "wired" not in capsys.readouterr().out


def test_setup_honours_a_custom_port(capsys, isolated_home):
    main(["--port", "9999", "setup", "claude-code"])
    settings = json.loads((isolated_home / ".claude" / "settings.json").read_text())
    assert settings["env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:9999"


def test_setup_rejects_unknown_tools():
    with pytest.raises(SystemExit):
        main(["setup", "vscode"])


def test_service_with_no_subcommand_prints_usage(capsys):
    assert main(["service"]) == 1
    assert "usage: veil service" in capsys.readouterr().out


def test_service_install_dispatches_to_the_backend(capsys, monkeypatch):
    from veil import service as svc

    calls = {}

    class FakeBackend:
        backend = "fake"

        def install(self, host, port):
            calls["install"] = (host, port)
            return svc.ServiceResult(True, "installed and started")

        def logs_hint(self):
            return "tail -f somewhere"

    monkeypatch.setattr(svc, "get_service", lambda: FakeBackend())
    assert main(["--port", "9100", "service", "install"]) == 0
    assert calls["install"] == ("127.0.0.1", 9100)
    assert "installed and started" in capsys.readouterr().out


def test_service_install_failure_exits_nonzero(monkeypatch):
    from veil import service as svc

    class FailingBackend:
        backend = "fake"

        def install(self, host, port):
            return svc.ServiceResult(False, "could not install", "some stderr")

    monkeypatch.setattr(svc, "get_service", lambda: FailingBackend())
    assert main(["service", "install"]) == 1


def test_service_status_never_fails_the_command_even_when_absent(monkeypatch):
    from veil import service as svc

    class AbsentBackend:
        backend = "fake"

        def status(self):
            return svc.ServiceResult(False, "not installed")

    monkeypatch.setattr(svc, "get_service", lambda: AbsentBackend())
    assert main(["service", "status"]) == 0


def test_doctor_runs_detector_self_checks(capsys):
    main(["doctor"])
    out = capsys.readouterr().out
    assert "secret detection" in out
    assert "checksum PII" in out
    assert "false positives" in out
