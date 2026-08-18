"""Autostart service backends.

These mock ``subprocess.run`` throughout - a test suite that actually registers
a launchd job or a systemd unit would pollute the machine it runs on (and CI
runs as a user with no session bus for `systemctl --user` at all). What's
verified instead: the right backend is chosen per OS, the generated unit/plist
is well-formed and points at the *running* interpreter, and install/uninstall
call the OS tool with the arguments that actually register/deregister it.
"""
from unittest.mock import patch

import pytest

from veil import service as svc


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    monkeypatch.setattr("veil.config.VEIL_HOME", tmp_path / ".veil")
    return tmp_path


def ok(returncode=0, stdout="", stderr=""):
    class R:
        pass
    r = R()
    r.returncode, r.stdout, r.stderr = returncode, stdout, stderr
    return r


# --- backend selection ---------------------------------------------------
@pytest.mark.parametrize("system,expected", [
    ("Darwin", svc.LaunchdService),
    ("Linux", svc.SystemdService),
    ("Windows", svc.TaskSchedulerService),
])
def test_get_service_picks_the_right_backend(monkeypatch, system, expected):
    monkeypatch.setattr(svc.platform, "system", lambda: system)
    assert isinstance(svc.get_service(), expected)


def test_unsupported_platform_fails_loudly(monkeypatch):
    monkeypatch.setattr(svc.platform, "system", lambda: "Plan9")
    with pytest.raises(SystemExit):
        svc.get_service()


# --- launchd ---------------------------------------------------------------
def test_launchd_plist_targets_the_running_interpreter(home):
    backend = svc.LaunchdService()
    plist = backend._plist("127.0.0.1", 8788)
    assert svc._python_for_exec() in plist
    assert "<string>-m</string>" in plist
    assert "<string>veil</string>" in plist
    assert "<string>8788</string>" in plist
    assert f"<string>{svc.LABEL}</string>" in plist


def test_launchd_install_writes_the_plist_and_bootstraps(home):
    backend = svc.LaunchdService()
    with patch.object(svc, "_run", return_value=ok()) as run:
        result = backend.install("127.0.0.1", 8788)
    assert result.ok
    assert backend.plist_path.exists()
    assert "bootstrap" in [c.args[0][1] for c in run.call_args_list if len(c.args[0]) > 1]


def test_launchd_uninstall_removes_the_plist(home):
    backend = svc.LaunchdService()
    backend.plist_path.parent.mkdir(parents=True)
    backend.plist_path.write_text("placeholder")
    with patch.object(svc, "_run", return_value=ok()):
        result = backend.uninstall()
    assert result.ok
    assert not backend.plist_path.exists()


def test_launchd_uninstall_when_never_installed(home):
    result = svc.LaunchdService().uninstall()
    assert not result.ok
    assert "not installed" in result.message


def test_launchd_falls_back_to_load_on_older_macos(home):
    """bootstrap/bootout are Big Sur+; older launchctl only has load/unload."""
    backend = svc.LaunchdService()
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        if cmd[:2] == ["launchctl", "bootstrap"]:
            return ok(returncode=1, stderr="unknown command")
        return ok()

    with patch.object(svc, "_run", side_effect=fake_run):
        result = backend.install("127.0.0.1", 8788)
    assert result.ok
    assert ["launchctl", "load", "-w", str(backend.plist_path)] in calls


# --- systemd -----------------------------------------------------------------
def test_systemd_unit_targets_the_running_interpreter(home):
    backend = svc.SystemdService()
    unit = backend._unit("0.0.0.0", 9000)
    assert svc._python_for_exec() in unit
    assert "ExecStart=" in unit
    assert "start --host 0.0.0.0 --port 9000" in unit
    assert "Restart=on-failure" in unit


def test_systemd_install_enables_and_starts(home):
    backend = svc.SystemdService()
    with patch.object(svc, "_run", return_value=ok()) as run:
        result = backend.install("127.0.0.1", 8788)
    assert result.ok
    assert backend.unit_path.exists()
    assert ["systemctl", "--user", "enable", "--now", svc.UNIT_NAME] in [c.args[0] for c in run.call_args_list]
    assert "loginctl enable-linger" in result.detail


def test_systemd_install_surfaces_a_failure(home):
    backend = svc.SystemdService()

    def fake_run(cmd):
        if cmd[:3] == ["systemctl", "--user", "enable"]:
            return ok(returncode=1, stderr="Failed to enable unit")
        return ok()

    with patch.object(svc, "_run", side_effect=fake_run):
        result = backend.install("127.0.0.1", 8788)
    assert not result.ok
    assert "Failed to enable unit" in result.detail


def test_systemd_uninstall_disables_and_removes(home):
    backend = svc.SystemdService()
    backend.unit_path.parent.mkdir(parents=True)
    backend.unit_path.write_text("placeholder")
    with patch.object(svc, "_run", return_value=ok()) as run:
        result = backend.uninstall()
    assert result.ok
    assert not backend.unit_path.exists()
    assert ["systemctl", "--user", "disable", "--now", svc.UNIT_NAME] in [c.args[0] for c in run.call_args_list]


def test_systemd_status_reflects_is_active(home):
    backend = svc.SystemdService()
    backend.unit_path.parent.mkdir(parents=True)
    backend.unit_path.write_text("placeholder")
    with patch.object(svc, "_run", return_value=ok(stdout="active\n")):
        assert backend.status().ok
    with patch.object(svc, "_run", return_value=ok(stdout="inactive\n")):
        assert not backend.status().ok


# --- Task Scheduler ------------------------------------------------------
def test_task_scheduler_install_creates_an_onlogon_task(home):
    backend = svc.TaskSchedulerService()
    with patch.object(svc, "_run", return_value=ok()) as run:
        result = backend.install("127.0.0.1", 8788)
    assert result.ok
    create_call = run.call_args_list[0].args[0]
    assert "/Create" in create_call and "ONLOGON" in create_call and svc.TASK_NAME in create_call


def test_task_scheduler_uninstall_when_missing(home):
    with patch.object(svc, "_run", return_value=ok(returncode=1)):
        result = svc.TaskSchedulerService().uninstall()
    assert not result.ok


# --- host/port validation + escaping (veil-5 M8) ---------------------------
@pytest.mark.parametrize("bad_host", [
    "<script>", "evil; rm", "host&", "a\"b", "a'b", "host`", "host$",
    "host|", "host(", "host)", "host\\", "host with space", "",
])
def test_validate_host_port_rejects_injection_chars(bad_host):
    with pytest.raises(ValueError, match="invalid host"):
        svc._validate_host_port(bad_host, 8788)


@pytest.mark.parametrize("good_host", [
    "127.0.0.1", "0.0.0.0", "192.168.1.10", "localhost", "veil.internal", "::1", "[::1]",
])
def test_validate_host_port_accepts_normal_hosts(good_host):
    # Should not raise
    svc._validate_host_port(good_host, 8788)
    svc._validate_host_port(good_host, 1)
    svc._validate_host_port(good_host, 65535)


def test_validate_host_port_rejects_bad_ports():
    with pytest.raises(ValueError, match="invalid port"):
        svc._validate_host_port("127.0.0.1", 0)
    with pytest.raises(ValueError, match="invalid port"):
        svc._validate_host_port("127.0.0.1", 70000)
    with pytest.raises(ValueError, match="invalid port"):
        svc._validate_host_port("127.0.0.1", "8788")  # type: ignore[arg-type]


def test_plist_escapes_host_and_log_path(home, monkeypatch):
    """Host/log_path interpolated into XML must be escaped, not raw."""
    backend = svc.LaunchdService()
    # Normal host still produces valid plist
    plist = backend._plist("127.0.0.1", 8788)
    assert "127.0.0.1" in plist
    # A host that would break XML without escaping must be rejected, not rendered
    with pytest.raises(ValueError):
        backend._plist("<evil>", 8788)


def test_run_returns_synthetic_result_on_timeout(monkeypatch):
    import subprocess

    def fake_run(cmd, capture_output=True, text=True, check=False, timeout=15.0):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(svc.subprocess, "run", fake_run)
    result = svc._run(["echo", "hi"], timeout=0.01)
    assert result.returncode == 124
    assert "timed out" in result.stderr
    assert "0.01" in result.stderr


def test_run_uses_timeout_param(monkeypatch):
    """_run must forward a timeout so a hung OS call cannot hang the CLI forever."""
    import subprocess

    seen = {}

    def fake_run(cmd, capture_output=True, text=True, check=False, timeout=15.0):
        seen["timeout"] = timeout
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(svc.subprocess, "run", fake_run)
    svc._run(["echo", "hi"], timeout=7.5)
    assert seen["timeout"] == 7.5
    # default timeout is 15
    svc._run(["echo", "hi"])
    assert seen["timeout"] == 15.0


# --- shared invariants -------------------------------------------------------
@pytest.mark.parametrize("backend_cls", [svc.LaunchdService, svc.SystemdService, svc.TaskSchedulerService])
def test_every_backend_exposes_a_logs_hint(backend_cls, home):
    assert backend_cls().logs_hint()
