"""
Autostart: run Veil as a background service that survives logout and comes
back on reboot, so "start Veil" isn't a step you repeat every morning.

Three backends, one per target OS's native service manager - not a custom
daemon, because a hand-rolled one has to reinvent log rotation, crash restart,
and boot ordering that the OS already does correctly:

  macOS    launchd,  a per-user LaunchAgent      (~/Library/LaunchAgents)
  Linux    systemd,  a per-user unit             (~/.config/systemd/user)
  Windows  Task Scheduler, an on-logon task

All three run ``{this interpreter} -m veil start``, so the service always uses
the exact Python environment Veil was installed into - never a `veil` resolved
off some other PATH, which is the usual way a launchd/systemd job silently
starts the wrong version.
"""
from __future__ import annotations

import platform
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import config

LABEL = "dev.veil.proxy"                  # launchd
UNIT_NAME = "veil.service"                # systemd
TASK_NAME = "Veil Proxy"                  # Task Scheduler


@dataclass
class ServiceResult:
    ok: bool
    message: str
    detail: str = ""


def _run(cmd: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        # Return a synthetic failure so callers surface it as a ServiceResult
        # instead of hanging the CLI forever.
        result = subprocess.CompletedProcess(cmd, returncode=124, stdout="", stderr=f"timed out after {timeout}s: {exc}")
        return result


def _validate_host_port(host: str, port: int) -> None:
    """Validate `host`/`port` before interpolating into plist/unit XML.

    `host` comes from `config.host()` or CLI `--host`; a crafted value like
    ``\"; rm -rf /`` or ``<string>evil`` would break the generated XML/unit.
    We keep this strict: loopback, IP, or hostname with alnum, dots, dashes.
    """
    import re

    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"invalid port {port!r}: must be 1-65535")
    # Host must be non-empty and contain only hostname-safe chars.
    # Allows `127.0.0.1`, `::1`, `0.0.0.0`, `localhost`, `veil.internal`.
    if not host or len(host) > 253:
        raise ValueError(f"invalid host {host!r}: empty or too long")
    # Reject characters that would break XML or shell: < > & \" ' ; | ` $ ( ) \\ etc.
    if re.search(r"[<>&\"'`;|$`()\\\\]", host):
        raise ValueError(f"invalid host {host!r}: contains shell/XML metacharacters")
    # Basic shape check: letters, digits, dot, dash, colon (for ::), brackets for IPv6
    if not re.fullmatch(r"[A-Za-z0-9._:\[\]\-]+", host):
        raise ValueError(f"invalid host {host!r}: unexpected characters")
    # No whitespace at all
    if re.search(r"\s", host):
        raise ValueError(f"invalid host {host!r}: must not contain whitespace")


def _xml_escape(s: str) -> str:
    import xml.sax.saxutils as su

    return su.escape(s, entities={'"': "&quot;", "'": "&apos;"})


def current_backend() -> str:
    system = platform.system()
    if system == "Darwin":
        return "launchd"
    if system == "Linux":
        return "systemd"
    if system == "Windows":
        return "taskscheduler"
    return "unsupported"


def _python_for_exec() -> str:
    """The interpreter to invoke - prefer a windowless one on Windows so the
    service doesn't pop a console on every login."""
    exe = Path(sys.executable)
    if platform.system() == "Windows":
        windowless = exe.with_name("pythonw.exe")
        if windowless.exists():
            return str(windowless)
    return str(exe)


# =============================================================================
# launchd (macOS)
# =============================================================================
class LaunchdService:
    backend = "launchd"

    def __init__(self) -> None:
        self.plist_path = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
        self.log_path = config.VEIL_HOME / "service.log"

    def _plist(self, host: str, port: int) -> str:
        _validate_host_port(host, port)
        args = "\n".join(
            f"        <string>{_xml_escape(a)}</string>"
            for a in (_python_for_exec(), "-m", "veil", "start", "--host", host, "--port", str(port))
        )
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>{_xml_escape(str(self.log_path))}</string>
    <key>StandardErrorPath</key>
    <string>{_xml_escape(str(self.log_path))}</string>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>
"""

    def install(self, host: str, port: int) -> ServiceResult:
        self.plist_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.plist_path.write_text(self._plist(host, port))

        uid = _run(["id", "-u"]).stdout.strip()
        target = f"gui/{uid}"
        _run(["launchctl", "bootout", target, str(self.plist_path)])  # ignore: may not be loaded
        r = _run(["launchctl", "bootstrap", target, str(self.plist_path)])
        if r.returncode != 0:
            # Older macOS: bootstrap/bootout don't exist, fall back to load/unload.
            r = _run(["launchctl", "load", "-w", str(self.plist_path)])
        if r.returncode != 0:
            return ServiceResult(False, "launchctl could not load the service", r.stderr.strip())
        _run(["launchctl", "kickstart", "-k", f"{target}/{LABEL}"])
        return ServiceResult(True, f"installed and started ({self.plist_path})")

    def uninstall(self) -> ServiceResult:
        if not self.plist_path.exists():
            return ServiceResult(False, "not installed")
        uid = _run(["id", "-u"]).stdout.strip()
        _run(["launchctl", "bootout", f"gui/{uid}", str(self.plist_path)])
        _run(["launchctl", "unload", "-w", str(self.plist_path)])
        self.plist_path.unlink()
        return ServiceResult(True, "removed")

    def status(self) -> ServiceResult:
        if not self.plist_path.exists():
            return ServiceResult(False, "not installed")
        r = _run(["launchctl", "list", LABEL])
        running = r.returncode == 0
        return ServiceResult(running, "running" if running else "installed but not running", r.stdout.strip())

    def logs_hint(self) -> str:
        return f"tail -f {self.log_path}"


# =============================================================================
# systemd (Linux, user service)
# =============================================================================
class SystemdService:
    backend = "systemd"

    def __init__(self) -> None:
        self.unit_path = Path.home() / ".config" / "systemd" / "user" / UNIT_NAME

    def _unit(self, host: str, port: int) -> str:
        _validate_host_port(host, port)
        exec_line = " ".join((_python_for_exec(), "-m", "veil", "start", "--host", host, "--port", str(port)))
        return f"""[Unit]
Description=Veil redaction proxy
After=network.target

[Service]
Type=simple
ExecStart={exec_line}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
"""

    def install(self, host: str, port: int) -> ServiceResult:
        self.unit_path.parent.mkdir(parents=True, exist_ok=True)
        self.unit_path.write_text(self._unit(host, port))
        _run(["systemctl", "--user", "daemon-reload"])
        r = _run(["systemctl", "--user", "enable", "--now", UNIT_NAME])
        if r.returncode != 0:
            return ServiceResult(False, "systemctl could not enable the service", r.stderr.strip())
        return ServiceResult(
            True,
            f"installed and started ({self.unit_path})",
            "Run `loginctl enable-linger $(whoami)` to keep it running after you log out "
            "(needed on headless/server machines; not needed on a normal desktop session).",
        )

    def uninstall(self) -> ServiceResult:
        if not self.unit_path.exists():
            return ServiceResult(False, "not installed")
        _run(["systemctl", "--user", "disable", "--now", UNIT_NAME])
        self.unit_path.unlink()
        _run(["systemctl", "--user", "daemon-reload"])
        return ServiceResult(True, "removed")

    def status(self) -> ServiceResult:
        if not self.unit_path.exists():
            return ServiceResult(False, "not installed")
        r = _run(["systemctl", "--user", "is-active", UNIT_NAME])
        active = r.stdout.strip() == "active"
        return ServiceResult(active, r.stdout.strip() or "unknown")

    def logs_hint(self) -> str:
        return f"journalctl --user -u {UNIT_NAME} -f"


# =============================================================================
# Task Scheduler (Windows)
# =============================================================================
class TaskSchedulerService:
    backend = "taskscheduler"

    def install(self, host: str, port: int) -> ServiceResult:
        _validate_host_port(host, port)
        command = f'"{_python_for_exec()}" -m veil start --host {host} --port {port}'
        r = _run([
            "schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED",
            "/TN", TASK_NAME, "/TR", command,
        ])
        if r.returncode != 0:
            return ServiceResult(False, "schtasks could not create the task", r.stderr.strip())
        _run(["schtasks", "/Run", "/TN", TASK_NAME])
        return ServiceResult(True, f'installed and started ("{TASK_NAME}" in Task Scheduler)')

    def uninstall(self) -> ServiceResult:
        r = _run(["schtasks", "/Query", "/TN", TASK_NAME])
        if r.returncode != 0:
            return ServiceResult(False, "not installed")
        _run(["schtasks", "/End", "/TN", TASK_NAME])
        _run(["schtasks", "/Delete", "/F", "/TN", TASK_NAME])
        return ServiceResult(True, "removed")

    def status(self) -> ServiceResult:
        r = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST"])
        if r.returncode != 0:
            return ServiceResult(False, "not installed")
        running = "Running" in r.stdout
        return ServiceResult(running, "running" if running else "installed but not running", r.stdout.strip())

    def logs_hint(self) -> str:
        return "Event Viewer -> Task Scheduler Library -> " + TASK_NAME


_BACKENDS = {
    "launchd": LaunchdService,
    "systemd": SystemdService,
    "taskscheduler": TaskSchedulerService,
}


def get_service():
    backend = current_backend()
    cls = _BACKENDS.get(backend)
    if cls is None:
        raise SystemExit(
            f"No autostart backend for this platform ({platform.system()}). "
            f"Run `veil start` manually, or wire it into whatever service "
            f"manager this system uses."
        )
    return cls()
