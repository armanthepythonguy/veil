"""
Configuration: env vars for the quick path, ``~/.veil/config.toml`` for the
real one. Env always wins, so a one-off ``VEIL_MODE=block veil start`` never
requires editing a file.
"""
from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any

from .policy import MODE_REDACT, MODES, Policy

VEIL_HOME = Path(os.environ.get("VEIL_HOME", Path.home() / ".veil"))
CONFIG_PATH = Path(os.environ.get("VEIL_CONFIG", VEIL_HOME / "config.toml"))

DEFAULT_HOST = os.environ.get("VEIL_HOST", "127.0.0.1")
DEFAULT_PORT = 8788

CONFIG_TEMPLATE = """\
# Veil configuration.  Every value here can be overridden by an env var.
# Docs: https://github.com/armanaurobindo/veil

mode = "redact"          # redact | block | alert | off
host = "127.0.0.1"       # loopback only; Veil is not meant to be exposed
port = 8788

[detect]
secrets = true
pii      = true
# Rules that ship OFF because they are noisy inside source code.
# Turn on what your threat model actually cares about.
enable  = []             # e.g. ["ipv4", "mac_address"]
disable = []             # e.g. ["eth_address", "phone"]

[allow]
# Literals that are never redacted. Wrap in slashes for a regex: "/ACME-\\\\d+/"
values = []

[block]
# Rule names that always fail the request closed, even in "redact" mode.
rules = ["private_key_block"]

[secrets]
# Secrets are one-way by default: the model gets a placeholder it can never
# resolve. Flip this only if an agent must round-trip a credential through a
# file edit, and understand that it re-enables restoration.
reversible = false

[log]
enabled = true
path = "~/.veil/events.jsonl"
"""


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off", "")


def _env_list(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if not raw:
        return ()
    return tuple(x.strip() for x in raw.split(",") if x.strip())


def load_file(path: Path | None = None) -> dict[str, Any]:
    return _read_toml(path or CONFIG_PATH)


def load_policy(path: Path | None = None) -> Policy:
    cfg = load_file(path)
    detect = cfg.get("detect", {})
    allow = cfg.get("allow", {})
    block = cfg.get("block", {})
    secrets = cfg.get("secrets", {})

    mode = os.environ.get("VEIL_MODE", cfg.get("mode", MODE_REDACT)).strip().lower()
    if mode not in MODES:
        mode = MODE_REDACT

    return Policy(
        mode=mode,
        detect_secrets=_env_bool("VEIL_SECRETS", bool(detect.get("secrets", True))),
        detect_pii=_env_bool("VEIL_PII", bool(detect.get("pii", True))),
        enable=_env_list("VEIL_ENABLE") or tuple(detect.get("enable", ())),
        disable=_env_list("VEIL_DISABLE") or tuple(detect.get("disable", ())),
        allow=_env_list("VEIL_ALLOW") or tuple(allow.get("values", ())),
        block_rules=_env_list("VEIL_BLOCK_RULES") or tuple(block.get("rules", ("private_key_block",))),
        reversible_secrets=_env_bool("VEIL_REVERSIBLE_SECRETS", bool(secrets.get("reversible", False))),
        semantic=_env_bool("VEIL_SEMANTIC", bool(detect.get("semantic", False))),
    )


def host() -> str:
    cfg = load_file()
    return os.environ.get("VEIL_HOST", cfg.get("host", DEFAULT_HOST))


def port() -> int:
    cfg = load_file()
    try:
        return int(os.environ.get("VEIL_PORT", cfg.get("port", DEFAULT_PORT)))
    except (TypeError, ValueError):
        return DEFAULT_PORT


def log_path() -> Path | None:
    cfg = load_file().get("log", {})
    if not _env_bool("VEIL_LOG_ENABLED", bool(cfg.get("enabled", True))):
        return None
    raw = os.environ.get("VEIL_LOG", cfg.get("path", str(VEIL_HOME / "events.jsonl")))
    return Path(raw).expanduser()


def base_url(path: str = "") -> str:
    return f"http://{host()}:{port()}{path}"


def ensure_config(force: bool = False) -> Path:
    """Write the annotated default config if none exists. Returns its path."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    if force or not CONFIG_PATH.exists():
        CONFIG_PATH.write_text(CONFIG_TEMPLATE)
    return CONFIG_PATH


# --- back-compat shims for the 0.x env-only interface -------------------------
UPSTREAM = os.environ.get("VEIL_UPSTREAM", "").rstrip("/") or None
MODE = os.environ.get("VEIL_MODE", MODE_REDACT).lower()
PII_ENABLED = _env_bool("VEIL_PII", True)
PORT = port()
LOG_PATH = str(log_path() or "")
