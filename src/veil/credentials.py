"""Client credentials for remote Veil server (Phase 4)."""
from __future__ import annotations

import os
import tomllib
from pathlib import Path

from .config import VEIL_HOME

CRED_PATH = VEIL_HOME / "credentials.toml"
# also support VEIL_SERVER_URL / VEIL_AUTH_TOKEN env overrides


def load_credentials(path: Path | None = None) -> dict:
    p = path or CRED_PATH
    # env overrides take precedence
    env_url = os.environ.get("VEIL_SERVER_URL") or os.environ.get("VEIL_REMOTE_URL")
    env_token = os.environ.get("VEIL_AUTH_TOKEN")
    if env_url or env_token:
        return {"url": env_url, "token": env_token}
    try:
        with open(p, "rb") as fh:
            data = tomllib.load(fh)
        srv = data.get("server", {})
        return {"url": srv.get("url"), "token": srv.get("token"), "team": srv.get("team")}
    except (OSError, tomllib.TOMLDecodeError):
        return {"url": None, "token": None, "team": None}


def save_credentials(url: str, token: str, team: str | None = None, path: Path | None = None) -> Path:
    p = path or CRED_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    # write toml manually to avoid extra dep
    lines = ["[server]"]
    lines.append(f'url = \"{url}\"')
    lines.append(f'token = \"{token}\"')
    if team:
        lines.append(f'team = \"{team}\"')
    content = "\n".join(lines) + "\n"
    # atomic write
    import tempfile

    fd, tmp = tempfile.mkstemp(dir=str(p.parent))
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return p


def get_server_url() -> str | None:
    return load_credentials().get("url")


def get_auth_token() -> str | None:
    return load_credentials().get("token")
