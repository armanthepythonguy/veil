"""
One-command wiring for the coding tools.

Each tool opts in differently, and the differences are load-bearing:

  Claude Code   ``~/.claude/settings.json`` -> ``env.ANTHROPIC_BASE_URL``.
                Auth is untouched: whatever key or OAuth token Claude Code
                already uses is forwarded verbatim to api.anthropic.com.

  Codex         ``~/.codex/config.toml`` -> a ``[model_providers.veil]`` block
                with ``wire_api = "responses"``. Codex dropped the Chat
                Completions wire format, so a custom provider must speak the
                Responses API - which Veil does, because it forwards it
                unmodified.

  OpenCode      ``opencode.json`` -> ``provider.*.options.baseURL``. Two entries
                are written, one via ``@ai-sdk/anthropic`` and one via
                ``@ai-sdk/openai-compatible``, both pointed at the same port.
                Veil tells them apart by request path, so a single proxy serves
                both without extra configuration.

Every writer backs the original file up first and is idempotent: running setup
twice changes nothing, and ``unlink`` removes only what Veil added.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

VEIL_MARKER = "veil"


@dataclass
class Result:
    tool: str
    path: Path
    changed: bool
    message: str
    backup: Path | None = None


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    # Use second + microseconds + short uuid to avoid collisions if two
    # concurrent `veil setup` runs back up the same file within the same second.
    suffix = f".veil-backup-{time.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
    dest = path.with_suffix(path.suffix + suffix)
    shutil.copy2(path, dest)
    return dest


def _atomic_write_text(path: Path, content: str) -> None:
    """Write `content` atomically: write to a temp file in the same directory then `os.replace`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.tmp.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        # If replace failed, clean up the temp file.
        try:
            Path(tmp).unlink(missing_ok=True)
        except OSError:
            pass


def _read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text() or "{}")
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{path} is not valid JSON ({exc}); fix or move it and re-run.") from exc


def _write_json(path: Path, data: dict) -> None:
    _atomic_write_text(path, json.dumps(data, indent=2) + "\n")


# =============================================================================
# Claude Code
# =============================================================================
class ClaudeCode:
    name = "claude-code"
    label = "Claude Code"

    def config_path(self, project: bool = False) -> Path:
        if project:
            return Path.cwd() / ".claude" / "settings.json"
        return Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude")) / "settings.json"

    def installed(self) -> bool:
        return shutil.which("claude") is not None or self.config_path().parent.exists()

    def status(self, project: bool = False) -> str | None:
        data = _read_json(self.config_path(project))
        return data.get("env", {}).get("ANTHROPIC_BASE_URL")

    def apply(self, base_url: str, project: bool = False) -> Result:
        path = self.config_path(project)
        data = _read_json(path)
        env = data.setdefault("env", {})
        current = env.get("ANTHROPIC_BASE_URL")
        if current == base_url:
            return Result(self.label, path, False, "already pointed at Veil")
        backup = _backup(path)
        if current and VEIL_MARKER not in current:
            # Preserve a pre-existing gateway so `unlink` can put it back.
            data.setdefault("veilPrevious", {})["ANTHROPIC_BASE_URL"] = current
        env["ANTHROPIC_BASE_URL"] = base_url
        _write_json(path, data)
        return Result(self.label, path, True, f"ANTHROPIC_BASE_URL -> {base_url}", backup)

    def revoke(self, project: bool = False) -> Result:
        path = self.config_path(project)
        data = _read_json(path)
        env = data.get("env", {})
        if "ANTHROPIC_BASE_URL" not in env:
            return Result(self.label, path, False, "not configured")
        backup = _backup(path)
        previous = data.pop("veilPrevious", {}).get("ANTHROPIC_BASE_URL")
        if previous:
            env["ANTHROPIC_BASE_URL"] = previous
            note = f"restored previous base URL {previous}"
        else:
            env.pop("ANTHROPIC_BASE_URL")
            note = "removed ANTHROPIC_BASE_URL"
        if not env:
            data.pop("env", None)
        _write_json(path, data)
        return Result(self.label, path, True, note, backup)


# =============================================================================
# Codex
# =============================================================================
_CODEX_BLOCK_RE = re.compile(
    r"(?ms)^\s*#\s*--- veil ---.*?^\s*#\s*--- end veil ---\s*$\n?"
)
_CODEX_PROVIDER_RE = re.compile(r"(?ms)^\[model_providers\.veil\]\s*$.*?(?=^\[|\Z)")
_CODEX_SELECT_RE = re.compile(r"(?m)^\s*model_provider\s*=\s*\"veil\"\s*$\n?")


class Codex:
    name = "codex"
    label = "Codex"

    def config_path(self, project: bool = False) -> Path:
        if project:
            return Path.cwd() / ".codex" / "config.toml"
        return Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")) / "config.toml"

    def installed(self) -> bool:
        return shutil.which("codex") is not None or self.config_path().parent.exists()

    def status(self, project: bool = False) -> str | None:
        path = self.config_path(project)
        if not path.exists():
            return None
        m = re.search(r"(?ms)^\[model_providers\.veil\].*?base_url\s*=\s*\"([^\"]+)\"", path.read_text())
        return m.group(1) if m else None

    def _block(self, base_url: str, api_key_env: str) -> str:
        return (
            "# --- veil ---\n"
            "# Written by `veil setup codex`. Remove with `veil unlink codex`.\n"
            "model_provider = \"veil\"\n\n"
            "[model_providers.veil]\n"
            "name = \"Veil (local redaction proxy)\"\n"
            f"base_url = \"{base_url}\"\n"
            f"env_key = \"{api_key_env}\"\n"
            "wire_api = \"responses\"\n"
            "# --- end veil ---\n"
        )

    def apply(self, base_url: str, project: bool = False, api_key_env: str = "OPENAI_API_KEY") -> Result:
        path = self.config_path(project)
        existing = path.read_text() if path.exists() else ""
        block = self._block(base_url, api_key_env)
        if block.strip() in existing:
            return Result(self.label, path, False, "already pointed at Veil")
        backup = _backup(path)
        cleaned = self._strip(existing)
        body = (cleaned.rstrip() + "\n\n" if cleaned.strip() else "") + block
        _atomic_write_text(path, body)
        return Result(self.label, path, True,
                      f"[model_providers.veil] base_url -> {base_url} (wire_api = responses)", backup)

    def revoke(self, project: bool = False) -> Result:
        path = self.config_path(project)
        if not path.exists():
            return Result(self.label, path, False, "not configured")
        existing = path.read_text()
        cleaned = self._strip(existing)
        if cleaned == existing:
            return Result(self.label, path, False, "not configured")
        backup = _backup(path)
        _atomic_write_text(path, cleaned.strip() + "\n" if cleaned.strip() else "")
        return Result(self.label, path, True, "removed [model_providers.veil]", backup)

    @staticmethod
    def _strip(text: str) -> str:
        text = _CODEX_BLOCK_RE.sub("", text)
        text = _CODEX_PROVIDER_RE.sub("", text)
        text = _CODEX_SELECT_RE.sub("", text)
        return re.sub(r"\n{3,}", "\n\n", text)


# =============================================================================
# OpenCode
# =============================================================================
_OPENCODE_MODELS_ANTHROPIC = {
    "claude-sonnet-4-5": {"name": "Claude Sonnet 4.5 (via Veil)"},
    "claude-opus-4-5": {"name": "Claude Opus 4.5 (via Veil)"},
    "claude-haiku-4-5": {"name": "Claude Haiku 4.5 (via Veil)"},
}
_OPENCODE_MODELS_OPENAI = {
    "gpt-5.1": {"name": "GPT-5.1 (via Veil)"},
    "gpt-5.1-codex": {"name": "GPT-5.1 Codex (via Veil)"},
}


class OpenCode:
    name = "opencode"
    label = "OpenCode"

    def config_path(self, project: bool = False) -> Path:
        if project:
            return Path.cwd() / "opencode.json"
        xdg = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        return xdg / "opencode" / "opencode.json"

    def installed(self) -> bool:
        return shutil.which("opencode") is not None or self.config_path().parent.exists()

    def status(self, project: bool = False) -> str | None:
        data = _read_json(self.config_path(project))
        provider = data.get("provider", {}).get("veil-anthropic", {})
        return provider.get("options", {}).get("baseURL")

    def apply(self, base_url: str, project: bool = False) -> Result:
        path = self.config_path(project)
        data = _read_json(path)
        data.setdefault("$schema", "https://opencode.ai/config.json")
        provider = data.setdefault("provider", {})
        wanted = {
            "veil-anthropic": {
                "npm": "@ai-sdk/anthropic",
                "name": "Veil → Anthropic",
                "options": {"baseURL": base_url, "apiKey": "{env:ANTHROPIC_API_KEY}"},
                "models": _OPENCODE_MODELS_ANTHROPIC,
            },
            "veil-openai": {
                "npm": "@ai-sdk/openai-compatible",
                "name": "Veil → OpenAI",
                "options": {"baseURL": base_url, "apiKey": "{env:OPENAI_API_KEY}"},
                "models": _OPENCODE_MODELS_OPENAI,
            },
        }
        if all(provider.get(k) == v for k, v in wanted.items()):
            return Result(self.label, path, False, "already pointed at Veil")
        backup = _backup(path)
        provider.update(wanted)
        _write_json(path, data)
        return Result(self.label, path, True,
                      f"provider.veil-anthropic / veil-openai baseURL -> {base_url}", backup)

    def revoke(self, project: bool = False) -> Result:
        path = self.config_path(project)
        data = _read_json(path)
        provider = data.get("provider", {})
        removed = [k for k in ("veil-anthropic", "veil-openai") if k in provider]
        if not removed:
            return Result(self.label, path, False, "not configured")
        backup = _backup(path)
        for k in removed:
            provider.pop(k)
        if not provider:
            data.pop("provider", None)
        _write_json(path, data)
        return Result(self.label, path, True, f"removed {', '.join(removed)}", backup)


TOOLS = {t.name: t for t in (ClaudeCode(), Codex(), OpenCode())}


def base_url_for(tool: str, root: str) -> str:
    """The exact URL each client should be handed.

    Claude Code appends ``/v1/messages`` itself, so it takes the bare root.
    Codex and the AI SDK providers both append to a ``/v1`` base.
    """
    root = root.rstrip("/")
    return root if tool == "claude-code" else f"{root}/v1"


def env_exports(root: str) -> list[str]:
    """The no-config-files escape hatch, for shells, CI, and any other client."""
    root = root.rstrip("/")
    return [
        f"export ANTHROPIC_BASE_URL={root}",
        f"export OPENAI_BASE_URL={root}/v1",
        f"export OPENAI_API_BASE={root}/v1",
        f"export GOOGLE_GEMINI_BASE_URL={root}",
    ]
