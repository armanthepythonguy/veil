"""
Auth for shared Veil server.

Phase 1: bearer tokens (veil_*) issued out-of-band by infra, loaded from
VEIL_API_KEYS (comma-separated) or VEIL_API_KEYS_FILE (one per line).
Supports hashed-at-rest (sha256:<hex>) and plain tokens. Uses
hmac.compare_digest for timing safety.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import HTTPException, Request


@dataclass(frozen=True)
class Principal:
    id: str
    team: str | None = None
    scopes: frozenset = field(default_factory=frozenset)
    rate_limit_tier: str = "default"


def _sha256_hex(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ApiKeyStore:
    """In-memory bearer store."""

    def __init__(self, raw_keys: list[str] | None = None) -> None:
        # map hash -> Principal
        self._by_hash: dict[str, Principal] = {}
        if raw_keys:
            for entry in raw_keys:
                self._add_entry(entry)

    def _add_entry(self, entry: str) -> None:
        entry = entry.strip()
        if not entry or entry.startswith("#"):
            return
        # hashed-at-rest without principal: "sha256:abc..."
        if entry.startswith("sha256:"):
            h = entry[len("sha256:") :].strip().lower()
            # id is derived from hash prefix
            pid = f"key_{h[:12]}"
            self._by_hash[h] = Principal(id=pid)
            return
        # team:token or id:token or plain token
        if ":" in entry:
            # Could be "principal:token" or "principal:sha256:hash"
            # Split on first ":"
            left, right = entry.split(":", 1)
            left = left.strip()
            right = right.strip()
            # handle hashed token after colon
            if right.startswith("sha256:"):
                h = right[len("sha256:") :].strip().lower()
                pid = left or f"key_{h[:12]}"
                # team stays None for v1; left is principal id
                self._by_hash[h] = Principal(id=pid)
                return
            # plain token with principal prefix
            token = right
            h = _sha256_hex(token)
            pid = left or f"key_{h[:12]}"
            # if left contains "/" maybe team/id? keep simple: id=left
            self._by_hash[h] = Principal(id=pid)
            return
        # plain token
        token = entry
        h = _sha256_hex(token)
        pid = f"key_{h[:12]}"
        # For plain tokens, use hash-derived id; alternatively could use token prefix
        # but hash avoids leaking token in logs/principal id.
        self._by_hash[h] = Principal(id=pid)

    def load_from_file(self, path: Path) -> None:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            self._add_entry(line)

    def authenticate(self, token: str) -> Principal | None:
        if not token:
            return None
        h = _sha256_hex(token.strip())
        # timing-safe loop over stored hashes
        for stored_hash, principal in self._by_hash.items():
            if hmac.compare_digest(h, stored_hash):
                return principal
        return None

    def __len__(self) -> int:
        return len(self._by_hash)

    def is_configured(self) -> bool:
        return bool(self._by_hash)


def _load_store() -> ApiKeyStore:
    from . import config

    keys = config.api_keys()
    store = ApiKeyStore(keys)
    f = config.api_keys_file()
    if f is not None and f.exists():
        store.load_from_file(f)
    # also support VEIL_ADMIN_TOKEN as admin principal if set
    admin = config.admin_token()
    if admin:
        # add admin token with id "admin"
        # avoid double-adding if already present
        h = _sha256_hex(admin)
        if h not in store._by_hash:
            store._by_hash[h] = Principal(id="admin", team=None, scopes=frozenset({"admin"}))
    return store


# Module-level store, reloadable for tests.
_store: ApiKeyStore | None = None


def get_store() -> ApiKeyStore:
    global _store
    if _store is None:
        _store = _load_store()
    return _store


def reload_store() -> ApiKeyStore:
    global _store
    _store = _load_store()
    return _store


# Every key this store issues (and every fixture/doc example) carries this
# prefix. It is the only safe way to tell "this Authorization header is a
# Veil credential" apart from "this Authorization header is the provider
# credential" - see the docstring on _extract_bearer below.
VEIL_TOKEN_PREFIX = "veil_"


def _extract_bearer(request: Request) -> str | None:
    """Pull Veil's own credential out of the request.

    X-Veil-Api-Key is checked first and unconditionally trusted: it is a
    header only Veil ever reads, so it can never collide with anything else.

    Authorization: Bearer is checked second, and only accepted if the token
    carries the "veil_" issuance prefix. Without that gate this would break
    two of the three tools Veil targets the moment auth is turned on: OpenAI's
    wire protocol puts the real OPENAI_API_KEY in this exact header
    (Codex, OpenCode's openai-compatible provider), and Claude Code's OAuth
    flow puts a Claude auth token here too - both would otherwise be misread
    as a failed Veil login and 401 the request instead of being forwarded to
    the real provider untouched.
    """
    cand = request.headers.get("x-veil-api-key", "")
    if cand:
        return cand.strip()

    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        cand = auth[7:].strip()
        if cand.startswith(VEIL_TOKEN_PREFIX):
            return cand
    return None


def authenticate(request: Request) -> Principal | None:
    token = _extract_bearer(request)
    if not token:
        return None
    return get_store().authenticate(token)


def require_principal(request: Request) -> Principal:
    """
    FastAPI dependency. Returns Principal or raises 401 when auth is required.
    Solo-loopback without keys bypasses auth (backward compat).
    """
    from . import config

    store = get_store()
    # If no keys configured and not in shared mode, allow unauthenticated local access.
    if not store.is_configured() and not config.shared_mode():
        # solo dev path — return synthetic local principal
        return Principal(id="local", team=None)

    # Shared mode: require valid bearer
    principal = authenticate(request)
    if principal is None:
        raise HTTPException(
            status_code=401,
            detail={"type": "veil_auth", "message": "Missing or invalid Veil API key. Provide X-Veil-Api-Key: <token>, or Authorization: Bearer veil_<token>."},
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )
    return principal


# Convenience for tests: reset global
def _reset_store() -> None:
    global _store
    _store = None
