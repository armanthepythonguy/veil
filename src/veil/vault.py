"""
The token vault.

Why tokens must be *stable across requests*, not per-request counters:

An agentic coding tool replays the whole conversation on every turn. If the
same email became ``[[PII_EMAIL_1]]`` in turn 1 and ``[[PII_EMAIL_3]]`` in turn
2, three things break at once - the model loses referential identity across
turns, Anthropic prompt-cache prefixes stop matching (every turn becomes a full
cache miss, which is a real bill), and a token echoed by the model from an
earlier turn can no longer be resolved.

So a token is a keyed HMAC of (type, value), truncated. Same value, same token,
for the life of the vault key - deterministic, unguessable without the key, and
never derived from the plaintext in a reversible way.

The mapping lives **only in this process's memory**. It is never logged, never
written to disk, and never sent upstream.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import threading
import time
from collections import OrderedDict

TOKEN_RE = re.compile(r"\[\[(?:PII|SECRET)_[A-Z0-9_]+_[A-Z2-7]{4,8}\]\]")
_ALPHABET_STRIP = re.compile(r"[^A-Z2-7]")

# A token can never be longer than this, which bounds the stream carry buffer.
MAX_TOKEN_LEN = 96


def _new_key() -> bytes:
    return os.urandom(32)


def _derive_key(master: bytes, principal_id: str) -> bytes:
    """HKDF-like derivation: HMAC-SHA256(master, principal_id) . Stable across restarts if master is persisted."""
    return hmac.new(master, principal_id.encode("utf-8"), hashlib.sha256).digest()


class TenantTokenStores:
    """Per-principal partitioned vault.

    Each principal gets its own TokenStore with a distinct HMAC key derived
    from the master key, so tokens minted for Alice never resolve for Bob.
    Supports pluggable backends: memory (default), redis, stateless (Phase 2).
    """

    def __init__(
        self,
        master_key: bytes | None = None,
        max_per_tenant: int = 20_000,
        ttl_seconds: float = 0.0,
        max_tenants: int = 500,
    ) -> None:
        self.master = master_key or _new_key()
        self._max_per_tenant = max_per_tenant
        self._ttl = ttl_seconds
        self._max_tenants = max_tenants
        self._stores: dict[str, object] = {}
        self._lock = threading.RLock()

    def for_principal(self, principal_id: str):
        with self._lock:
            existing = self._stores.get(principal_id)
            if existing is not None:
                return existing
            if len(self._stores) >= self._max_tenants:
                oldest = next(iter(self._stores))
                self._stores.pop(oldest)
            key = _derive_key(self.master, principal_id)
            # select backend per VEIL_STORE
            try:
                from . import config as _config

                backend = _config.store_backend()
            except Exception:
                backend = "memory"
            if backend == "redis":
                try:
                    from .store.redis import RedisTokenStore

                    url = None
                    try:
                        url = _config.redis_url()
                    except Exception:
                        url = None
                    store = RedisTokenStore(
                        redis_url=url,
                        tenant=principal_id,
                        key=key,
                        max_entries=self._max_per_tenant,
                        ttl_seconds=self._ttl,
                    )
                except Exception:
                    store = TokenStore(key=key, max_entries=self._max_per_tenant, ttl_seconds=self._ttl)
            elif backend == "stateless":
                try:
                    from .store.stateless import StatelessStore

                    store = StatelessStore(master_key=key, max_entries=self._max_per_tenant, ttl_seconds=self._ttl)
                except Exception as exc:
                    # Falling back to the in-memory store is safe - it never
                    # puts plaintext in a token either way - but it silently
                    # gives up the property (any replica can decrypt) that
                    # VEIL_STORE=stateless was turned on for. That's a
                    # deploy-time misconfiguration (usually a missing
                    # `cryptography` install), not routine degradation, so it
                    # must show up in the logs rather than just working
                    # differently than requested with no trace.
                    logging.getLogger("veil.proxy").warning(
                        "VEIL_STORE=stateless unavailable (%s); falling back to "
                        "single-process in-memory tokens for principal %r. "
                        "Multi-replica deployments will see token resolution "
                        "fail across replicas until this is fixed.",
                        exc, principal_id,
                    )
                    store = TokenStore(key=key, max_entries=self._max_per_tenant, ttl_seconds=self._ttl)
            else:
                store = TokenStore(key=key, max_entries=self._max_per_tenant, ttl_seconds=self._ttl)
            self._stores[principal_id] = store
            return store

    def clear(self) -> None:
        with self._lock:
            for s in self._stores.values():
                s.clear()
            self._stores.clear()

    def __len__(self) -> int:
        with self._lock:
            return sum(len(s) for s in self._stores.values())

    def tenant_count(self) -> int:
        with self._lock:
            return len(self._stores)


class TokenStore:
    """Bounded, thread-safe, in-memory bidirectional map.

    Eviction is LRU on *read* as well as write, so a value that keeps appearing
    in a long conversation never falls out from under a later response.
    """

    def __init__(self, key: bytes | None = None, max_entries: int = 20_000, ttl_seconds: float = 0.0) -> None:
        self._key = key or _new_key()
        self._max = max_entries
        self._ttl = ttl_seconds
        self._lock = threading.RLock()
        self._by_token: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._by_value: dict[tuple[str, str], str] = {}
        self._token_to_key: dict[str, tuple[str, str]] = {}

    # --- token derivation ---
    def _digest(self, ptype: str, value: str) -> str:
        mac = hmac.new(self._key, f"{ptype}\x00{value}".encode(), hashlib.sha256).digest()
        return _ALPHABET_STRIP.sub("", base64.b32encode(mac).decode("ascii"))[:6]

    def token_for(self, ptype: str, value: str, prefix: str = "PII") -> str:
        key = (ptype, value)
        with self._lock:
            existing = self._by_value.get(key)
            if existing is not None:
                self._touch(existing)
                return existing
            token = f"[[{prefix}_{ptype.upper()}_{self._digest(ptype, value)}]]"
            self._by_token[token] = (value, time.time())
            self._by_value[key] = token
            self._token_to_key[token] = key
            self._evict()
            return token

    def resolve(self, token: str) -> str | None:
        with self._lock:
            entry = self._by_token.get(token)
            if entry is None:
                return None
            value, created = entry
            if self._ttl and (time.time() - created) > self._ttl:
                self._forget(token)
                return None
            self._touch(token)
            return value

    # --- maintenance ---
    def _touch(self, token: str) -> None:
        if token in self._by_token:
            self._by_token.move_to_end(token)

    def _forget(self, token: str) -> None:
        entry = self._by_token.pop(token, None)
        if entry is not None:
            key = self._token_to_key.pop(token, None)
            if key is not None:
                self._by_value.pop(key, None)

    def _evict(self) -> None:
        while len(self._by_token) > self._max:
            token, _ = self._by_token.popitem(last=False)
            key = self._token_to_key.pop(token, None)
            if key is not None:
                self._by_value.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._by_token.clear()
            self._by_value.clear()
            self._token_to_key.clear()

    def __len__(self) -> int:
        return len(self._by_token)


class Vault:
    """Per-request view over a :class:`TokenStore`.

    Tracks what this request masked (so the proxy knows whether a response is
    even worth scanning) while reading and writing through the shared store, so
    a model reply that references a token minted three turns ago still resolves.
    """

    def __init__(self, store: TokenStore | None = None) -> None:
        self.store = store if store is not None else TokenStore()
        self.minted: dict[str, str] = {}      # token -> original, this request only

    def token_for(self, ptype: str, value: str, prefix: str = "PII") -> str:
        token = self.store.token_for(ptype, value, prefix)
        self.minted[token] = value
        return token

    def resolve(self, token: str) -> str | None:
        return self.store.resolve(token)

    def restore(self, text: str) -> str:
        """Swap every known token in ``text`` back to its original value."""
        if "[[" not in text:
            return text
        return TOKEN_RE.sub(lambda m: self.resolve(m.group(0)) or m.group(0), text)

    @property
    def has_reversible(self) -> bool:
        return bool(self.minted)

    # Back-compat with the pre-1.0 API, which exposed a plain dict.
    @property
    def reverse(self) -> dict[str, str]:
        return dict(self.minted)
