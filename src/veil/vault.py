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
            self._by_value = {k: v for k, v in self._by_value.items() if v != token}

    def _evict(self) -> None:
        while len(self._by_token) > self._max:
            token, _ = self._by_token.popitem(last=False)
            self._by_value = {k: v for k, v in self._by_value.items() if v != token}

    def clear(self) -> None:
        with self._lock:
            self._by_token.clear()
            self._by_value.clear()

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
