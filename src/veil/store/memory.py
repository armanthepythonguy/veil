"""In-memory TokenStore (Phase 2 refactor — original lives in vault.py, re-exported here)."""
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
MAX_TOKEN_LEN = 96


def _new_key() -> bytes:
    return os.urandom(32)


class TokenStore:
    """Bounded, thread-safe, in-memory bidirectional map (O(1) evict via reverse map)."""

    def __init__(self, key: bytes | None = None, max_entries: int = 20_000, ttl_seconds: float = 0.0) -> None:
        self._key = key or _new_key()
        self._max = max_entries
        self._ttl = ttl_seconds
        self._lock = threading.RLock()
        self._by_token: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._by_value: dict[tuple[str, str], str] = {}
        self._token_to_key: dict[str, tuple[str, str]] = {}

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
