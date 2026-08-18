"""Redis-backed TokenStore (Phase 2a). Falls back to in-memory if Redis unavailable."""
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

try:
    import redis  # type: ignore
except ImportError:
    redis = None  # type: ignore

_LOG = logging.getLogger("veil.proxy")

TOKEN_RE = re.compile(r"\[\[(?:PII|SECRET)_[A-Z0-9_]+_[A-Z2-7]{4,8}\]\]")
_ALPHABET_STRIP = re.compile(r"[^A-Z2-7]")


def _new_key() -> bytes:
    return os.urandom(32)


class RedisTokenStore:
    """Shared Redis store. Local LRU front to avoid Redis on every chunk."""

    def __init__(
        self,
        redis_url: str | None = None,
        prefix: str = "veil:tenant:",
        tenant: str = "default",
        key: bytes | None = None,
        max_entries: int = 20_000,
        ttl_seconds: float = 0.0,
        local_cache_size: int = 2000,
        redis_client=None,
    ) -> None:
        self._key = key or _new_key()
        self._max = max_entries
        self._ttl = ttl_seconds
        self.prefix = f"{prefix}{tenant}:"
        self._lock = threading.RLock()
        self._local_by_token: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._local_by_value: dict[tuple[str, str], str] = {}
        self._local_token_to_key: dict[str, tuple[str, str]] = {}
        self._local_cache_size = local_cache_size
        self.redis = redis_client
        self._redis_url = redis_url or os.environ.get("VEIL_REDIS_URL", "")
        self._errors = 0
        if self.redis is None and self._redis_url and redis is None:
            _LOG.warning(
                "VEIL_STORE=redis set but the `redis` package is not installed "
                '(pip install "veil-proxy[enterprise]"); tenant %r falls back to '
                "single-process in-memory tokens, which will not resolve across replicas.",
                tenant,
            )
        elif self.redis is None and self._redis_url and redis is not None:
            try:
                self.redis = redis.from_url(self._redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
                # test connection
                self.redis.ping()
            except Exception as exc:
                self.redis = None
                _LOG.warning(
                    "VEIL_STORE=redis could not reach %s (%s); tenant %r falls back to "
                    "single-process in-memory tokens, which will not resolve across replicas.",
                    self._redis_url, exc, tenant,
                )

    def _digest(self, ptype: str, value: str) -> str:
        mac = hmac.new(self._key, f"{ptype}\x00{value}".encode(), hashlib.sha256).digest()
        return _ALPHABET_STRIP.sub("", base64.b32encode(mac).decode("ascii"))[:6]

    def token_for(self, ptype: str, value: str, prefix: str = "PII") -> str:
        key = (ptype, value)
        with self._lock:
            if key in self._local_by_value:
                tok = self._local_by_value[key]
                self._touch(tok)
                return tok
            # try redis
            if self.redis is not None:
                try:
                    field = f"{ptype}\x00{value}"
                    # We store token->value and value->token as hash fields
                    # For simplicity, use two hashes: prefix+token and prefix+value
                    existing = self.redis.hget(self.prefix + "by_value", field)
                    if existing:
                        self._cache_local(existing, value, key)
                        return existing
                    token = f"[[{prefix}_{ptype.upper()}_{self._digest(ptype, value)}]]"
                    pipe = self.redis.pipeline()
                    pipe.hset(self.prefix + "by_token", token, value)
                    pipe.hset(self.prefix + "by_value", field, token)
                    if self._ttl:
                        pipe.expire(self.prefix + "by_token", int(self._ttl))
                        pipe.expire(self.prefix + "by_value", int(self._ttl))
                    pipe.execute()
                    self._cache_local(token, value, key)
                    return token
                except Exception:
                    self._errors += 1
                    # fallback to local
                    pass
            token = f"[[{prefix}_{ptype.upper()}_{self._digest(ptype, value)}]]"
            self._local_by_token[token] = (value, time.time())
            self._local_by_value[key] = token
            self._local_token_to_key[token] = key
            self._evict_local()
            return token

    def resolve(self, token: str) -> str | None:
        with self._lock:
            if token in self._local_by_token:
                val, created = self._local_by_token[token]
                if self._ttl and (time.time() - created) > self._ttl:
                    self._forget_local(token)
                    # fall through to redis
                else:
                    self._touch(token)
                    return val
            if self.redis is not None:
                try:
                    val = self.redis.hget(self.prefix + "by_token", token)
                    if val is not None:
                        # cache locally
                        # we don't have original key tuple, use token as key placeholder
                        self._cache_local(token, val, (token, val))
                        return val
                except Exception:
                    self._errors += 1
                    pass
            return None

    def _cache_local(self, token: str, value: str, key: tuple[str, str]) -> None:
        self._local_by_token[token] = (value, time.time())
        self._local_by_value[key] = token
        self._local_token_to_key[token] = key
        self._evict_local()

    def _touch(self, token: str) -> None:
        if token in self._local_by_token:
            self._local_by_token.move_to_end(token)

    def _forget_local(self, token: str) -> None:
        ent = self._local_by_token.pop(token, None)
        if ent is not None:
            k = self._local_token_to_key.pop(token, None)
            if k:
                self._local_by_value.pop(k, None)

    def _evict_local(self) -> None:
        while len(self._local_by_token) > self._local_cache_size:
            tok, _ = self._local_by_token.popitem(last=False)
            k = self._local_token_to_key.pop(tok, None)
            if k:
                self._local_by_value.pop(k, None)

    def clear(self) -> None:
        with self._lock:
            self._local_by_token.clear()
            self._local_by_value.clear()
            self._local_token_to_key.clear()
            if self.redis is not None:
                try:
                    self.redis.delete(self.prefix + "by_token")
                    self.redis.delete(self.prefix + "by_value")
                except Exception:
                    pass

    def __len__(self) -> int:
        with self._lock:
            # local size as approximation; redis size would be more accurate
            return len(self._local_by_token)
