"""
Stateless self-contained tokens (Phase 2b) - no shared store, any replica can
decrypt. Requires the `cryptography` package (`pip install "veil-proxy[enterprise]"`).

There is deliberately no fallback path when `cryptography` is missing. An
earlier version of this module degraded to base64 + a truncated HMAC when the
import failed - which is not encryption, just encoding: the real PII value
sits in the token in plaintext, trivially recoverable by anyone who sees it
(logs, the model's own context, a cached response) with no key at all. A
stateless PII token exists specifically to cross the network and be decrypted
by another replica; silently shipping it unencrypted is the one failure mode
this module cannot have. Fail loud at construction time instead - a
`RuntimeError` on startup is infinitely cheaper than a quiet PII leak.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

try:
    from cryptography.fernet import Fernet  # type: ignore

    _HAS_CRYPTO = True
except ImportError:
    Fernet = None  # type: ignore
    _HAS_CRYPTO = False


def _fernet_key(master: bytes) -> bytes:
    # Fernet needs 32 url-safe base64-encoded bytes
    digest = hashlib.sha256(master).digest()
    return base64.urlsafe_b64encode(digest)


class StatelessStore:
    """Encrypt (type, value) into the token itself. Secrets stay one-way, same
    as every other backend - a stateless *secret* would defeat the point of
    secrets being non-restorable."""

    def __init__(self, master_key: bytes | None = None, max_entries: int = 20_000, ttl_seconds: float = 0.0) -> None:
        if not _HAS_CRYPTO:
            raise RuntimeError(
                "VEIL_STORE=stateless requires the `cryptography` package. "
                'Install it with `pip install "veil-proxy[enterprise]"`, or '
                "use VEIL_STORE=memory (single process) / VEIL_STORE=redis "
                "(shared, multi-replica) instead."
            )
        self.master = master_key or os.urandom(32)
        self._max = max_entries
        self._ttl = ttl_seconds
        self.fernet = Fernet(_fernet_key(self.master))

    def token_for(self, ptype: str, value: str, prefix: str = "PII") -> str:
        # Secrets are one-way placeholders, not stateless - handled by the
        # redactor (prefix SECRET), never routed through this encryption path.
        if prefix == "SECRET":
            mac = hmac.new(self.master, f"{ptype}\x00{value}".encode(), hashlib.sha256).digest()
            b32 = base64.b32encode(mac).decode().replace("=", "")[:6]
            return f"[[SECRET_{ptype.upper()}_{b32}]]"
        pt = f"{ptype}\x00{value}".encode()
        ct = self.fernet.encrypt(pt).decode().rstrip("=")
        return f"[[PII_{ptype.upper()}_{ct}]]"

    def resolve(self, token: str) -> str | None:
        if not token.startswith("[[") or not token.endswith("]]"):
            return None
        inner = token[2:-2]
        parts = inner.split("_", 2)
        if len(parts) != 3:
            return None
        prefix, ptype, payload = parts
        if prefix != "PII":
            return None  # SECRET tokens are one-way; anything else is not ours
        try:
            pad = "=" * (-len(payload) % 4)
            pt = self.fernet.decrypt((payload + pad).encode())
            if b"\x00" not in pt:
                return None
            _, val = pt.split(b"\x00", 1)
            return val.decode()
        except Exception:
            return None

    def clear(self) -> None:
        pass  # stateless, nothing to clear

    def __len__(self) -> int:
        return 0  # no count
