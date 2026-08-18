"""Store protocol for HA/scale-out (Phase 2)."""
from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class TokenStoreProtocol(Protocol):
    """Minimal interface Vault depends on."""

    def token_for(self, ptype: str, value: str, prefix: str = "PII") -> str: ...
    def resolve(self, token: str) -> str | None: ...
    def __len__(self) -> int: ...
    def clear(self) -> None: ...

    # optional helpers for TTL/LRU
    def _touch(self, token: str) -> None: ...
