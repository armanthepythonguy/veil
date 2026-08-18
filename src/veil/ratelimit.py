"""Rate limiting (Phase 5) — token bucket per principal + global semaphore + body size guard."""
from __future__ import annotations

import asyncio
import time


class TokenBucket:
    def __init__(self, rps: float, burst: int):
        self.rps = rps
        self.burst = burst
        self.tokens = float(burst)
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()

    async def consume(self, n: int = 1) -> tuple[bool, float]:
        async with self.lock:
            now = time.monotonic()
            elapsed = now - self.updated
            self.tokens = min(self.burst, self.tokens + elapsed * self.rps)
            self.updated = now
            if self.tokens >= n:
                self.tokens -= n
                return True, 0.0
            needed = n - self.tokens
            retry = needed / self.rps if self.rps > 0 else 1.0
            return False, retry


class RateLimiter:
    def __init__(self, rps: float = 20.0, burst: int = 100):
        self.rps = rps
        self.burst = burst
        self.buckets: dict[str, TokenBucket] = {}
        self.lock = asyncio.Lock()

    async def check(self, principal_id: str) -> tuple[bool, float]:
        # get or create bucket
        bucket = self.buckets.get(principal_id)
        if bucket is None:
            async with self.lock:
                bucket = self.buckets.get(principal_id)
                if bucket is None:
                    bucket = TokenBucket(self.rps, self.burst)
                    self.buckets[principal_id] = bucket
        return await bucket.consume(1)

    def __len__(self) -> int:
        return len(self.buckets)


# Global limiter + semaphore (initialized lazily)
_limiter: RateLimiter | None = None
_semaphore: asyncio.Semaphore | None = None


def get_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        from . import config

        _limiter = RateLimiter(rps=config.rate_limit_rps(), burst=config.rate_limit_burst())
    return _limiter


def get_semaphore() -> asyncio.Semaphore:
    global _semaphore
    if _semaphore is None:
        from . import config

        _semaphore = asyncio.Semaphore(config.max_concurrent())
    return _semaphore
