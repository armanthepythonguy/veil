"""
Audit trail and counters.

The single hard rule in this module: **a raw detected value never leaves it.**
Findings arrive already reduced to a hint (``sk…j0 (len 51)``). Nothing here
reconstructs, stores, or logs the original. That has to hold, because the whole
pitch of Veil is that the sensitive string stays on the device - a security
tool that quietly writes every secret it finds into a log file is a
vulnerability with a dashboard.
"""
from __future__ import annotations

import json
import threading
import time
from collections import Counter, deque
from pathlib import Path


class Audit:
    def __init__(self, log_path: Path | None = None, recent_size: int = 200) -> None:
        self.log_path = log_path
        self.started_at = time.time()
        self._lock = threading.Lock()
        self.requests = 0
        self.inspected = 0
        self.with_findings = 0
        self.blocked = 0
        self.restored = 0
        self.bytes_scanned = 0
        self.by_type: Counter = Counter()
        self.by_category: Counter = Counter()
        self.by_severity: Counter = Counter()
        self.by_provider: Counter = Counter()
        self.recent: deque = deque(maxlen=recent_size)

    # --- recording ---
    def request(self, provider: str) -> None:
        with self._lock:
            self.requests += 1
            self.by_provider[provider] += 1

    def inspected_bytes(self, n: int) -> None:
        with self._lock:
            self.inspected += 1
            self.bytes_scanned += n

    def restored_tokens(self, n: int) -> None:
        if n:
            with self._lock:
                self.restored += n

    def findings(self, events: list[dict], provider: str, path: str, blocked: bool = False) -> None:
        if not events:
            return
        entry = {
            "ts": round(time.time(), 3),
            "provider": provider,
            "path": path,
            "blocked": blocked,
            "findings": events,
        }
        with self._lock:
            self.with_findings += 1
            if blocked:
                self.blocked += 1
            for e in events:
                self.by_type[e["type"]] += 1
                self.by_category[e["category"]] += 1
                self.by_severity[e.get("severity", "high")] += 1
            self.recent.append(entry)
        self._write(entry)

    def _write(self, entry: dict) -> None:
        if not self.log_path:
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError:
            pass  # logging must never break the proxy

    # --- reporting ---
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "uptime_seconds": round(time.time() - self.started_at, 1),
                "requests": self.requests,
                "requests_inspected": self.inspected,
                "requests_with_findings": self.with_findings,
                "requests_blocked": self.blocked,
                "leaks_caught": sum(self.by_type.values()),
                "tokens_restored": self.restored,
                "bytes_scanned": self.bytes_scanned,
                "by_type": dict(self.by_type.most_common()),
                "by_category": dict(self.by_category),
                "by_severity": dict(self.by_severity),
                "by_provider": dict(self.by_provider),
            }

    def events(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self.recent)[-limit:][::-1]

    def reset(self) -> None:
        with self._lock:
            self.requests = self.inspected = self.with_findings = 0
            self.blocked = self.restored = self.bytes_scanned = 0
            self.by_type.clear()
            self.by_category.clear()
            self.by_severity.clear()
            self.by_provider.clear()
            self.recent.clear()
            self.started_at = time.time()
