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
import logging
import threading
import time
from collections import Counter, deque
from pathlib import Path

logger = logging.getLogger("veil.audit")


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
        self.write_errors = 0
        self.by_type: Counter = Counter()
        self.by_category: Counter = Counter()
        self.by_severity: Counter = Counter()
        self.by_provider: Counter = Counter()
        self.by_principal: Counter = Counter()
        # Per-tenant request/byte volume, tracked separately from the global
        # totals above. A non-admin snapshot() must report only these, never
        # self.requests/self.bytes_scanned - those are server-wide aggregates
        # and handing them to any authenticated tenant discloses the whole
        # deployment's traffic volume, not just their own.
        self.requests_by_principal: Counter = Counter()
        self.bytes_by_principal: Counter = Counter()
        self.recent: deque = deque(maxlen=recent_size)

    # --- recording ---
    def request(self, provider: str, principal: str | None = None) -> None:
        with self._lock:
            self.requests += 1
            self.by_provider[provider] += 1
            if principal:
                self.requests_by_principal[principal] += 1

    def inspected_bytes(self, n: int, principal: str | None = None) -> None:
        with self._lock:
            self.inspected += 1
            self.bytes_scanned += n
            if principal:
                self.bytes_by_principal[principal] += n

    def restored_tokens(self, n: int) -> None:
        if n:
            with self._lock:
                self.restored += n

    def findings(
        self,
        events: list[dict],
        provider: str,
        path: str,
        blocked: bool = False,
        principal: str | None = None,
        team: str | None = None,
    ) -> None:
        if not events:
            return
        entry = {
            "ts": round(time.time(), 3),
            "provider": provider,
            "path": path,
            "blocked": blocked,
            "findings": events,
        }
        if principal is not None:
            entry["principal"] = principal
        if team is not None:
            entry["team"] = team
        with self._lock:
            self.with_findings += 1
            if blocked:
                self.blocked += 1
            for e in events:
                self.by_type[e["type"]] += 1
                self.by_category[e["category"]] += 1
                self.by_severity[e.get("severity", "high")] += 1
            if principal:
                self.by_principal[principal] += len(events)
            self.recent.append(entry)
            self._write_locked(entry)

    def _write_locked(self, entry: dict) -> None:
        """Must be called with self._lock held. Holds lock across mkdir+write+rotate."""
        if not self.log_path:
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            # basic size-based rotation: 5 MB
            try:
                if self.log_path.exists() and self.log_path.stat().st_size > 5 * 1024 * 1024:
                    rotated = self.log_path.with_suffix(".jsonl.1")
                    # best-effort rotate
                    try:
                        if rotated.exists():
                            rotated.unlink()
                    except OSError:
                        pass
                    try:
                        self.log_path.rename(rotated)
                    except OSError:
                        pass
            except OSError:
                pass
            with open(self.log_path, "a") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError as exc:
            self.write_errors += 1
            logger.warning("veil audit write failed: %s", exc)

    def _write(self, entry: dict) -> None:
        # legacy wrapper for external callers; holds lock
        with self._lock:
            self._write_locked(entry)

    # --- reporting ---
    def snapshot(self, principal_filter: str | None = None) -> dict:
        with self._lock:
            if principal_filter:
                filtered_by_type = Counter()
                filtered_by_category = Counter()
                filtered_by_severity = Counter()
                filtered_by_provider = Counter()
                filtered_leaks = 0
                filtered_with_findings = 0
                filtered_blocked = 0
                for entry in self.recent:
                    if entry.get("principal") != principal_filter:
                        continue
                    filtered_with_findings += 1
                    if entry.get("blocked"):
                        filtered_blocked += 1
                    for e in entry.get("findings", []):
                        filtered_by_type[e["type"]] += 1
                        filtered_by_category[e["category"]] += 1
                        filtered_by_severity[e.get("severity", "high")] += 1
                        filtered_leaks += 1
                    prov = entry.get("provider")
                    if prov:
                        filtered_by_provider[prov] += 1
                return {
                    "uptime_seconds": round(time.time() - self.started_at, 1),
                    # Tenant-scoped, never the global self.requests/self.bytes_scanned -
                    # see the comment on requests_by_principal above.
                    "requests": self.requests_by_principal.get(principal_filter, 0),
                    "requests_with_findings": filtered_with_findings,
                    "requests_blocked": filtered_blocked,
                    "leaks_caught": filtered_leaks,
                    "tokens_restored": self.restored,
                    "bytes_scanned": self.bytes_by_principal.get(principal_filter, 0),
                    "by_type": dict(filtered_by_type.most_common()),
                    "by_category": dict(filtered_by_category),
                    "by_severity": dict(filtered_by_severity),
                    "by_provider": dict(filtered_by_provider),
                    "by_principal": {principal_filter: filtered_leaks} if filtered_leaks else {},
                }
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
                "by_principal": dict(self.by_principal),
            }

    def events(self, limit: int = 50, principal_filter: str | None = None) -> list[dict]:
        with self._lock:
            items = list(self.recent)
            if principal_filter:
                items = [e for e in items if e.get("principal") == principal_filter]
            return items[-limit:][::-1]

    def reset(self) -> None:
        with self._lock:
            self.requests = self.inspected = self.with_findings = 0
            self.blocked = self.restored = self.bytes_scanned = 0
            self.by_type.clear()
            self.by_category.clear()
            self.by_severity.clear()
            self.by_provider.clear()
            self.by_principal.clear()
            self.requests_by_principal.clear()
            self.bytes_by_principal.clear()
            self.recent.clear()
            self.started_at = time.time()
