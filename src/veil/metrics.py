"""Prometheus /metrics (Phase 5) — hand-rolled without extra dep."""
from __future__ import annotations

import time
from collections import Counter


class Metrics:
    def __init__(self):
        self.start = time.time()
        self.requests_total = 0
        self.findings_total = Counter()
        self.blocked_total = 0
        self.tokens_restored_total = 0
        self.request_duration = []  # simple list for histogram, capped

    def observe(self, duration: float, findings: int, blocked: bool, restored: int) -> None:
        self.requests_total += 1
        self.request_duration.append(duration)
        if len(self.request_duration) > 1000:
            self.request_duration.pop(0)
        if findings:
            self.findings_total["total"] += findings
        if blocked:
            self.blocked_total += 1
        if restored:
            self.tokens_restored_total += restored

    def exposition(self, audit=None) -> str:
        lines = []
        lines.append("# HELP veil_requests_total Total proxied requests")
        lines.append("# TYPE veil_requests_total counter")
        lines.append(f'veil_requests_total {self.requests_total}')
        lines.append("# HELP veil_findings_total Total findings by type")
        lines.append("# TYPE veil_findings_total counter")
        for k, v in (audit.by_type.items() if audit else []):
            lines.append(f'veil_findings_total{{type=\"{k}\"}} {v}')
        lines.append("# HELP veil_blocked_total Total blocked requests")
        lines.append("# TYPE veil_blocked_total counter")
        lines.append(f"veil_blocked_total {self.blocked_total}")
        lines.append("# HELP veil_tokens_restored_total Total tokens restored")
        lines.append("# TYPE veil_tokens_restored_total counter")
        lines.append(f"veil_tokens_restored_total {self.tokens_restored_total}")
        lines.append("# HELP veil_request_duration_seconds Request duration")
        lines.append("# TYPE veil_request_duration_seconds histogram")
        if self.request_duration:
            buckets = [0.01, 0.05, 0.1, 0.5, 1.0, 5.0]
            for le in buckets:
                cnt = sum(1 for d in self.request_duration if d <= le)
                lines.append(f'veil_request_duration_seconds_bucket{{le=\"{le}\"}} {cnt}')
            lines.append(f'veil_request_duration_seconds_bucket{{le=\"+Inf\"}} {len(self.request_duration)}')
            lines.append(f'veil_request_duration_seconds_sum {sum(self.request_duration):.3f}')
            lines.append(f'veil_request_duration_seconds_count {len(self.request_duration)}')
        lines.append("# HELP veil_uptime_seconds Uptime")
        lines.append("# TYPE veil_uptime_seconds gauge")
        lines.append(f"veil_uptime_seconds {time.time() - self.start:.1f}")
        return "\n".join(lines) + "\n"


_metrics: Metrics | None = None


def get_metrics() -> Metrics:
    global _metrics
    if _metrics is None:
        _metrics = Metrics()
    return _metrics
