"""
Policy: what to detect, and what to do about it.

Everything a user might reasonably want to tune - which rules run, what counts
as blocking, which literals to always allow - lives here, resolved once from
env + ``~/.veil/config.toml`` and then consulted on the hot path.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .detectors import Finding, enabled_rules
from .rules import Rule

# Request-level dispositions.
MODE_REDACT = "redact"   # mask and forward                        (default)
MODE_BLOCK = "block"     # refuse the request if a secret is found (fail-closed)
MODE_ALERT = "alert"     # never modify; log what would have leaked (observe)
MODE_OFF = "off"         # pure pass-through proxy
MODES = (MODE_REDACT, MODE_BLOCK, MODE_ALERT, MODE_OFF)


@dataclass
class Policy:
    mode: str = MODE_REDACT
    detect_secrets: bool = True
    detect_pii: bool = True
    enable: tuple[str, ...] = ()          # turn on rules that ship off by default
    disable: tuple[str, ...] = ()         # turn off rules by name
    allow: tuple[str, ...] = ()           # literal values / regexes never redacted
    block_rules: tuple[str, ...] = ()     # rule names that always hard-block
    reversible_secrets: bool = False      # secrets are one-way unless you opt in
    semantic: bool = False                # on-device NER for names/addresses (opt-in)
    max_string_scan: int = 2_000_000      # skip absurd blobs rather than stall

    _rules: list[Rule] = field(default_factory=list, repr=False)
    _allow_res: list[re.Pattern] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"unknown mode {self.mode!r}; expected one of {', '.join(MODES)}")
        self._rules = enabled_rules(
            enabled=self.enable,
            disabled=self.disable,
            include_pii=self.detect_pii,
            include_secrets=self.detect_secrets,
        )
        self._allow_res = [_compile_allow(a) for a in self.allow]

    @property
    def rules(self) -> list[Rule]:
        return self._rules

    @property
    def active(self) -> bool:
        return self.mode != MODE_OFF

    @property
    def modifies_request(self) -> bool:
        return self.mode in (MODE_REDACT, MODE_BLOCK)

    def is_allowed(self, value: str) -> bool:
        """True if this literal is explicitly exempted by the user."""
        return any(p.search(value) for p in self._allow_res)

    def blocks(self, findings: Iterable[Finding]) -> list[Finding]:
        """Findings that must fail the request closed."""
        hits = []
        for f in findings:
            if f.type in self.block_rules:
                hits.append(f)
            elif self.mode == MODE_BLOCK and f.category == "secret":
                hits.append(f)
        return hits

    def summary(self) -> dict:
        return {
            "mode": self.mode,
            "rules_active": len(self._rules),
            "secrets": self.detect_secrets,
            "pii": self.detect_pii,
            "reversible_secrets": self.reversible_secrets,
            "semantic": self.semantic,
            "enabled_extra": list(self.enable),
            "disabled": list(self.disable),
            "allowlist_entries": len(self._allow_res),
        }


_MAX_ALLOW_REGEX_LEN = 200
# Heuristic for catastrophic backtracking: two quantifiers in a row inside
# nested groups, e.g. `(a+)+`, `(.*)*`, `(a*)+`. Python's `re` has no
# timeout, so a malicious config entry could DoS the proxy on every
# `is_allowed` check (hot path). This is intentionally conservative.
_REDOS_SUSPECT = re.compile(r"\([^)]*[\+\*][^)]*\)[\+\*]")


def _compile_allow(entry: str) -> re.Pattern:
    """An allowlist entry is a literal unless wrapped in slashes: ``/regex/``.

    User-supplied regexes are on the hot path (`Policy.is_allowed` is called
    for every finding). Python's `re` engine has no built-in timeout, so a
    ReDoS pattern like ``/(a+)+b/`` would hang the proxy. We guard with a
    length cap and a cheap heuristic for nested quantifiers; if you need a
    more complex pattern, keep it short and avoid ``(x+)+`` nesting.
    """
    if len(entry) > 2 and entry.startswith("/") and entry.endswith("/"):
        raw = entry[1:-1]
        if len(raw) > _MAX_ALLOW_REGEX_LEN:
            raise ValueError(
                f"allowlist regex too long (> {_MAX_ALLOW_REGEX_LEN} chars): {entry!r} — "
                "shorten it or use a literal; long regexes risk ReDoS (Python re has no timeout)"
            )
        if _REDOS_SUSPECT.search(raw):
            raise ValueError(
                f"allowlist regex looks like a ReDoS risk (nested quantifier): {entry!r} — "
                "avoid patterns like `(a+)+` / `(.*)*`; rewrite without nesting"
            )
        try:
            return re.compile(raw)
        except re.error as exc:
            raise ValueError(f"invalid allowlist regex {entry!r}: {exc}") from exc
    return re.compile(re.escape(entry))


def default_policy(**overrides) -> Policy:
    return Policy(**overrides)


_ACTIVE: Policy | None = None


def get_policy() -> Policy:
    global _ACTIVE
    if _ACTIVE is None:
        from . import config
        _ACTIVE = config.load_policy()
    return _ACTIVE


def set_policy(policy: Policy) -> None:
    global _ACTIVE
    _ACTIVE = policy
