"""
Detection engine.

Design choice (deliberate): credentials are detected with vendor-prefix regex
plus a Shannon-entropy fallback for unknown high-randomness strings, and
numeric PII is detected by shape *and then confirmed by its real check-digit
algorithm*. This is the approach the standard secret scanners take (gitleaks,
trufflehog, detect-secrets) and it beats a naive classifier on this specific
task while staying fast enough to sit in the request hot path of an agentic
coding tool that ships 100 KB prompts on every keystroke-sized turn.

What regex genuinely cannot do - person names, street addresses, "is this
proprietary code" - is not faked here. It is a separate, optional, on-device
NER stage (:mod:`veil.semantic`) behind the same Finding interface.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .rules import ALL_RULES, PII_RULES, RULES_BY_NAME, SECRET_RULES, Rule

PII_SEMANTIC_NOTE = (
    "Names, addresses, and proprietary-code detection require a semantic model "
    "(on-device NER), not regex. See veil.semantic for the pluggable stage."
)

# Severity ordering, used when two rules claim overlapping spans.
_SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}


@dataclass
class Finding:
    start: int
    end: int
    value: str
    type: str          # rule name, e.g. "aadhaar"
    category: str      # "secret" | "pii"
    severity: str = "high"
    label: str = ""

    @property
    def length(self) -> int:
        return self.end - self.start


def shannon_entropy(s: str) -> float:
    """Bits of entropy per character. Random base64 ~4.5-6.0, hex ~3.5-4.0,
    ordinary English words ~2.5-3.5 (and usually short)."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# --- placeholder / documentation suppression ----------------------------------
# Coding agents read READMEs, .env.example files and docs constantly. Flagging
# `API_KEY=your_key_here` is noise that trains users to ignore the tool.
_PLACEHOLDER_SUBSTRINGS = (
    "your_", "your-", "yourkey", "youremail", "changeme", "change_me",
    "placeholder", "example", "dummy", "sample", "insert_", "replace_",
    "redacted", "xxxxx", "todo", "fixme", "<", ">", "${", "{{", "%s", "...",
    "notarealkey", "fake", "mykey", "abc123", "foobar",
)
# RFC 2606 / RFC 6761 reserved domains: never real people.
_RESERVED_EMAIL_DOMAINS = re.compile(
    r"@(?:example\.(?:com|org|net)|test|invalid|localhost|example)$", re.I
)
_REPEAT_RUN = re.compile(r"(.)\1{5,}")


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in _PLACEHOLDER_SUBSTRINGS):
        return True
    if _REPEAT_RUN.search(value):
        return True
    # A "secret" with almost no character variety is a filler string.
    if len(value) >= 12 and shannon_entropy(value) < 2.0:
        return True
    return False


def _accept(rule: Rule, value: str) -> bool:
    if rule.category == "secret" and looks_like_placeholder(value):
        return False
    if rule.name == "email" and _RESERVED_EMAIL_DOMAINS.search(value):
        return False
    if rule.min_entropy is not None and shannon_entropy(value) < rule.min_entropy:
        return False
    if rule.validator is not None and not rule.validator(value):
        return False
    return True


# --- scanning -----------------------------------------------------------------
def _scan(text: str, rules: Iterable[Rule]) -> list[Finding]:
    out: list[Finding] = []
    for rule in rules:
        for m in rule.pattern.finditer(text):
            value = m.group(rule.group)
            if not value or not _accept(rule, value):
                continue
            out.append(
                Finding(
                    m.start(rule.group), m.end(rule.group),
                    value, rule.name, rule.category, rule.severity, rule.label,
                )
            )
    return out


def _resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    """Keep the strongest claim on any overlapping span.

    Priority: secrets beat PII (a leaked key is worse than a leaked phone
    number), then higher severity, then the longer match, then the earlier one.
    Winners are taken greedily in priority order, so a strong short match can
    displace a weak long one that swallowed it.
    """
    ranked = sorted(
        findings,
        key=lambda f: (
            0 if f.category == "secret" else 1,
            -_SEVERITY_RANK.get(f.severity, 0),
            -f.length,
            f.start,
        ),
    )
    kept: list[Finding] = []
    for f in ranked:
        if any(f.start < k.end and k.start < f.end for k in kept):
            continue
        kept.append(f)
    kept.sort(key=lambda f: f.start)
    return kept


def enabled_rules(
    enabled: Sequence[str] | None = None,
    disabled: Sequence[str] | None = None,
    include_pii: bool = True,
    include_secrets: bool = True,
) -> list[Rule]:
    """Resolve the active rule set from policy.

    ``enabled`` turns on rules that ship off by default (network identifiers).
    ``disabled`` removes rules by name.
    """
    enabled_set = set(enabled or ())
    disabled_set = set(disabled or ())
    rules: list[Rule] = []
    for rule in ALL_RULES:
        if rule.category == "secret" and not include_secrets:
            continue
        if rule.category == "pii" and not include_pii:
            continue
        if rule.name in disabled_set:
            continue
        if not rule.default_on and rule.name not in enabled_set:
            continue
        rules.append(rule)
    return rules


_DEFAULT_RULES = enabled_rules()
_DEFAULT_SECRETS_ONLY = enabled_rules(include_pii=False)


def find_secrets(text: str) -> list[Finding]:
    return _resolve_overlaps(_scan(text, SECRET_RULES))


def find_pii(text: str) -> list[Finding]:
    return _resolve_overlaps(_scan(text, [r for r in PII_RULES if r.default_on]))


def find_all(
    text: str,
    pii: bool = True,
    rules: Sequence[Rule] | None = None,
) -> list[Finding]:
    """Scan ``text`` and return non-overlapping findings, left to right."""
    if not text:
        return []
    active = rules if rules is not None else (_DEFAULT_RULES if pii else _DEFAULT_SECRETS_ONLY)
    return _resolve_overlaps(_scan(text, active))


def describe(name: str) -> str:
    rule = RULES_BY_NAME.get(name)
    return rule.label if rule else name


__all__ = [
    "Finding",
    "PII_SEMANTIC_NOTE",
    "describe",
    "enabled_rules",
    "find_all",
    "find_pii",
    "find_secrets",
    "looks_like_placeholder",
    "shannon_entropy",
]
