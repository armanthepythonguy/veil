"""
Veil - a localhost redaction proxy for AI coding tools.

Secrets and PII are stripped from prompts before they leave the device, and
reversible placeholders are restored in the response so nothing about the
tool's behaviour changes.

    from veil import Redactor, Vault, find_all

    findings = find_all("ship it with sk-ant-api03-… and call jane@example.com")
"""
from __future__ import annotations

__version__ = "1.0.0"

from .checksums import aadhaar, credit_card, iban, luhn, nhs_number, verhoeff
from .detectors import Finding, find_all, find_pii, find_secrets, shannon_entropy
from .policy import Policy, default_policy
from .redactor import Redactor
from .rules import ALL_RULES, PII_RULES, SECRET_RULES
from .stream import StreamUnmasker
from .vault import TokenStore, Vault

__all__ = [
    "__version__",
    "ALL_RULES",
    "Finding",
    "PII_RULES",
    "Policy",
    "Redactor",
    "SECRET_RULES",
    "StreamUnmasker",
    "TokenStore",
    "Vault",
    "aadhaar",
    "credit_card",
    "default_policy",
    "find_all",
    "find_pii",
    "find_secrets",
    "iban",
    "luhn",
    "nhs_number",
    "shannon_entropy",
    "verhoeff",
]
