"""
Redaction: turning a request body into a safe one, and a response back.

Posture (deliberate):
  * secrets -> ONE-WAY by default. Replaced with a non-restorable placeholder.
               The model never needs your key, and you never want it coming
               back through a tool call into a file on disk.
  * PII     -> REVERSIBLE. Replaced with a keyed, stable token the model can
               reason about and refer to, swapped back on the way out so the
               user's experience is unchanged.

The body walk is *shape-agnostic on purpose*. Anthropic Messages, OpenAI Chat
Completions and OpenAI Responses disagree about where prompt text lives
(``messages[].content[].text`` vs ``input[].content[].input_text`` vs
``instructions``), and all three keep moving. Rather than maintain a per-vendor
field map that silently misses a new field the day a provider ships it, Veil
walks every string in the JSON body and uses a small deny-list for the places
where redaction would be wrong (tool schemas, ids, model names, base64 blobs).
Fail-open on coverage is how prompts leak; fail-closed is the default here.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from .detectors import Finding, find_all
from .policy import Policy, get_policy
from .vault import TOKEN_RE, Vault

# --- keys we must not touch ---------------------------------------------------
# Identifiers and enums. Rewriting any of these breaks the protocol, and none of
# them ever carries user prose.
NEVER_REDACT_KEYS = frozenset({
    "model", "id", "call_id", "tool_use_id", "tool_call_id", "response_id",
    "previous_response_id", "type", "role", "name", "object", "status",
    "finish_reason", "stop_reason", "anthropic_version", "media_type",
    "encoding_format", "service_tier", "cache_control", "citations",
    "signature", "container", "index", "format",
})

# Top-level keys whose entire subtree is configuration, not prompt. Only skipped
# at depth 0: a message content block also has a "text" key, and that one must
# be scanned.
SKIP_TOP_LEVEL_SUBTREES = frozenset({
    "tools", "tool_choice", "response_format", "text", "metadata",
    "logit_bias", "stop", "stop_sequences", "modalities", "reasoning",
    "prediction", "stream_options", "include", "truncation",
})

# Heuristic for base64-encoded image/data blobs (e.g. ``source.data`` in
# Anthropic image blocks). Scanning a multi-megabyte base64 string with 85
# regexes is pure overhead and cannot contain a detector match (base64 alphabet
# collapses entropy), so we skip it. Threshold 2048 is deliberate: below that
# a string could still be a long secret/credential; above that it is almost
# certainly binary data. Tradeoff: a 2048+ char hex hash that happens to look
# like base64 will be skipped (false negative, rare), while a 2047-char image
# will be scanned (overhead, rare). See `test_base64_image_blobs_are_skipped`.
_BASE64_BLOB = re.compile(r"^[A-Za-z0-9+/\r\n]{2048,}={0,2}$")

# Kubeconfig fields are base64 *by spec* - and client-key-data is a base64-
# encoded PEM private key. That's invisible to every other detector in this
# file: the literal string "-----BEGIN RSA PRIVATE KEY-----" a rule can match  # veil:allow
# becomes unrecognizable base64 gibberish once encoded. Not skipping the field
# (the length/shape check above) is necessary but not sufficient - nothing
# else here can see through the encoding, so a pasted kubeconfig's private key
# would otherwise reach the model completely unredacted. These three fields
# get base64-decoded and checked for a PEM marker before anything else runs.
_K8S_CERT_KEYS = frozenset({"client-certificate-data", "client-key-data", "certificate-authority-data"})
_PEM_MARKER = b"-----BEGIN"


def _hint(value: str) -> str:
    """A loggable, non-sensitive fingerprint. NEVER log the raw value."""
    if len(value) <= 6:
        return "***"
    return f"{value[:2]}…{value[-2:]} (len {len(value)})"


def _decodes_to_pem(value: str) -> bool:
    """True if base64-decoding ``value`` reveals a PEM block. Malformed or
    non-base64 input just fails to decode - never raises."""
    try:
        return _PEM_MARKER in base64.b64decode(value, validate=False)
    except (binascii.Error, ValueError):
        return False


def _is_binary_blob(s: str, path: tuple[str, ...] | None = None) -> bool:
    if path and path[-1] in _K8S_CERT_KEYS:
        return False
    return len(s) >= 2048 and bool(_BASE64_BLOB.match(s))


class Redactor:
    def __init__(self, policy: Policy | None = None, pii: bool | None = None) -> None:
        if policy is None:
            policy = get_policy()
            if pii is not None and pii != policy.detect_pii:
                policy = Policy(mode=policy.mode, detect_pii=pii, detect_secrets=policy.detect_secrets)
        self.policy = policy

    # --- text ---------------------------------------------------------------
    def scan_text(self, text: str) -> list[Finding]:
        # Guard against absurdly large strings (e.g. a pasted 5 MB file) that
        # would stall the request hot path running 85 regexes. `max_string_scan`
        # (default 2_000_000 chars, ~2 MB) deliberately trades a false-negative
        # on truly gigantic prompt fields for bounded latency; a future reader
        # who lowers this makes scans faster but risks missing a secret in a
        # huge blob, while raising it covers larger pastes at CPU cost.
        # This is not a security boundary — the rest of the body is still scanned.
        if not text or len(text) > self.policy.max_string_scan:
            return []
        findings = find_all(text, rules=self.policy.rules)
        if self.policy.semantic:
            findings = self._merge_semantic(findings, text)
        if self.policy.allow:
            findings = [f for f in findings if not self.policy.is_allowed(f.value)]
        return findings

    @staticmethod
    def _merge_semantic(findings: list[Finding], text: str) -> list[Finding]:
        """Regex findings win any overlap - a checksum-validated match is
        stronger evidence than a model's span guess."""
        from . import semantic

        extra = [
            e for e in semantic.detect(text)
            if not any(e.start < f.end and f.start < e.end for f in findings)
        ]
        if not extra:
            return findings
        return sorted(findings + extra, key=lambda f: f.start)

    def redact_text(
        self,
        text: str,
        vault: Vault,
        events: list[dict],
        path: str = "",
    ) -> str:
        findings = self.scan_text(text)
        if not findings:
            return text
        # Replace right-to-left so earlier offsets stay valid.
        for f in sorted(findings, key=lambda x: x.start, reverse=True):
            token = self._token_for(f, vault)
            text = text[: f.start] + token + text[f.end:]
        for f in findings:
            events.append(self._event(f, path))
        return text

    def _token_for(self, f: Finding, vault: Vault) -> str:
        if f.category == "secret" and not self.policy.reversible_secrets:
            return f"[[REDACTED_{f.type.upper()}]]"
        prefix = "SECRET" if f.category == "secret" else "PII"
        return vault.token_for(f.type, f.value, prefix)

    @staticmethod
    def _event(f: Finding, path: str = "") -> dict:
        return {
            "type": f.type,
            "category": f.category,
            "severity": f.severity,
            "label": f.label,
            "hint": _hint(f.value),
            "path": path,
        }

    @staticmethod
    def _pem_event(path: tuple[str, ...]) -> dict:
        return {
            "type": "kubernetes_pem_key",
            "category": "secret",
            "severity": "critical",
            "label": "Kubernetes client key/certificate (base64 PEM)",
            "hint": "***",  # the value only exists after decoding; never derive a hint from it
            "path": ".".join(path),
        }

    # --- bodies -------------------------------------------------------------
    def scan_body(self, body: Any) -> list[dict]:
        """Detect without modifying (``alert`` mode and the ``veil scan`` CLI)."""
        events: list[dict] = []

        def visit(node: Any, path: tuple[str, ...]) -> None:
            if isinstance(node, str):
                if path and path[-1] in _K8S_CERT_KEYS and _decodes_to_pem(node):
                    events.append(self._pem_event(path))
                elif not _is_binary_blob(node, path):
                    for f in self.scan_text(node):
                        events.append(self._event(f, ".".join(path)))
            elif isinstance(node, dict):
                for k, v in node.items():
                    if self._skip(k, path):
                        continue
                    visit(v, path + (str(k),))
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    visit(v, path + (str(i),))

        visit(body, ())
        return events

    def redact_body(self, body: Any, vault: Vault, events: list[dict]) -> Any:
        """Return ``body`` with every prompt-bearing string redacted in place."""

        def visit(node: Any, path: tuple[str, ...]) -> Any:
            if isinstance(node, str):
                if path and path[-1] in _K8S_CERT_KEYS and _decodes_to_pem(node):
                    # Whole-field redaction, not a substring replace: the
                    # secret is only visible after decoding, so there is no
                    # meaningful byte offset within the base64 text to splice
                    # a placeholder into. One-way, like every other secret.
                    events.append(self._pem_event(path))
                    return "[[REDACTED_KUBERNETES_KEY]]"
                if _is_binary_blob(node, path):
                    return node
                return self.redact_text(node, vault, events, ".".join(path))
            if isinstance(node, dict):
                for k, v in list(node.items()):
                    if self._skip(k, path):
                        continue
                    node[k] = visit(v, path + (str(k),))
                return node
            if isinstance(node, list):
                for i, v in enumerate(node):
                    node[i] = visit(v, path + (str(i),))
                return node
            return node

        return visit(body, ())

    @staticmethod
    def _skip(key: Any, path: tuple[str, ...]) -> bool:
        key = str(key)
        if key in NEVER_REDACT_KEYS:
            return True
        if not path and key in SKIP_TOP_LEVEL_SUBTREES:
            return True
        return False

    # --- responses ----------------------------------------------------------
    def restore(self, text: str, vault: Vault) -> str:
        return vault.restore(text)


def contains_token(data: bytes) -> bool:
    """Cheap pre-check before decoding a whole response body."""
    return b"[[PII_" in data or b"[[SECRET_" in data


__all__ = ["Redactor", "Vault", "TOKEN_RE", "contains_token"]
