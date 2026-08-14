"""
The optional semantic stage.

Regex is the right tool for credentials and checksummed identifiers, and the
wrong tool for names, street addresses, and employer/client references. Veil
does not pretend otherwise: those live behind this pluggable stage, which is
**off by default** and requires an on-device model you install yourself.

Nothing here calls out to a network. That would defeat the entire point of the
project - a privacy proxy that ships your prompt to a third-party NER service
has simply moved the leak.

Enable with::

    pip install "veil-proxy[semantic]"     # installs spaCy
    python -m spacy download en_core_web_sm
    VEIL_SEMANTIC=1 veil start

Or plug in your own model::

    from veil import semantic
    semantic.register(my_detector)         # any object with .detect(text)
"""
from __future__ import annotations

import os
from typing import Protocol, runtime_checkable

from .detectors import Finding

# spaCy entity labels worth masking, mapped to Veil rule names.
_LABEL_MAP = {
    "PERSON": ("person_name", "critical"),
    "GPE": ("location", "low"),
    "LOC": ("location", "low"),
    "FAC": ("street_address", "high"),
    "ORG": ("employer", "medium"),
}


@runtime_checkable
class SemanticDetector(Protocol):
    def detect(self, text: str) -> list[Finding]: ...


class SpacyNER:
    """Adapter over a local spaCy pipeline. Model stays on the device."""

    def __init__(self, model: str = "en_core_web_sm", labels: dict | None = None) -> None:
        import spacy  # imported lazily; not a hard dependency

        self._nlp = spacy.load(model, disable=["lemmatizer", "tagger"])
        self._labels = labels or _LABEL_MAP

    def detect(self, text: str) -> list[Finding]:
        out: list[Finding] = []
        for ent in self._nlp(text).ents:
            mapped = self._labels.get(ent.label_)
            if not mapped:
                continue
            name, severity = mapped
            out.append(Finding(ent.start_char, ent.end_char, ent.text, name, "pii", severity, ent.label_))
        return out


_ACTIVE: SemanticDetector | None = None
_TRIED = False


def register(detector: SemanticDetector | None) -> None:
    global _ACTIVE, _TRIED
    _ACTIVE = detector
    _TRIED = True


def enabled() -> bool:
    return _ACTIVE is not None


def load() -> SemanticDetector | None:
    """Return the active detector, attempting one lazy spaCy load if asked for."""
    global _ACTIVE, _TRIED
    if _ACTIVE is not None or _TRIED:
        return _ACTIVE
    _TRIED = True
    if os.environ.get("VEIL_SEMANTIC", "").strip().lower() in ("", "0", "false", "no", "off"):
        return None
    try:
        _ACTIVE = SpacyNER(os.environ.get("VEIL_SEMANTIC_MODEL", "en_core_web_sm"))
    except Exception:
        # A missing model must degrade to regex-only, never take the proxy down.
        _ACTIVE = None
    return _ACTIVE


def detect(text: str) -> list[Finding]:
    detector = load()
    return detector.detect(text) if detector else []
