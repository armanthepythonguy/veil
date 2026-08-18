"""
Checksum validators.

Regex alone gives you *shape*. Shape is not enough for numeric PII: any 16
digits look like a credit card, any 12 digits look like an Aadhaar number, and
a codebase is full of ids, timestamps and hashes that match those shapes. Every
numeric detector in Veil is gated behind the real check digit algorithm for
that identifier, which is what keeps the false-positive rate low enough to sit
in the request hot path of an agentic coding tool.

Each function takes the raw matched text (separators allowed) and returns bool.
"""
from __future__ import annotations

import re

_NON_ALNUM = re.compile(r"[^A-Za-z0-9]")


def _digits(s: str) -> list[int]:
    return [int(c) for c in s if c.isdigit()]


# --- Luhn (mod 10) ------------------------------------------------------------
# Payment cards (ISO/IEC 7812), Canadian SIN, IMEI.
def luhn(value: str) -> bool:
    d = _digits(value)
    if not d:
        return False
    total, parity = 0, len(d) % 2
    for i, n in enumerate(d):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# (regex over the leading digits, allowed lengths). Luhn alone is far too weak:
# a 14-digit timestamp like 20240517120000 passes Luhn about one time in ten, so
# without an issuer-range check every log line becomes a "credit card".
_CARD_BRANDS: tuple[tuple[re.Pattern, frozenset[int]], ...] = (
    (re.compile(r"^4"), frozenset({13, 16, 19})),                       # Visa
    (re.compile(r"^5[1-5]"), frozenset({16})),                          # Mastercard
    (re.compile(r"^2(?:2[2-9]|[3-6]\d|7[01]|720)"), frozenset({16})),   # Mastercard 2-series
    (re.compile(r"^3[47]"), frozenset({15})),                           # Amex
    (re.compile(r"^6(?:011|5|4[4-9])"), frozenset({16, 19})),           # Discover
    (re.compile(r"^35(?:2[89]|[3-8]\d)"), frozenset({16, 17, 18, 19})),  # JCB
    (re.compile(r"^3(?:0[0-5]|095|6|8|9)"), frozenset({14, 15, 16, 17, 18, 19})),  # Diners
    (re.compile(r"^62"), frozenset({16, 17, 18, 19})),                  # UnionPay
)


def credit_card(value: str) -> bool:
    d = _digits(value)
    s = "".join(str(x) for x in d)
    if len(set(d)) == 1:  # 4444444444444444 is a placeholder, not a card
        return False
    if not any(rx.match(s) and len(s) in lengths for rx, lengths in _CARD_BRANDS):
        return False
    return luhn(s)


def canada_sin(value: str) -> bool:
    d = _digits(value)
    return len(d) == 9 and d[0] not in (0, 8) and luhn("".join(map(str, d)))


def imei(value: str) -> bool:
    d = _digits(value)
    return len(d) == 15 and luhn("".join(map(str, d)))


# --- Verhoeff (India Aadhaar) -------------------------------------------------
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff(value: str) -> bool:
    d = _digits(value)
    if not d:
        return False
    c = 0
    for i, n in enumerate(reversed(d)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][n]]
    return c == 0


def aadhaar(value: str) -> bool:
    d = _digits(value)
    # 12 digits, never starts with 0 or 1, Verhoeff check digit.
    return len(d) == 12 and d[0] not in (0, 1) and len(set(d)) > 2 and verhoeff(value)


# --- Mod 11 variants ----------------------------------------------------------
def nhs_number(value: str) -> bool:
    """UK NHS number: 10 digits, weights 10..2, check digit = 11 - (sum % 11)."""
    d = _digits(value)
    if len(d) != 10 or len(set(d)) == 1:
        return False
    total = sum(n * (10 - i) for i, n in enumerate(d[:9]))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == d[9]


def cpf(value: str) -> bool:
    """Brazil CPF: 11 digits with two mod-11 check digits."""
    d = _digits(value)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for size in (9, 10):
        total = sum(d[i] * ((size + 1) - i) for i in range(size))
        check = (total * 10) % 11
        if check == 10:
            check = 0
        if check != d[size]:
            return False
    return True


def cnpj(value: str) -> bool:
    """Brazil CNPJ (company tax id): 14 digits, two mod-11 check digits."""
    d = _digits(value)
    if len(d) != 14 or len(set(d)) == 1:
        return False
    for weights in ((5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2), (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)):
        size = len(weights)
        total = sum(d[i] * weights[i] for i in range(size))
        rem = total % 11
        check = 0 if rem < 2 else 11 - rem
        if check != d[size]:
            return False
    return True


# --- Mod 97 -------------------------------------------------------------------
def iban(value: str) -> bool:
    """IBAN (ISO 13616): move first 4 chars to the end, letters -> digits, mod 97 == 1."""
    s = _NON_ALNUM.sub("", value).upper()
    if not 15 <= len(s) <= 34 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    rearranged = s[4:] + s[:4]
    total = 0
    for ch in rearranged:
        if ch.isdigit():
            total = (total * 10 + int(ch)) % 97
        elif ch.isalpha():
            total = (total * 100 + (ord(ch) - 55)) % 97
        else:
            return False
    return total == 1


# --- Weighted mod 10 ----------------------------------------------------------
def aba_routing(value: str) -> bool:
    """US ABA routing transit number: 9 digits, weights 3-7-1, sum % 10 == 0."""
    d = _digits(value)
    if len(d) != 9 or len(set(d)) == 1:
        return False
    weights = (3, 7, 1, 3, 7, 1, 3, 7, 1)
    return sum(n * w for n, w in zip(d, weights, strict=True)) % 10 == 0


# --- Structural validators (no check digit, but strong structure) -------------
_NINO_RE = re.compile(r"^[ABCEGHJKLMNOPRSTWXYZ][ABCEGHJKLMNPRSTWXYZ]\d{6}[A-D]$")
_NINO_FORBIDDEN_PREFIX = {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}


def uk_nino(value: str) -> bool:
    s = _NON_ALNUM.sub("", value).upper()
    return bool(_NINO_RE.match(s)) and s[:2] not in _NINO_FORBIDDEN_PREFIX


def india_pan(value: str) -> bool:
    """India PAN: AAAAA9999A; the 4th char encodes holder type."""  # veil:allow
    s = value.upper()
    return len(s) == 10 and s[3] in "ABCFGHLJPTKE" and s[:5].isalpha() and s[5:9].isdigit() and s[9].isalpha()


def us_ssn(value: str) -> bool:
    d = "".join(str(x) for x in _digits(value))
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if area in ("000", "666") or area[0] == "9":
        return False
    return group != "00" and serial != "0000"


def us_itin(value: str) -> bool:
    """US ITIN: 9xx-xx-xxxx, distinct from SSN. Validates group ranges and
    excludes degenerate serials. Regex already gates the middle-group ranges;
    this adds area/zero checks."""
    d = "".join(str(x) for x in _digits(value))
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    if not (900 <= int(area) <= 999):
        return False
    if group == "00" or serial == "0000":
        return False
    g = int(group)
    # Allowed ITIN group numbers: 50-65, 70-88, 90-92, 94-99 (per IRS; 93 and 89 excluded)
    if not ((50 <= g <= 65) or (70 <= g <= 88) or (90 <= g <= 92) or (94 <= g <= 99)):
        return False
    return True


def us_ein(value: str) -> bool:
    """US EIN: 2 digits + dash + 7 digits. Checks prefix validity."""
    d = "".join(str(x) for x in _digits(value))
    if len(d) != 9:
        return False
    prefix = d[:2]
    if prefix == "00":
        return False
    # IRS CAMPUS prefixes that are never issued (per IRS EIN prefix list)
    invalid_prefixes = {"07", "08", "09", "17", "18", "19", "28", "29", "49", "69", "70", "78", "79", "89"}
    if prefix in invalid_prefixes:
        return False
    if d[2:] == "0000000":
        return False
    return True


def always(_value: str) -> bool:
    return True
