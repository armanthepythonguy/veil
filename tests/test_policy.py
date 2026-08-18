"""Policy allowlist hardening (veil-5 M10).

Python's `re` has no timeout, so a user-supplied allowlist regex from
`~/.veil/config.toml` is on the hot path and could ReDoS the proxy.
We guard with a length cap and a heuristic for nested quantifiers.
"""

import pytest

from veil.policy import Policy


def test_allowlist_rejects_nested_quantifier_redos():
    with pytest.raises(ValueError, match="ReDoS"):
        Policy(allow=("/(a+)+b/",))
    with pytest.raises(ValueError, match="ReDoS"):
        Policy(allow=("/(.*)*/",))
    with pytest.raises(ValueError, match="ReDoS"):
        Policy(allow=("/(a*)+/",))


def test_allowlist_rejects_too_long_pattern():
    long_pat = "/" + "a" * 201 + "/"
    with pytest.raises(ValueError, match="too long"):
        Policy(allow=(long_pat,))
    # 200 is the cap — exactly 200 should still be ok (as a literal-ish pattern)
    ok_pat = "/" + "a" * 200 + "/"
    p = Policy(allow=(ok_pat,))
    assert len(p.allow) == 1


def test_allowlist_normal_regex_still_compiles():
    p = Policy(allow=("/ACME-\\d+/", "support@acme.dev"))
    assert p.is_allowed("ACME-12345")
    assert p.is_allowed("support@acme.dev")
    assert not p.is_allowed("random-value")
    # Literal entry is escaped, so regex metachars don't leak
    p2 = Policy(allow=("a+b",))
    assert p2.is_allowed("a+b")
    assert not p2.is_allowed("aaab")


def test_allowlist_invalid_regex_raises():
    with pytest.raises(ValueError, match="invalid allowlist regex"):
        Policy(allow=("/(unclosed/",))
