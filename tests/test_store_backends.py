"""Phase 2 store backend tests."""
import importlib
import os

import pytest

from veil import config as config_module
from veil.store.memory import TokenStore as MemStore
from veil.store.stateless import StatelessStore
from veil.vault import TenantTokenStores, TokenStore, Vault


def test_memory_backend_default():
    os.environ.pop("VEIL_STORE", None)
    importlib.reload(config_module)
    assert config_module.store_backend() == "memory"
    ts = TenantTokenStores(master_key=b"a" * 32)
    s = ts.for_principal("alice")
    assert isinstance(s, TokenStore) or isinstance(s, MemStore)


def test_redis_backend_fallback_when_no_redis_installed():
    os.environ["VEIL_STORE"] = "redis"
    os.environ["VEIL_REDIS_URL"] = "redis://localhost:6379/0"
    importlib.reload(config_module)
    assert config_module.store_backend() == "redis"
    # Redis may not be installed/running — should fallback to memory or local cache
    ts = TenantTokenStores(master_key=b"b" * 32)
    s = ts.for_principal("bob")
    # should not raise, and be usable
    v = Vault(s)
    tok = v.token_for("email", "bob@acme.dev")
    assert tok.startswith("[[PII_EMAIL_")
    assert v.resolve(tok) == "bob@acme.dev"
    os.environ.pop("VEIL_STORE", None)
    os.environ.pop("VEIL_REDIS_URL", None)
    importlib.reload(config_module)


def test_stateless_backend():
    os.environ["VEIL_STORE"] = "stateless"
    os.environ["VEIL_MASTER_KEY"] = "c" * 64
    importlib.reload(config_module)
    assert config_module.store_backend() == "stateless"
    ts = TenantTokenStores(master_key=bytes.fromhex("c" * 64))
    s = ts.for_principal("carol")
    assert isinstance(s, StatelessStore)
    v = Vault(s)
    tok = v.token_for("email", "carol@acme.dev")
    assert tok.startswith("[[PII_EMAIL_")
    # stateless tokens are self-contained, any replica can resolve
    # create another stateless store with same master
    ts2 = TenantTokenStores(master_key=bytes.fromhex("c" * 64))
    s2 = ts2.for_principal("carol")
    v2 = Vault(s2)
    # v2 should resolve tok even though it didn't mint it (if same master)
    # For stateless, resolve decrypts, so should succeed
    assert v2.resolve(tok) == "carol@acme.dev"
    # secrets are one-way even in stateless
    sec_tok = v.token_for("openai_key", "sk-proj-123", prefix="SECRET")
    assert sec_tok.startswith("[[SECRET_")
    assert v.resolve(sec_tok) is None
    os.environ.pop("VEIL_STORE", None)
    os.environ.pop("VEIL_MASTER_KEY", None)
    importlib.reload(config_module)


def test_stateless_different_masters_isolate():
    m1 = bytes.fromhex("d" * 64)
    m2 = bytes.fromhex("e" * 64)
    s1 = StatelessStore(master_key=m1)
    s2 = StatelessStore(master_key=m2)
    v1 = Vault(s1)
    v2 = Vault(s2)
    tok = v1.token_for("email", "dave@acme.dev")
    assert v2.resolve(tok) is None


def test_stateless_cross_principal_isolation():
    """REGRESSION veil-7: stateless tokens must not decrypt across tenants (same master)."""
    os.environ["VEIL_STORE"] = "stateless"
    os.environ["VEIL_MASTER_KEY"] = "f" * 64
    importlib.reload(config_module)
    master = bytes.fromhex("f" * 64)
    ts = TenantTokenStores(master_key=master)
    alice_store = ts.for_principal("alice")
    bob_store = ts.for_principal("bob")
    assert isinstance(alice_store, StatelessStore)
    assert isinstance(bob_store, StatelessStore)
    v_alice = Vault(alice_store)
    v_bob = Vault(bob_store)
    tok = v_alice.token_for("email", "alice@acme.dev")
    assert tok.startswith("[[PII_EMAIL_")
    # Alice can resolve her own token
    assert v_alice.resolve(tok) == "alice@acme.dev"
    # Bob must NOT resolve Alice's token — different derived key
    assert v_bob.resolve(tok) is None
    # vice versa
    tok_bob = v_bob.token_for("email", "bob@acme.dev")
    assert v_alice.resolve(tok_bob) is None
    assert v_bob.resolve(tok_bob) == "bob@acme.dev"
    # same principal across TenantTokenStores instances still resolves (same derived key)
    ts2 = TenantTokenStores(master_key=master)
    alice2 = ts2.for_principal("alice")
    assert Vault(alice2).resolve(tok) == "alice@acme.dev"
    os.environ.pop("VEIL_STORE", None)
    os.environ.pop("VEIL_MASTER_KEY", None)
    importlib.reload(config_module)


def test_stateless_refuses_to_run_without_cryptography(monkeypatch):
    """REGRESSION: an earlier version of StatelessStore silently fell back to
    base64 + a truncated HMAC when `cryptography` wasn't installed. Base64 is
    not encryption - the real PII value sat in the token in plaintext,
    recoverable by anyone who saw it, with no warning at all. Construction
    must fail loudly instead of ever producing that token shape again."""

    from veil.store import stateless as stateless_module

    monkeypatch.setattr(stateless_module, "_HAS_CRYPTO", False)
    monkeypatch.setattr(stateless_module, "Fernet", None)
    with pytest.raises(RuntimeError, match="cryptography"):
        stateless_module.StatelessStore(master_key=b"k" * 32)


def test_tenant_store_falls_back_safely_and_loudly_without_cryptography(monkeypatch, caplog):
    """The fallback one layer up (TenantTokenStores) must land on the
    always-safe in-memory store - never a store that puts plaintext in a
    token - and must log the fact so a multi-replica deployment doesn't fail
    silently."""
    import logging

    from veil.store import stateless as stateless_module

    monkeypatch.setattr(stateless_module, "_HAS_CRYPTO", False)
    monkeypatch.setattr(stateless_module, "Fernet", None)

    os.environ["VEIL_STORE"] = "stateless"
    os.environ["VEIL_MASTER_KEY"] = "9" * 64
    importlib.reload(config_module)
    try:
        ts = TenantTokenStores(master_key=bytes.fromhex("9" * 64))
        with caplog.at_level(logging.WARNING, logger="veil.proxy"):
            store = ts.for_principal("dave")
        assert isinstance(store, (TokenStore, MemStore))
        assert not isinstance(store, StatelessStore)
        assert any("stateless" in r.message.lower() for r in caplog.records)

        # And critically: the fallback store never leaks the plaintext into
        # the token, unlike the bug this guards against.
        v = Vault(store)
        tok = v.token_for("email", "dave@acme.dev")
        assert "dave" not in tok and "acme" not in tok
    finally:
        os.environ.pop("VEIL_STORE", None)
        os.environ.pop("VEIL_MASTER_KEY", None)
        importlib.reload(config_module)


def test_config_typed():
    os.environ["VEIL_STORE"] = "memory"
    os.environ["VEIL_REDIS_URL"] = "redis://example:6379/1"
    importlib.reload(config_module)
    assert config_module.redis_url() == "redis://example:6379/1"
    os.environ["VEIL_STORE"] = "invalid"
    importlib.reload(config_module)
    assert config_module.store_backend() == "memory"
    for k in ["VEIL_STORE", "VEIL_REDIS_URL"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
