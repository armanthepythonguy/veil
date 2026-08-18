"""Tenant-isolated vault tests."""
import importlib
import os

import pytest
from fastapi.testclient import TestClient

from veil import app as app_module
from veil import auth as auth_module
from veil import config as config_module
from veil.policy import Policy
from veil.vault import Vault


@pytest.fixture(autouse=True)
def _reset():
    for k in ["VEIL_API_KEYS", "VEIL_API_KEYS_FILE", "VEIL_MASTER_KEY", "VEIL_VAULT_MAX_PER_TENANT"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    auth_module._reset_store()
    auth_module.reload_store()
    app_module.reload_policy(Policy())
    app_module.tenant_stores.clear()
    app_module.audit.reset()
    app_module.audit.log_path = None
    yield
    for k in ["VEIL_API_KEYS", "VEIL_API_KEYS_FILE", "VEIL_MASTER_KEY", "VEIL_VAULT_MAX_PER_TENANT"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    auth_module._reset_store()


def _client_with_keys():
    os.environ["VEIL_API_KEYS"] = "alice:veil_alice_123,bob:veil_bob_456"
    importlib.reload(config_module)
    auth_module.reload_store()
    c = TestClient(app_module.app)
    return c


def test_same_pii_gets_different_tokens_per_tenant():
    _client_with_keys()  # sets up VEIL_API_KEYS env for this test
    # we test vault directly for determinism
    alice = auth_module.get_store().authenticate("veil_alice_123")
    bob = auth_module.get_store().authenticate("veil_bob_456")
    assert alice and bob and alice.id != bob.id
    a_store = app_module.tenant_stores.for_principal(alice.id)
    b_store = app_module.tenant_stores.for_principal(bob.id)
    v_a = Vault(a_store)
    v_b = Vault(b_store)
    t_a = v_a.token_for("email", "user@acme.dev")
    t_b = v_b.token_for("email", "user@acme.dev")
    assert t_a != t_b, "same value must map to different tokens per tenant (HKDF)"
    assert v_a.resolve(t_a) == "user@acme.dev"
    assert v_b.resolve(t_b) == "user@acme.dev"
    assert v_b.resolve(t_a) is None
    assert v_a.resolve(t_b) is None


def test_proxy_isolation_via_http(monkeypatch):
    c = _client_with_keys()
    import json

    cap_a, cap_b = {}, {}

    async def fake_a(m, url, headers, body):
        cap_a["body"] = body
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake_a)
    c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": "mail user@acme.dev"}]},
        headers={"Authorization": "Bearer veil_alice_123"},
    )
    tok_a = cap_a["body"].decode()
    assert "user@acme.dev" not in tok_a
    assert "[[PII_EMAIL_" in tok_a

    async def fake_b(m, url, headers, body):
        cap_b["body"] = body
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake_b)
    c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": "mail user@acme.dev"}]},
        headers={"Authorization": "Bearer veil_bob_456"},
    )
    tok_b = cap_b["body"].decode()
    assert tok_a != tok_b


def test_master_key_stability():
    os.environ["VEIL_MASTER_KEY"] = "a" * 64
    os.environ["VEIL_API_KEYS"] = "alice:veil_stable_1"
    importlib.reload(config_module)
    auth_module.reload_store()
    # re-create tenant stores with same master
    # need to clear and recreate
    app_module.tenant_stores.clear()
    # tenant_stores master is from import time; for test we verify HKDF directly
    from veil.vault import _derive_key

    k1 = _derive_key(bytes.fromhex("a" * 64), "alice")
    k2 = _derive_key(bytes.fromhex("a" * 64), "alice")
    assert k1 == k2
    k3 = _derive_key(bytes.fromhex("a" * 64), "bob")
    assert k1 != k3


def test_o1_evict():
    # ensure eviction O(1) via reverse map doesn't lose data
    from veil.vault import TokenStore

    s = TokenStore(max_entries=2)
    t1 = s.token_for("email", "a@a.dev")
    t2 = s.token_for("email", "b@b.dev")
    t3 = s.token_for("email", "c@c.dev")
    assert len(s) == 2
    # t1 evicted
    assert s.resolve(t1) is None
    assert s.resolve(t2) is not None
    assert s.resolve(t3) is not None
    # _token_to_key should match size
    assert len(s._by_token) == len(s._token_to_key) == 2


def test_stream_enabled_uses_per_tenant_not_global(monkeypatch):
    c = _client_with_keys()

    async def fake_stream(m, url, headers, body):
        class FakeStream:
            status_code = 200
            headers = {"content-type": "text/event-stream"}

            async def aiter_bytes(self):
                yield b'data: {"t":"hi"}\n\n'

        class FakeCtx:
            async def __aexit__(self, *a):
                return False

        return FakeCtx(), FakeStream()

    monkeypatch.setattr(app_module, "open_stream", fake_stream)

    async def _fake_buf(m, url, headers, body):
        return 200, {"content-type": "application/json"}, b"{}"

    monkeypatch.setattr(app_module, "send_buffered", _fake_buf)
    c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": "mail alice@acme.dev"}]},
        headers={"Authorization": "Bearer veil_alice_123"},
    )
    # bob has empty vault; streaming response with no tokens should not attempt restore
    # but should still succeed 200
    with c.stream(
        "POST",
        "/v1/messages",
        json={"messages": [{"role": "user", "content": "hi"}], "stream": True},
        headers={"Authorization": "Bearer veil_bob_456"},
    ) as r:
        assert r.status_code == 200
