"""Audit principal/team attribution."""
import importlib
import json
import os

import pytest
from fastapi.testclient import TestClient

from veil import app as app_module
from veil import auth as auth_module
from veil import config as config_module
from veil.policy import Policy


@pytest.fixture(autouse=True)
def _reset():
    for k in ["VEIL_API_KEYS", "VEIL_API_KEYS_FILE"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    auth_module._reset_store()
    auth_module.reload_store()
    app_module.reload_policy(Policy())
    app_module.tenant_stores.clear()
    app_module.audit.reset()
    app_module.audit.log_path = None
    yield
    for k in ["VEIL_API_KEYS", "VEIL_API_KEYS_FILE"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    auth_module._reset_store()


def _client():
    os.environ["VEIL_API_KEYS"] = "alice:veil_alice_1,bob:veil_bob_2"
    importlib.reload(config_module)
    auth_module.reload_store()
    return TestClient(app_module.app)


def test_audit_carries_principal(monkeypatch):
    c = _client()

    async def fake(m, url, headers, body):
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    # trigger a finding (openai key)
    fake_key = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": f"key {fake_key}"}]},
        headers={"Authorization": "Bearer veil_alice_1"},
    )
    evts = app_module.audit.events(10)
    assert len(evts) == 1
    assert evts[0].get("principal") == "alice"
    # bob event
    c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": f"key {fake_key}"}]},
        headers={"Authorization": "Bearer veil_bob_2"},
    )
    evts = app_module.audit.events(10)
    assert evts[0].get("principal") == "bob"
    snap = app_module.audit.snapshot()
    assert snap["by_principal"]["alice"] == 1
    assert snap["by_principal"]["bob"] == 1


def test_stats_do_not_leak_other_tenants_traffic_volume(monkeypatch):
    """REGRESSION: a non-admin /veil/stats used to return the server-wide
    self.requests / self.bytes_scanned counters even in the "filtered"
    per-principal branch, so any authenticated-but-unprivileged tenant on a
    shared deployment could read the *entire* server's request volume, not
    just their own - a real cross-tenant information disclosure, even though
    it never exposed any PII/secret content."""
    c = _client()

    async def fake(m, url, headers, body):
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)

    # Bob sends far more traffic than Alice.
    for _ in range(9):
        c.post("/v1/messages", json={"messages": [{"role": "user", "content": "hi"}]},
               headers={"Authorization": "Bearer veil_bob_2"})
    c.post("/v1/messages", json={"messages": [{"role": "user", "content": "hi"}]},
           headers={"Authorization": "Bearer veil_alice_1"})

    alice_view = c.get("/veil/stats", headers={"Authorization": "Bearer veil_alice_1"}).json()
    assert alice_view["requests"] == 1, "Alice must see only her own request count, not the server total"

    admin_view = app_module.audit.snapshot()
    assert admin_view["requests"] == 10, "the unfiltered/admin view still sees everything"


def test_audit_hint_only_not_raw(monkeypatch):
    c = _client()

    async def fake(m, url, headers, body):
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    fake_key = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": f"key {fake_key}"}]},
        headers={"Authorization": "Bearer veil_alice_1"},
    )
    body = json.dumps(app_module.audit.events(10))
    assert fake_key not in body
    # hints should be present
    assert "hint" in body


def test_snapshot_filtered():
    _client()  # sets up VEIL_API_KEYS env for this test's shared-mode context
    import json as js

    async def fake(m, url, h, b):
        return 200, {"content-type": "application/json"}, js.dumps({"ok": 1}).encode()

    # monkeypatch not needed for direct audit call, but use direct
    app_module.audit.findings([{"type": "openai_key", "category": "secret", "label": "x", "hint": "sk..."}], "openai", "/v1/responses", principal="alice")
    app_module.audit.findings([{"type": "openai_key", "category": "secret", "label": "x", "hint": "sk..."}], "openai", "/v1/responses", principal="bob")
    snap_all = app_module.audit.snapshot()
    assert snap_all["by_principal"]["alice"] == 1
    snap_alice = app_module.audit.snapshot(principal_filter="alice")
    assert snap_alice["leaks_caught"] == 1
    assert snap_alice["by_principal"] == {"alice": 1}
