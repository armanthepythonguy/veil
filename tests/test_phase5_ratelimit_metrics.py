"""Phase 5 rate limiting + metrics + logging tests."""
import importlib
import os

import pytest
from fastapi.testclient import TestClient

from veil import app as app_module
from veil import auth as auth_module
from veil import config as config_module
from veil.policy import Policy


@pytest.fixture(autouse=True)
def _reset():
    for k in ["VEIL_RATE_LIMIT_RPS", "VEIL_RATE_LIMIT_BURST", "VEIL_MAX_CONCURRENT", "VEIL_API_KEYS", "VEIL_LOG_FORMAT"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    auth_module._reset_store()
    auth_module.reload_store()
    app_module.reload_policy(Policy())
    app_module.tenant_stores.clear()
    app_module.audit.reset()
    app_module.audit.log_path = None
    # reset limiter
    import veil.ratelimit as rl

    rl._limiter = None
    rl._semaphore = None
    yield
    for k in ["VEIL_RATE_LIMIT_RPS", "VEIL_RATE_LIMIT_BURST", "VEIL_MAX_CONCURRENT", "VEIL_API_KEYS", "VEIL_LOG_FORMAT"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    import veil.ratelimit as rl2

    rl2._limiter = None
    rl2._semaphore = None


def test_rate_limit_429(monkeypatch):
    os.environ["VEIL_API_KEYS"] = "alice:veil_alice_rl"
    os.environ["VEIL_RATE_LIMIT_RPS"] = "1"
    os.environ["VEIL_RATE_LIMIT_BURST"] = "1"
    importlib.reload(config_module)
    auth_module.reload_store()
    import veil.ratelimit as rl

    rl._limiter = None
    c = TestClient(app_module.app)

    async def fake(m, url, headers, body):
        import json

        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    # first request ok
    r1 = c.post("/v1/messages", json={"messages": []}, headers={"Authorization": "Bearer veil_alice_rl"})
    assert r1.status_code == 200
    # second immediate should be 429 (burst 1, rps 1)
    r2 = c.post("/v1/messages", json={"messages": []}, headers={"Authorization": "Bearer veil_alice_rl"})
    assert r2.status_code == 429
    assert "Retry-After" in r2.headers
    assert r2.json()["error"]["type"] == "veil_rate_limited"


def test_metrics_endpoint():
    c = TestClient(app_module.app)
    # metrics is open (no auth required for Prometheus)
    r = c.get("/metrics")
    assert r.status_code == 200
    assert "veil_requests_total" in r.text
    assert "veil_uptime_seconds" in r.text
    # also via /veil/metrics with auth when shared
    os.environ["VEIL_API_KEYS"] = "alice:veil_alice_m"
    importlib.reload(config_module)
    auth_module.reload_store()
    r = c.get("/veil/metrics", headers={"Authorization": "Bearer veil_alice_m"})
    assert r.status_code == 200
    assert "veil_requests_total" in r.text


def test_body_size_guard(monkeypatch):
    os.environ["VEIL_API_KEYS"] = "alice:veil_alice_body"
    os.environ["VEIL_MAX_BODY_BYTES"] = "10"
    importlib.reload(config_module)
    auth_module.reload_store()
    c = TestClient(app_module.app)
    # body larger than 10 bytes should be 413
    big = "x" * 20
    r = c.post(
        "/v1/messages",
        json={"messages": [{"role": "user", "content": big}]},
        headers={"Authorization": "Bearer veil_alice_body"},
    )
    assert r.status_code == 413
    assert r.json()["error"]["type"] == "veil_payload_too_large"
    for k in ["VEIL_MAX_BODY_BYTES", "VEIL_API_KEYS"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
