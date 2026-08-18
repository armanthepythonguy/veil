"""Phase 1 auth tests: bearer, hashed-at-rest, file, X-Veil fallback, solo compat."""
import hashlib
import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from veil import app as app_module
from veil import auth as auth_module
from veil import config as config_module
from veil.policy import Policy


@pytest.fixture(autouse=True)
def _solo_cleanup():
    # clean before
    for k in list(os.environ.keys()):
        if k.startswith("VEIL_API_KEYS") or k == "VEIL_ADMIN_TOKEN" or k == "VEIL_MASTER_KEY":
            os.environ.pop(k, None)
    import importlib

    importlib.reload(config_module)
    auth_module._reset_store()
    auth_module.reload_store()
    yield
    # restore solo state after each test
    for k in list(os.environ.keys()):
        if k.startswith("VEIL_API_KEYS") or k == "VEIL_ADMIN_TOKEN" or k == "VEIL_MASTER_KEY":
            os.environ.pop(k, None)
    importlib.reload(config_module)
    auth_module._reset_store()
    auth_module.reload_store()


def _client():
    app_module.reload_policy(Policy())
    app_module.tenant_stores.clear()
    app_module.audit.reset()
    app_module.audit.log_path = None
    return TestClient(app_module.app)


def test_metrics_requires_auth_when_keys_set():
    """REGRESSION: /metrics and /veil/metrics had no auth check at all, even
    in shared mode - unauthenticated callers could read aggregate finding
    counts by type across every tenant. Only /veil/health is a deliberate
    no-auth exception (liveness probe); metrics is not."""
    os.environ["VEIL_API_KEYS"] = "alice:veil_metrics_tok"
    import importlib

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()
    assert c.get("/metrics").status_code == 401
    assert c.get("/veil/metrics").status_code == 401
    assert c.get("/metrics", headers={"X-Veil-Api-Key": "veil_metrics_tok"}).status_code == 200


def test_health_open_without_auth():
    os.environ["VEIL_API_KEYS"] = "alice:veil_test_token_1"
    import importlib

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()
    assert c.get("/veil/health").status_code == 200


def test_stats_requires_auth_when_keys_set():
    os.environ["VEIL_API_KEYS"] = "alice:veil_test_token_1"
    import importlib

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()
    assert c.get("/veil/stats").status_code == 401
    assert c.get("/veil/stats", headers={"Authorization": "Bearer bad"}).status_code == 401
    assert c.get("/veil/stats", headers={"Authorization": "Bearer veil_test_token_1"}).status_code == 200


def test_proxy_requires_auth(monkeypatch):
    os.environ["VEIL_API_KEYS"] = "alice:veil_test_token_1"
    import importlib
    import json

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()

    async def fake(m, url, headers, body):
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    # no auth
    assert c.post("/v1/messages", json={"messages": []}).status_code == 401
    # valid
    r = c.post("/v1/messages", json={"messages": []}, headers={"Authorization": "Bearer veil_test_token_1"})
    assert r.status_code == 200


def test_hashed_at_rest():
    plain = "veil_hashed_token_xyz"
    h = hashlib.sha256(plain.encode()).hexdigest()
    os.environ["VEIL_API_KEYS"] = f"sha256:{h}"
    import importlib

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()
    assert c.get("/veil/stats", headers={"Authorization": f"Bearer {plain}"}).status_code == 200
    assert c.get("/veil/stats", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_api_keys_file():
    with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
        f.write("bob:veil_file_tok_1\n")
        f.write("# comment\n")
        f.write("veil_file_tok_2\n")
        fname = f.name
    try:
        os.environ.pop("VEIL_API_KEYS", None)
        os.environ["VEIL_API_KEYS_FILE"] = fname
        import importlib

        importlib.reload(config_module)
        auth_module.reload_store()
        c = _client()
        assert c.get("/veil/stats", headers={"Authorization": "Bearer veil_file_tok_1"}).status_code == 200
        assert c.get("/veil/stats", headers={"Authorization": "Bearer veil_file_tok_2"}).status_code == 200
    finally:
        Path(fname).unlink(missing_ok=True)


def test_x_veil_fallback_header(monkeypatch):
    os.environ["VEIL_API_KEYS"] = "alice:veil_x_header_tok"
    import importlib
    import json

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()
    assert c.get("/veil/stats", headers={"X-Veil-Api-Key": "veil_x_header_tok"}).status_code == 200
    # also proxy
    async def fake(m, url, headers, body):
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    assert c.post("/v1/messages", json={"messages": []}, headers={"X-Veil-Api-Key": "veil_x_header_tok"}).status_code == 200


def test_openai_wire_protocol_does_not_collide_with_veil_auth(monkeypatch):
    """Regression: Codex and OpenCode's openai-compatible provider put the
    real OPENAI_API_KEY in `Authorization: Bearer <key>` - the *same* header
    OpenAI's own wire protocol uses. If Veil auth naively treated any Bearer
    token as its own credential, turning auth on would 401 every request
    from those two tools, because their real provider key would never match
    Veil's key store. The provider key must sail through untouched, with the
    separate X-Veil-Api-Key header used for Veil's own auth."""
    os.environ["VEIL_API_KEYS"] = "alice:veil_openai_collision_tok"
    import importlib
    import json

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()

    captured = {}

    async def fake(m, url, headers, body):
        captured["headers"] = headers
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)

    # The exact shape Codex/OpenCode send: their real OpenAI key in
    # Authorization, Veil's key in the dedicated header.
    r = c.post(
        "/v1/responses",
        json={"input": "hi"},
        headers={
            "Authorization": "Bearer sk-proj-realOpenAIKeyNotVeils1234567890",
            "X-Veil-Api-Key": "veil_openai_collision_tok",
        },
    )
    assert r.status_code == 200
    # And the provider key reached the upstream unmodified - Veil must never
    # swallow or rewrite the credential the tool actually authenticates with.
    assert captured["headers"]["authorization"] == "Bearer sk-proj-realOpenAIKeyNotVeils1234567890"
    assert "x-veil-api-key" not in captured["headers"]


def test_authorization_only_accepted_as_veil_auth_with_the_veil_prefix(monkeypatch):
    """A bare Authorization: Bearer that is NOT veil_-prefixed must never be
    mistaken for a Veil credential - it's read as a (failed) auth attempt
    only when the token looks like one Veil actually issued."""
    os.environ["VEIL_API_KEYS"] = "alice:veil_prefix_check_tok"
    import importlib

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()

    # Looks like a provider key, not a Veil token -> treated as "no Veil
    # credential presented" (401), not "wrong Veil credential" - either way
    # it must not be forwarded as if it had authenticated.
    r = c.get("/veil/stats", headers={"Authorization": "Bearer sk-proj-someOpenAIKey"})
    assert r.status_code == 401

    # The real veil_-prefixed token still works over Authorization (Claude
    # Code's non-OAuth flow doesn't put anything in this header, so it's
    # free there).
    r = c.get("/veil/stats", headers={"Authorization": "Bearer veil_prefix_check_tok"})
    assert r.status_code == 200


def test_x_veil_api_key_wins_even_when_authorization_is_also_present(monkeypatch):
    """X-Veil-Api-Key must be checked first, unconditionally - not as a
    fallback only reached when Authorization is absent."""
    os.environ["VEIL_API_KEYS"] = "alice:veil_priority_tok"
    import importlib

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()

    r = c.get(
        "/veil/stats",
        headers={"Authorization": "Bearer garbage-not-a-veil-token", "X-Veil-Api-Key": "veil_priority_tok"},
    )
    assert r.status_code == 200


def test_solo_loopback_bypass_when_no_keys(monkeypatch):
    os.environ.pop("VEIL_API_KEYS", None)
    os.environ.pop("VEIL_API_KEYS_FILE", None)
    import importlib
    import json

    importlib.reload(config_module)
    auth_module._reset_store()
    auth_module.reload_store()
    # host is 127.0.0.1 by default, shared_mode false
    assert not config_module.shared_mode()
    c = _client()

    async def fake(m, url, headers, body):
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    # no auth needed
    assert c.get("/veil/stats").status_code == 200
    assert c.post("/v1/messages", json={"messages": []}).status_code == 200


def test_veil_auth_not_forwarded(monkeypatch):
    os.environ["VEIL_API_KEYS"] = "alice:veil_forward_test"
    import importlib
    import json

    importlib.reload(config_module)
    auth_module.reload_store()
    c = _client()

    captured = {}

    async def fake(m, url, headers, body):
        captured["headers"] = headers
        return 200, {"content-type": "application/json"}, json.dumps({"ok": 1}).encode()

    monkeypatch.setattr(app_module, "send_buffered", fake)
    # also patch stream to avoid unused
    c.post(
        "/v1/messages",
        json={"messages": []},
        headers={"Authorization": "Bearer veil_forward_test", "x-api-key": "sk-provider-123"},
    )
    hdrs = {k.lower(): v for k, v in captured.get("headers", {}).items()}
    assert "x-api-key" in hdrs and hdrs["x-api-key"] == "sk-provider-123"
    # veil bearer stripped
    assert not any("veil_forward_test" in v for v in hdrs.values())
    assert "x-veil-api-key" not in hdrs
