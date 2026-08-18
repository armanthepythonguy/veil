"""End-to-end proxy behaviour.

The load-bearing assertion in this file is ``FAKE_* not in upstream.sent``:
whatever else changes, the secret must not appear in the bytes that left the
machine. Everything else is about not breaking the tools while doing it.
"""
import json

import pytest
from conftest import FAKE_ANTHROPIC, FAKE_OPENAI, VALID_CARD, VALID_SSN

from veil import app as app_module
from veil.policy import Policy


# --- routing -----------------------------------------------------------------
@pytest.mark.parametrize("path,expected_host", [
    ("/v1/messages", "https://api.anthropic.com/v1/messages"),                  # Claude Code
    ("/v1/responses", "https://api.openai.com/v1/responses"),                   # Codex
    ("/v1/chat/completions", "https://api.openai.com/v1/chat/completions"),     # OpenCode
    ("/v1/messages/count_tokens", "https://api.anthropic.com/v1/messages/count_tokens"),
    ("/v1/embeddings", "https://api.openai.com/v1/embeddings"),
])
def test_one_port_routes_every_tool(client, upstream, path, expected_host):
    """A single Veil instance serves all three tools at once: the upstream is
    chosen from the request path, not from a per-vendor process."""
    client.post(path, json={"messages": [{"role": "user", "content": "hi"}]})
    assert upstream.url == expected_host


def test_explicit_prefix_pins_the_provider(client, upstream):
    client.post("/anthropic/v1/messages", json={"messages": []})
    assert upstream.url == "https://api.anthropic.com/v1/messages"


def test_anthropic_headers_disambiguate_an_unknown_path(client, upstream):
    client.post("/v1/models", json={}, headers={"anthropic-version": "2023-06-01"})
    assert upstream.url.startswith("https://api.anthropic.com")


def test_encoded_path_traversal_is_rejected(client, upstream):
    r = client.post("/v1/%2e%2e/messages", json={"messages": []})
    assert r.status_code == 400
    assert upstream.body is None


def test_query_string_is_preserved(client, upstream):
    client.get("/v1/models?limit=5")
    assert upstream.url.endswith("?limit=5")


def test_auth_headers_are_forwarded_untouched(client, upstream):
    """Veil redacts the prompt, never the credential the tool needs to
    authenticate with the real API."""
    client.post("/v1/messages", json={"messages": []},
                headers={"x-api-key": "user-real-key", "anthropic-version": "2023-06-01"})
    assert upstream.headers["x-api-key"] == "user-real-key"
    assert upstream.headers["anthropic-version"] == "2023-06-01"
    assert "accept-encoding" not in {k.lower() for k in upstream.headers}


# --- redaction ---------------------------------------------------------------
def test_secret_never_reaches_upstream(client, upstream):
    client.post("/v1/messages", json={
        "model": "claude-sonnet-4-5",
        "messages": [{"role": "user", "content": f"deploy with OPENAI_API_KEY={FAKE_OPENAI}"}],
    })
    assert FAKE_OPENAI not in upstream.sent
    assert "[[REDACTED_OPENAI_KEY]]" in upstream.sent


def test_pii_is_masked_out_and_restored_on_the_way_back(client, upstream):
    upstream.reply = {"content": [{"type": "text", "text": "I will mail [[PII_EMAIL_PLACEHOLDER]]"}]}

    r = client.post("/v1/messages", json={
        "messages": [{"role": "user", "content": "mail jane@acme.dev about the invoice"}],
    })
    sent = upstream.sent
    assert "jane@acme.dev" not in sent
    token = json.loads(sent)["messages"][0]["content"].split("mail ")[1].split(" about")[0]
    assert token.startswith("[[PII_EMAIL_")

    # Now replay what the model would actually say, using the real token.
    upstream.reply = {"content": [{"type": "text", "text": f"I will mail {token}"}]}
    r = client.post("/v1/messages", json={"messages": [{"role": "user", "content": "mail jane@acme.dev"}]})
    assert "jane@acme.dev" in r.text
    assert "[[PII_" not in r.text


def test_tokens_stay_stable_across_turns(client, upstream):
    """Turn two of a conversation must produce byte-identical placeholders, or
    every Anthropic prompt-cache prefix misses and the user pays for it."""
    payload = {"messages": [{"role": "user", "content": f"card {VALID_CARD} ssn {VALID_SSN}"}]}
    client.post("/v1/messages", json=payload)
    first = upstream.sent
    client.post("/v1/messages", json=payload)
    assert upstream.sent == first


def test_codex_responses_payload(client, upstream):
    client.post("/v1/responses", json={
        "model": "gpt-5.1-codex",
        "instructions": "you are a coding agent",
        "input": [{"type": "message", "role": "user",
                   "content": [{"type": "input_text", "text": f"key {FAKE_ANTHROPIC}"}]}],
        "stream": False,
    })
    assert FAKE_ANTHROPIC not in upstream.sent
    assert "[[REDACTED_ANTHROPIC_KEY]]" in upstream.sent
    assert json.loads(upstream.sent)["model"] == "gpt-5.1-codex"


def test_non_json_bodies_pass_through_untouched(client, upstream):
    raw = b"--boundary\r\nContent-Disposition: form-data\r\n\r\nbinary\r\n--boundary--"
    client.post("/v1/files", content=raw, headers={"content-type": "multipart/form-data; boundary=boundary"})
    assert upstream.body == raw


def test_malformed_json_is_forwarded_rather_than_dropped(client, upstream):
    client.post("/v1/messages", content=b"{not json", headers={"content-type": "application/json"})
    assert upstream.body == b"{not json"


def test_upstream_status_and_headers_are_mirrored(client, upstream):
    upstream.status = 429
    upstream.reply = {"error": {"message": "rate limited"}}
    r = client.post("/v1/messages", json={"messages": []})
    assert r.status_code == 429
    assert r.json()["error"]["message"] == "rate limited"


# --- streaming ---------------------------------------------------------------
def test_streaming_response_is_unmasked(client, upstream):
    client.post("/v1/messages", json={"messages": [{"role": "user", "content": "mail jane@acme.dev"}]})
    token = json.loads(upstream.sent)["messages"][0]["content"].split("mail ")[1]

    # Split the token across SSE chunks, which is what actually happens.
    body = f'data: {{"delta":{{"text":"writing to {token}"}}}}\n\n'
    cut = body.index(token) + 6
    upstream.chunks = [body[:cut].encode(), body[cut:].encode()]

    with client.stream("POST", "/v1/messages",
                       json={"messages": [{"role": "user", "content": "mail jane@acme.dev"}],
                             "stream": True}) as r:
        received = b"".join(r.iter_bytes()).decode()
    assert "jane@acme.dev" in received
    assert "[[PII_" not in received


def test_streaming_preserves_upstream_status(client, upstream):
    upstream.chunks = [b"data: {}\n\n"]
    with client.stream("POST", "/v1/responses", json={"input": "hi", "stream": True}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")


# --- modes -------------------------------------------------------------------
def test_block_mode_fails_closed_and_forwards_nothing(client, upstream):
    app_module.reload_policy(Policy(mode="block"))
    r = client.post("/v1/messages", json={"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]})
    assert r.status_code == 403
    assert upstream.body is None, "a blocked request must never be forwarded"


def test_block_response_uses_the_upstream_error_dialect(client, upstream):
    app_module.reload_policy(Policy(mode="block"))

    anthropic = client.post("/v1/messages",
                            json={"messages": [{"role": "user", "content": f"k {FAKE_OPENAI}"}]}).json()
    assert anthropic["type"] == "error" and anthropic["error"]["type"] == "invalid_request_error"

    openai = client.post("/v1/responses", json={"input": f"k {FAKE_OPENAI}"}).json()
    assert openai["error"]["type"] == "veil_blocked"

    # Neither dialect may echo the secret it just refused.
    assert FAKE_OPENAI not in json.dumps(anthropic) + json.dumps(openai)


def test_named_rules_block_even_in_redact_mode(client, upstream):
    app_module.reload_policy(Policy(mode="redact", block_rules=("private_key_block",)))
    r = client.post("/v1/messages", json={
        "messages": [{"role": "user", "content": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}]})
    assert r.status_code == 403
    assert upstream.body is None


def test_alert_mode_observes_without_modifying(client, upstream):
    app_module.reload_policy(Policy(mode="alert"))
    client.post("/v1/messages", json={"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]})
    assert FAKE_OPENAI in upstream.sent, "alert mode is observe-only by definition"
    assert app_module.audit.snapshot()["leaks_caught"] == 1


def test_off_mode_is_a_plain_proxy(client, upstream):
    app_module.reload_policy(Policy(mode="off"))
    client.post("/v1/messages", json={"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]})
    assert FAKE_OPENAI in upstream.sent
    assert app_module.audit.snapshot()["leaks_caught"] == 0


# --- control plane -----------------------------------------------------------
def test_control_endpoints_are_not_proxied(client, upstream):
    assert client.get("/veil/health").json()["ok"] is True
    assert "requests" in client.get("/veil/stats").json()
    assert client.get("/veil/policy").json()["mode"] == "redact"
    assert client.get("/veil/rules").json()["count"] >= 60
    assert "<title>Veil</title>" in client.get("/veil/").text
    assert upstream.url is None


def test_stats_and_events_record_hints_only(client, upstream):
    client.post("/v1/messages", json={
        "messages": [{"role": "user", "content": f"key {FAKE_OPENAI} card {VALID_CARD}"}]})
    stats = client.get("/veil/stats").json()
    assert stats["leaks_caught"] == 2
    assert stats["by_type"]["openai_key"] == 1
    assert stats["by_category"] == {"secret": 1, "pii": 1}
    assert stats["by_provider"] == {"anthropic": 1}

    body = client.get("/veil/events").text
    assert FAKE_OPENAI not in body and VALID_CARD.replace(" ", "") not in body


def test_reset_clears_counters_and_vault(client, upstream):
    client.post("/v1/messages", json={"messages": [{"role": "user", "content": "mail jane@acme.dev"}]})
    assert client.get("/veil/health").json()["vault_entries"] == 1
    client.post("/veil/reset")
    assert client.get("/veil/stats").json()["requests"] == 0
    assert client.get("/veil/health").json()["vault_entries"] == 0
