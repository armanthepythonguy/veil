"""Vault behaviour and body-shape coverage.

The body walk is the part most likely to silently regress - a provider adds a
field, and prompts start flowing through it unredacted. So the request shapes
of all three target tools are pinned here as literal fixtures.
"""
from conftest import FAKE_OPENAI, VALID_CARD

from veil.policy import Policy
from veil.redactor import Redactor
from veil.vault import TokenStore, Vault


def redact(body, policy=None):
    r = Redactor(policy or Policy())
    vault = Vault(TokenStore())
    events = []
    return r.redact_body(body, vault, events), vault, events


# --- vault -------------------------------------------------------------------
def test_tokens_are_stable_for_the_same_value():
    """An agent replays the whole conversation every turn. If the token for one
    email changed between turns, the model would lose referential identity and
    every prompt-cache prefix would miss."""
    store = TokenStore()
    a = Vault(store).token_for("email", "jane@acme.dev")
    b = Vault(store).token_for("email", "jane@acme.dev")
    assert a == b


def test_different_values_get_different_tokens():
    store = TokenStore()
    v = Vault(store)
    assert v.token_for("email", "jane@acme.dev") != v.token_for("email", "john@acme.dev")


def test_tokens_do_not_leak_the_plaintext():
    v = Vault(TokenStore())
    token = v.token_for("email", "jane@acme.dev")
    assert "jane" not in token and "acme" not in token
    assert token.startswith("[[PII_EMAIL_") and token.endswith("]]")


def test_token_is_keyed_so_two_installs_disagree():
    a = Vault(TokenStore()).token_for("email", "jane@acme.dev")
    b = Vault(TokenStore()).token_for("email", "jane@acme.dev")
    assert a != b, "tokens must be keyed, not a plain hash of the value"


def test_restore_round_trips():
    v = Vault(TokenStore())
    token = v.token_for("email", "jane@acme.dev")
    assert v.restore(f"I emailed {token} about it") == "I emailed jane@acme.dev about it"


def test_restore_leaves_unknown_tokens_alone():
    v = Vault(TokenStore())
    assert v.restore("[[PII_EMAIL_ZZZZZZ]]") == "[[PII_EMAIL_ZZZZZZ]]"


def test_store_evicts_but_stays_consistent():
    store = TokenStore(max_entries=3)
    tokens = [store.token_for("email", f"user{i}@acme.dev") for i in range(5)]
    assert len(store) == 3
    assert store.resolve(tokens[-1]) == "user4@acme.dev"
    assert store.resolve(tokens[0]) is None


# --- request shapes ----------------------------------------------------------
def test_anthropic_messages_shape():
    """Claude Code: /v1/messages with system blocks and structured content."""
    body, _, events = redact({
        "model": "claude-sonnet-4-5",
        "system": [{"type": "text", "text": f"Deploy key {FAKE_OPENAI}"}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "mail jane@acme.dev"}]},
            {"role": "assistant", "content": "sure"},
        ],
    })
    assert FAKE_OPENAI not in str(body)
    assert "jane@acme.dev" not in str(body)
    assert body["model"] == "claude-sonnet-4-5"
    assert {e["type"] for e in events} == {"openai_key", "email"}


def test_openai_responses_shape():
    """Codex: /v1/responses, wire_api = responses."""
    body, _, _ = redact({
        "model": "gpt-5.1-codex",
        "instructions": f"never print {FAKE_OPENAI}",
        "input": [
            {"type": "message", "role": "user",
             "content": [{"type": "input_text", "text": f"card {VALID_CARD}"}]},
            {"type": "function_call_output", "call_id": "fc_1",
             "output": "customer jane@acme.dev paid"},
        ],
    })
    dumped = str(body)
    assert FAKE_OPENAI not in dumped and VALID_CARD not in dumped and "jane@acme.dev" not in dumped
    assert body["input"][1]["call_id"] == "fc_1"


def test_openai_chat_completions_shape():
    """OpenCode via @ai-sdk/openai-compatible."""
    body, _, _ = redact({
        "model": "gpt-5.1",
        "messages": [{"role": "user", "content": [{"type": "text", "text": f"key {FAKE_OPENAI}"}]}],
    })
    assert FAKE_OPENAI not in str(body)


def test_tool_results_are_redacted():
    """A tool_result is where a file's contents enter the prompt - it is the
    single most likely place for a real .env to leak."""
    body, _, events = redact({
        "messages": [{
            "role": "user",
            "content": [{
                "type": "tool_result",
                "tool_use_id": "toolu_1",
                "content": [{"type": "text", "text": f"OPENAI_API_KEY={FAKE_OPENAI}"}],
            }],
        }],
    })
    assert FAKE_OPENAI not in str(body)
    assert body["messages"][0]["content"][0]["tool_use_id"] == "toolu_1"
    assert any(e["type"] == "openai_key" for e in events)


def test_tool_schemas_are_left_alone():
    """Rewriting a tool definition breaks function calling. Descriptions are
    author-written and never carry the user's secrets."""
    tools = [{
        "name": "send_email",
        "description": "Send mail. Example: support@example.com",
        "input_schema": {"type": "object", "properties": {"to": {"type": "string"}}},
    }]
    body, _, _ = redact({"tools": tools, "messages": [{"role": "user", "content": "hi"}]})
    assert body["tools"] == tools


def test_base64_image_blobs_are_skipped():
    blob = "iVBORw0KGgoAAAANSUhEUg" + "A" * 4000
    body, _, events = redact({
        "messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": blob}},
        ]}],
    })
    assert body["messages"][0]["content"][0]["source"]["data"] == blob
    assert events == []


def test_kubeconfig_client_key_data_is_redacted():
    """REGRESSION: client-key-data is a base64-encoded PEM private key by the
    kubeconfig spec. No regex in this codebase can match a PEM header once
    it's been base64-encoded - the literal string "-----BEGIN...KEY-----"
    turns into unrecognizable base64 gibberish. Not skipping the field (the
    binary-blob length heuristic) is necessary but not sufficient; it has to
    actually be decoded and checked, or a pasted kubeconfig's private key
    reaches the model completely unredacted."""
    import base64

    fake_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    b64_pem = base64.b64encode(fake_pem.encode()).decode()

    body, _, events = redact({
        "messages": [{"role": "user", "content": "help me debug this kubeconfig"}],
        "kubeconfig": {"users": [{"user": {"client-key-data": b64_pem}}]},
    })

    redacted_value = body["kubeconfig"]["users"][0]["user"]["client-key-data"]
    assert redacted_value == "[[REDACTED_KUBERNETES_KEY]]"
    assert b64_pem not in str(body)
    assert fake_pem not in str(body)
    assert any(e["type"] == "kubernetes_pem_key" for e in events)
    # Never derive a hint from the decoded secret material.
    assert all(e.get("hint") in (None, "***") for e in events if e["type"] == "kubernetes_pem_key")


def test_kubeconfig_fields_without_a_pem_marker_are_scanned_normally():
    """A short or non-base64 value under the same key name must not be
    silently exempted either way - it still goes through ordinary scanning."""
    body, _, events = redact({
        "kubeconfig": {"users": [{"user": {"client-certificate-data": f"key {FAKE_OPENAI}"}}]},
    })
    assert FAKE_OPENAI not in str(body)
    assert any(e["type"] == "openai_key" for e in events)


def test_unknown_future_fields_are_still_scanned():
    """The walk is shape-agnostic on purpose: a field a provider ships tomorrow
    must not become a hole."""
    body, _, events = redact({"some_new_field": {"nested": [f"key {FAKE_OPENAI}"]}})
    assert FAKE_OPENAI not in str(body)
    assert events and events[0]["path"] == "some_new_field.nested.0"


# --- posture -----------------------------------------------------------------
def test_secrets_are_one_way_by_default():
    body, vault, _ = redact({"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]})
    assert "[[REDACTED_OPENAI_KEY]]" in str(body)
    assert vault.minted == {}, "a one-way secret must not be restorable"


def test_secrets_can_be_made_reversible_on_request():
    body, vault, _ = redact(
        {"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]},
        Policy(reversible_secrets=True),
    )
    assert "[[SECRET_OPENAI_KEY_" in str(body)
    assert vault.restore(str(body)).count(FAKE_OPENAI) == 1


def test_events_never_carry_the_raw_value():
    _, _, events = redact({"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]})
    assert all(FAKE_OPENAI not in str(e) for e in events)
    assert events[0]["hint"] == f"{FAKE_OPENAI[:2]}…{FAKE_OPENAI[-2:]} (len {len(FAKE_OPENAI)})"


def test_scan_body_does_not_mutate():
    original = {"messages": [{"role": "user", "content": f"key {FAKE_OPENAI}"}]}
    events = Redactor(Policy()).scan_body(original)
    assert original["messages"][0]["content"] == f"key {FAKE_OPENAI}"
    assert len(events) == 1
