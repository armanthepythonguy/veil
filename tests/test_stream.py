"""Streaming un-masking.

Every target tool streams by default, so this path is the normal case, not an
edge case. Three ways a placeholder gets torn apart on the way back, all
covered here: a chunk boundary, a UTF-8 code-point boundary, and - the one that
actually happens with real models - an SSE event boundary, where the token is
spread across several deltas with JSON framing in between.
"""
import json

import pytest

from veil.stream import SSEUnmasker, StreamUnmasker
from veil.vault import TokenStore, Vault


@pytest.fixture
def vault():
    v = Vault(TokenStore())
    v.token_for("email", "jane@acme.dev")
    return v


def drain(unmasker, chunks) -> str:
    out = b"".join(unmasker.feed(c if isinstance(c, bytes) else c.encode()) for c in chunks)
    return (out + unmasker.flush()).decode("utf-8")


def token(vault) -> str:
    return next(iter(vault.minted))


def test_restores_a_token_inside_one_chunk(vault):
    t = token(vault)
    assert drain(StreamUnmasker(vault), [f"data: hello {t}\n\n"]) == "data: hello jane@acme.dev\n\n"


def test_restores_a_token_split_across_chunks(vault):
    t = token(vault)
    for cut in range(1, len(t)):
        u = StreamUnmasker(vault)
        assert drain(u, ["data: ", t[:cut], t[cut:], "\n\n"]) == "data: jane@acme.dev\n\n"


def test_restores_a_token_split_one_byte_at_a_time(vault):
    t = token(vault)
    assert drain(StreamUnmasker(vault), list(f"x{t}y")) == "xjane@acme.devy"


def test_multibyte_characters_survive_chunk_boundaries(vault):
    """Naive per-chunk .decode() turns every emoji in a model response into a
    replacement character. An incremental decoder is not optional."""
    payload = "data: shipped 🚀 déjà vu\n\n".encode()
    u = StreamUnmasker(vault)
    chunks = [payload[i:i + 3] for i in range(0, len(payload), 3)]
    assert drain(u, chunks) == "data: shipped 🚀 déjà vu\n\n"


def test_unknown_tokens_pass_through_untouched(vault):
    assert drain(StreamUnmasker(vault), ["[[PII_EMAIL_ZZZZZZ]]"]) == "[[PII_EMAIL_ZZZZZZ]]"


def test_disabled_unmasker_is_a_pure_passthrough(vault):
    u = StreamUnmasker(vault, enabled=False)
    assert u.feed(b"anything") == b"anything"
    assert u.flush() == b""


def test_counts_restorations(vault):
    t = token(vault)
    u = StreamUnmasker(vault)
    drain(u, [f"{t} and {t}"])
    assert u.restored == 2


def test_no_pending_token_means_no_buffering(vault):
    """Latency check: ordinary text must be emitted immediately, not held back
    behind a fixed-size carry window."""
    u = StreamUnmasker(vault)
    assert u.feed(b"data: hello world\n\n") == b"data: hello world\n\n"


def test_open_bracket_at_the_tail_is_held_back(vault):
    u = StreamUnmasker(vault)
    assert u.feed(b"text [[PII_EM") == b"text "
    rest = u.feed(token(vault)[len("[[PII_EM"):].encode())
    assert (rest + u.flush()).decode() == "jane@acme.dev"


# --- SSE: the case that actually happens --------------------------------------
def sse(text: str) -> str:
    payload = json.dumps({"type": "content_block_delta", "delta": {"type": "text_delta", "text": text}})
    return f"event: content_block_delta\ndata: {payload}\n\n"


def rendered(out: str) -> str:
    """Reassemble what the client would display from the SSE it received."""
    parts = []
    for block in out.split("\n\n"):
        for line in block.split("\n"):
            if not line.startswith("data:"):
                continue
            body = line[5:].strip()
            if body in ("", "[DONE]"):
                continue
            obj = json.loads(body)
            parts.append(
                obj.get("delta", {}).get("text", "") if isinstance(obj.get("delta"), dict)
                else obj.get("delta", "") if isinstance(obj.get("delta"), str)
                else obj.get("choices", [{}])[0].get("delta", {}).get("content", "")
            )
    return "".join(parts)


def test_sse_token_split_across_events_is_reassembled(vault):
    """The real-world case: a model emits a few characters per delta, so a
    placeholder arrives spread over several SSE events with JSON framing in
    between. Byte-level replacement cannot see it; this must."""
    t = token(vault)
    stream = "".join(sse(c) for c in f"mailing {t} now")
    u = SSEUnmasker(vault)
    out = drain(u, [stream])
    assert rendered(out) == "mailing jane@acme.dev now"
    assert u.restored == 1


def test_sse_survives_arbitrary_byte_chunking(vault):
    t = token(vault)
    stream = "".join(sse(c) for c in f"to {t}!").encode()
    for size in (1, 3, 7, 64, 4096):
        u = SSEUnmasker(vault)
        chunks = [stream[i:i + size] for i in range(0, len(stream), size)]
        assert rendered(drain(u, chunks)) == "to jane@acme.dev!"


def test_sse_openai_chat_delta_shape(vault):
    t = token(vault)
    events = "".join(
        f'data: {json.dumps({"choices": [{"delta": {"content": c}}]})}\n\n' for c in f"hi {t}"
    ) + "data: [DONE]\n\n"
    out = drain(SSEUnmasker(vault), [events])
    assert rendered(out) == "hi jane@acme.dev"
    assert out.endswith("data: [DONE]\n\n"), "the DONE sentinel must survive untouched"


def test_sse_openai_responses_delta_shape(vault):
    t = token(vault)
    events = "".join(
        f'data: {json.dumps({"type": "response.output_text.delta", "delta": c})}\n\n' for c in f"x{t}"
    )
    assert rendered(drain(SSEUnmasker(vault), [events])) == "xjane@acme.dev"


def test_sse_preserves_framing_and_non_delta_events(vault):
    stream = ('event: message_start\ndata: {"type":"message_start"}\n\n'
              + sse("hello")
              + 'event: message_stop\ndata: {"type":"message_stop"}\n\n')
    out = drain(SSEUnmasker(vault), [stream])
    assert out.count("\n\n") == 3
    assert "event: message_start" in out and "event: message_stop" in out


def test_sse_flushes_a_dangling_partial_token(vault):
    """If the stream ends mid-token, the held text still has to reach the
    client - as a well-formed event, not as a raw fragment."""
    u = SSEUnmasker(vault)
    out = drain(u, [sse("total [[PII_EMA")])
    assert rendered(out) == "total [[PII_EMA"


def test_sse_leaves_non_json_data_alone(vault):
    assert drain(SSEUnmasker(vault), ["data: plain text\n\n"]) == "data: plain text\n\n"


def test_make_unmasker_picks_by_content_type(vault):
    from veil.stream import make_unmasker
    assert isinstance(make_unmasker(vault, "text/event-stream"), SSEUnmasker)
    assert isinstance(make_unmasker(vault, "application/json"), StreamUnmasker)
