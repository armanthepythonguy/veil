"""
A fake model API for end-to-end testing.

It echoes back whatever it received, and writes the literal request body to
``received.log`` **before** Veil's response-restore step runs - so that file is
the honest answer to "what actually left the machine".

    uvicorn examples.mock_upstream:app --port 9999
    VEIL_UPSTREAM=http://localhost:9999 veil start

Add ``"stream": true`` to the request to get an SSE reply that deliberately
splits placeholder tokens across chunk boundaries, which is the case the
stream un-masker exists for.
"""
from __future__ import annotations

import json
import re

from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse

app = FastAPI(title="veil mock upstream")

TOKEN_RE = re.compile(r"\[\[(?:PII|SECRET)_[A-Z0-9_]+_[A-Z2-7]{4,8}\]\]")


def _echo_text(body: dict) -> str:
    """Reply with the placeholders the request contained, which is exactly what
    a real model does when it reasons about masked values."""
    tokens = TOKEN_RE.findall(json.dumps(body))
    if tokens:
        return "Understood. I will use " + " and ".join(dict.fromkeys(tokens)) + "."
    return "Understood."


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def echo(path: str, request: Request):
    raw = await request.body()
    with open("received.log", "wb") as fh:
        fh.write(raw)

    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        body = {}

    text = _echo_text(body)

    if isinstance(body, dict) and body.get("stream"):
        async def sse():
            # One character per event, so every token is split across chunks.
            yield b'event: message_start\ndata: {"type":"message_start"}\n\n'
            for ch in text:
                payload = json.dumps({"type": "content_block_delta",
                                      "delta": {"type": "text_delta", "text": ch}})
                yield f"event: content_block_delta\ndata: {payload}\n\n".encode()
            yield b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        return StreamingResponse(sse(), media_type="text/event-stream")

    if "/v1/messages" in path or "messages" in path:
        return {"id": "msg_mock", "type": "message", "role": "assistant",
                "content": [{"type": "text", "text": text}],
                "model": body.get("model", "mock"), "stop_reason": "end_turn"}
    return {"id": "resp_mock", "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                         "finish_reason": "stop"}],
            "veil_received": raw.decode("utf-8", "replace")[:2000]}
