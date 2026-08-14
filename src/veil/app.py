"""
Veil - a localhost redaction proxy for AI coding tools.

Point a tool's base URL at this proxy and it sees plaintext prompts with **no
root CA, no system network extension, no TLS interception** - because the tool
is configured to send the request here. That is the entire architectural bet:
traffic to model APIs is TLS-encrypted, so anything that reads it off the wire
has to MITM the machine, which is indistinguishable from spyware and
unshippable. Opt-in base-URL redirection gets the same visibility with none of
the trust cost.

Requests are inspected, redacted, forwarded upstream, and the response is
un-masked on the way back.
"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from . import config, providers
from .audit import Audit
from .dashboard import DASHBOARD_HTML
from .policy import MODE_ALERT, MODE_OFF, Policy, get_policy, set_policy
from .providers import Route
from .redactor import Redactor, contains_token
from .rules import ALL_RULES
from .stream import SSEUnmasker, StreamUnmasker, make_unmasker
from .vault import TokenStore, Vault

__version__ = "1.0.0"

_FORCED_UPSTREAM = config.UPSTREAM  # VEIL_UPSTREAM pins every route (0.x behaviour)

policy: Policy = get_policy()
store = TokenStore()
audit = Audit(log_path=config.log_path())
redactor = Redactor(policy)

_client: httpx.AsyncClient | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """One connection pool for the process. Re-dialing TLS per request would
    add ~100 ms to every turn of an agent loop, which users feel immediately."""
    global _client
    _client = httpx.AsyncClient(
        timeout=httpx.Timeout(connect=15.0, read=600.0, write=600.0, pool=15.0),
        limits=httpx.Limits(max_connections=64, max_keepalive_connections=32),
        follow_redirects=False,
    )
    try:
        yield
    finally:
        await _client.aclose()
        _client = None


app = FastAPI(title="Veil redaction proxy", version=__version__, lifespan=lifespan)


def _http() -> httpx.AsyncClient:
    global _client
    if _client is None:  # TestClient without lifespan, or direct import
        _client = httpx.AsyncClient(timeout=httpx.Timeout(connect=15.0, read=600.0, write=600.0, pool=15.0))
    return _client


# --- upstream calls (module-level so tests can monkeypatch) -------------------
async def send_buffered(method: str, url: str, headers: dict, body: bytes):
    r = await _http().request(method, url, headers=headers, content=body)
    return r.status_code, dict(r.headers), r.content


async def open_stream(method: str, url: str, headers: dict, body: bytes):
    """Enter the upstream stream eagerly so status and headers can be mirrored
    before the first byte is handed to the client."""
    ctx = _http().stream(method, url, headers=headers, content=body)
    response = await ctx.__aenter__()
    return ctx, response


async def _relay(ctx, response, unmasker: SSEUnmasker | StreamUnmasker):
    try:
        async for chunk in response.aiter_bytes():
            out = unmasker.feed(chunk)
            if out:
                yield out
        tail = unmasker.flush()
        if tail:
            yield tail
    finally:
        audit.restored_tokens(unmasker.restored)
        await ctx.__aexit__(None, None, None)


# --- control plane -----------------------------------------------------------
@app.get("/veil/health")
async def health():
    return {
        "ok": True,
        "version": __version__,
        "mode": policy.mode,
        "upstreams": {name: p.base for name, p in providers.PROVIDERS.items()},
        "forced_upstream": _FORCED_UPSTREAM,
        "vault_entries": len(store),
    }


@app.get("/veil/stats")
async def stats():
    return audit.snapshot()


@app.get("/veil/events")
async def events(limit: int = 50):
    return {"events": audit.events(limit)}


@app.get("/veil/policy")
async def show_policy():
    return policy.summary()


@app.get("/veil/rules")
async def show_rules():
    return {
        "count": len(ALL_RULES),
        "active": sorted(r.name for r in policy.rules),
        "rules": [
            {
                "name": r.name,
                "category": r.category,
                "label": r.label,
                "severity": r.severity,
                "validated": r.validator is not None,
                "default_on": r.default_on,
                "tags": list(r.tags),
            }
            for r in ALL_RULES
        ],
    }


@app.post("/veil/reset")
async def reset():
    audit.reset()
    store.clear()
    return {"ok": True}


@app.get("/veil", response_class=HTMLResponse)
@app.get("/veil/", response_class=HTMLResponse)
async def dashboard():
    return HTMLResponse(DASHBOARD_HTML)


# --- the proxy ---------------------------------------------------------------
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def proxy(path: str, request: Request):
    route = providers.resolve(path, request.headers, request.url.query, forced=_FORCED_UPSTREAM)
    audit.request(route.name)

    raw = await request.body()
    headers = providers.clean_request_headers(request.headers)

    vault = Vault(store)
    events_found: list[dict] = []
    body = raw
    wants_stream = False

    parsed = _parse_json(raw, request.headers.get("content-type", ""))
    if parsed is not None:
        if isinstance(parsed, dict):
            wants_stream = bool(parsed.get("stream"))
        audit.inspected_bytes(len(raw))

        if policy.mode == MODE_ALERT:
            events_found = redactor.scan_body(parsed)
        elif policy.mode != MODE_OFF:
            parsed = redactor.redact_body(parsed, vault, events_found)
            body = json.dumps(parsed, ensure_ascii=False).encode("utf-8")

        blocking = _blocking_findings(events_found)
        if blocking and policy.mode != MODE_ALERT:
            audit.findings(events_found, route.name, route.path, blocked=True)
            return _blocked_response(route, blocking)

    audit.findings(events_found, route.name, route.path)

    if wants_stream:
        return await _proxy_stream(request, route, headers, body, vault)
    return await _proxy_buffered(request, route, headers, body, vault)


async def _proxy_stream(request: Request, route: Route, headers: dict, body: bytes, vault: Vault):
    try:
        ctx, upstream = await open_stream(request.method, route.url, headers, body)
    except httpx.HTTPError as exc:
        return _upstream_error(route, exc)

    resp_headers = providers.clean_response_headers(dict(upstream.headers))
    unmasker = make_unmasker(vault, resp_headers.get("content-type", ""), enabled=len(store) > 0)
    return StreamingResponse(
        _relay(ctx, upstream, unmasker),
        status_code=upstream.status_code,
        headers=resp_headers,
        media_type=resp_headers.get("content-type", "text/event-stream"),
    )


async def _proxy_buffered(request: Request, route: Route, headers: dict, body: bytes, vault: Vault):
    try:
        status, resp_headers, content = await send_buffered(request.method, route.url, headers, body)
    except httpx.HTTPError as exc:
        return _upstream_error(route, exc)

    if contains_token(content):
        restored = vault.restore(content.decode("utf-8", errors="replace"))
        content = restored.encode("utf-8")
    return Response(
        content=content,
        status_code=status,
        headers=providers.clean_response_headers(resp_headers),
    )


# --- helpers -----------------------------------------------------------------
def _parse_json(raw: bytes, content_type: str) -> Any:
    """Only JSON bodies carry prompts. Multipart uploads pass through untouched."""
    if not raw or "json" not in content_type.lower():
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _blocking_findings(events: list[dict]) -> list[dict]:
    from .policy import MODE_BLOCK
    out = []
    for e in events:
        if e["type"] in policy.block_rules:
            out.append(e)
        elif policy.mode == MODE_BLOCK and e["category"] == "secret":
            out.append(e)
    return out


def _blocked_response(route: Route, findings: list[dict]) -> JSONResponse:
    """Speak the upstream's own error dialect so the client renders it properly
    instead of showing a raw parse failure."""
    detections = [{"type": f["type"], "label": f["label"], "hint": f["hint"]} for f in findings]
    what = ", ".join(sorted({f["label"] or f["type"] for f in findings}))
    message = (
        f"Blocked by Veil before leaving this machine: {what}. "
        f"Remove it from the prompt, add it to the allowlist in ~/.veil/config.toml, "
        f"or run Veil with VEIL_MODE=redact."
    )
    if route.name == "anthropic":
        payload = {
            "type": "error",
            "error": {"type": "invalid_request_error", "message": message},
            "veil": {"blocked": True, "detections": detections},
        }
    else:
        payload = {
            "error": {
                "message": message,
                "type": "veil_blocked",
                "code": "veil_blocked",
                "param": None,
            },
            "veil": {"blocked": True, "detections": detections},
        }
    return JSONResponse(status_code=403, content=payload)


def _upstream_error(route: Route, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=502,
        content={
            "error": {
                "message": f"Veil could not reach the {route.name} upstream: {exc}",
                "type": "veil_upstream_error",
            }
        },
    )


def reload_policy(new_policy: Policy | None = None) -> Policy:
    """Re-read policy (used by tests and by ``veil start`` before serving)."""
    global policy, redactor
    policy = new_policy or config.load_policy()
    set_policy(policy)
    redactor = Redactor(policy)
    return policy
