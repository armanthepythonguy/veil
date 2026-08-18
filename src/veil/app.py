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
import logging
import time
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
from .vault import TenantTokenStores, TokenStore, Vault

logger = logging.getLogger("veil.proxy")

__version__ = "1.0.0"

_FORCED_UPSTREAM = config.UPSTREAM  # snapshot for backward compat


def _get_forced_upstream() -> str | None:
    """Live getter — do not cache, so VEIL_UPSTREAM changes without restart."""
    import os

    v = os.environ.get("VEIL_UPSTREAM", "").strip().rstrip("/")
    return v or None

policy: Policy = get_policy()
tenant_stores = TenantTokenStores(
    master_key=config.master_key(),
    max_per_tenant=config.vault_max_per_tenant(),
    ttl_seconds=config.vault_ttl(),
)
audit = Audit(log_path=config.log_path())
redactor = Redactor(policy)

# Backward-compat alias: solo tests and `app.store` refer to the "local" tenant.
# Use a proxy so `store.clear()` / `len(store)` stay in sync even after
# tenant_stores.clear() recreates the local TokenStore.
class _LocalStoreProxy:
    def _local(self) -> TokenStore:
        return tenant_stores.for_principal("local")

    def clear(self) -> None:
        # Clear all tenants to keep test isolation when conftest calls store.clear()
        tenant_stores.clear()

    def __len__(self) -> int:
        return len(self._local())

    def __getattr__(self, name: str) -> Any:
        return getattr(self._local(), name)


store = _LocalStoreProxy()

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


# --- auth helpers ------------------------------------------------------------
def _get_principal(request: Request):
    """Resolve principal, respecting solo-loopback backward compat."""
    from . import auth

    return auth.require_principal(request)


def _strip_veil_auth(headers: dict[str, str]) -> dict[str, str]:
    """Remove Veil's own bearer before forwarding upstream."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk == "x-veil-api-key":
            continue
        if lk == "authorization":
            # Strip only if it looks like a Veil token (veil_ prefix) or
            # if it authenticates as a Veil principal.
            from . import auth

            if v.strip().lower().startswith("bearer veil_"):
                continue
            # check store match for custom tokens
            cand = v[7:].strip() if v.lower().startswith("bearer ") else v.strip()
            if cand and auth.get_store().is_configured() and auth.get_store().authenticate(cand) is not None:
                continue
        out[k] = v
    return out


# --- control plane -----------------------------------------------------------
@app.get("/veil/health")
async def health():
    return {
        "ok": True,
        "version": __version__,
        "mode": policy.mode,
        "upstreams": {name: p.base for name, p in providers.PROVIDERS.items()},
        "forced_upstream": _get_forced_upstream(),
        "vault_entries": len(tenant_stores),
        "tenants": tenant_stores.tenant_count(),
    }


@app.get("/metrics")
@app.get("/veil/metrics")
async def metrics_endpoint(request: Request):
    # Every other stats surface (/veil/stats, /veil/events) requires a
    # principal in shared mode; this one was reachable with no credential at
    # all, unauthenticated, leaking aggregate finding counts by type across
    # every tenant to anyone who could reach the port. /veil/health is the
    # one deliberate no-auth exception (liveness probes); this isn't that.
    # Prometheus supports `authorization: credentials_file:` natively, so
    # requiring a principal here is a normal scrape-config change, not a
    # breaking one.
    _get_principal(request)
    from .metrics import get_metrics

    body = get_metrics().exposition(audit)
    return Response(content=body, media_type="text/plain; version=0.0.4")


@app.get("/veil/stats")
async def stats(request: Request):
    principal = _get_principal(request)
    is_admin = principal.id == "admin" or "admin" in principal.scopes
    if is_admin:
        return audit.snapshot()
    return audit.snapshot(principal_filter=principal.id)


@app.get("/veil/events")
async def events(request: Request, limit: int = 50):
    principal = _get_principal(request)
    is_admin = principal.id == "admin" or "admin" in principal.scopes
    if is_admin:
        return {"events": audit.events(limit)}
    return {"events": audit.events(limit, principal_filter=principal.id)}


@app.post("/veil/admin/reload")
async def admin_reload(request: Request):
    principal = _get_principal(request)
    is_admin = principal.id == "admin" or "admin" in principal.scopes
    if not is_admin:
        from fastapi import HTTPException

        raise HTTPException(status_code=403, detail="admin token required")
    from . import config

    new_policy = config.load_policy()
    reload_policy(new_policy)
    return {"ok": True, "mode": new_policy.mode}


@app.get("/veil/policy")
async def show_policy(request: Request):
    _get_principal(request)
    return policy.summary()


@app.get("/veil/rules")
async def show_rules(request: Request):
    # rules are public, but gate behind auth in shared mode for consistency
    from . import auth, config

    if config.shared_mode() or auth.get_store().is_configured():
        _get_principal(request)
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
async def reset(request: Request):
    _get_principal(request)
    audit.reset()
    tenant_stores.clear()
    # also clear the local alias proxy (which now clears all)
    return {"ok": True}


@app.get("/veil", response_class=HTMLResponse)
@app.get("/veil/", response_class=HTMLResponse)
async def dashboard(request: Request):
    from . import auth, config

    if config.dashboard_auth_required() or config.shared_mode() or auth.get_store().is_configured():
        # require auth for dashboard if explicitly requested or shared mode
        try:
            _get_principal(request)
        except Exception as exc:
            # if auth required but missing, return 401 JSON instead of HTML
            from fastapi import HTTPException

            raise HTTPException(status_code=401, detail="Veil auth required") from exc
    return HTMLResponse(DASHBOARD_HTML)


def _is_restorable_content_type(ct: str) -> bool:
    ct = ct.lower()
    return "json" in ct or "text" in ct or "event-stream" in ct


# --- the proxy ---------------------------------------------------------------
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def proxy(path: str, request: Request):
    # Auth runs before header cleaning and before provider header forwarding
    principal = _get_principal(request)

    # Body size guard (413) and rate limiting (429) — before buffering
    clen = request.headers.get("content-length")
    if clen:
        try:
            if int(clen) > config.max_body_bytes():
                return JSONResponse(status_code=413, content={"error": {"type": "veil_payload_too_large", "message": "request body too large"}})
        except ValueError:
            pass
    # Rate limiting per principal
    from .ratelimit import get_limiter, get_semaphore

    allowed, retry = await get_limiter().check(principal.id)
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"error": {"type": "veil_rate_limited", "message": f"Rate limit exceeded, retry after {retry:.1f}s"}},
            headers={"Retry-After": f"{retry:.1f}"},
        )

    route = providers.resolve(path, request.headers, request.url.query, forced=_get_forced_upstream())
    audit.request(route.name, principal=principal.id)

    # Global concurrency cap
    sem = get_semaphore()
    async with sem:
        return await _proxy_inner(path, request, principal, route)


async def _proxy_inner(path: str, request: Request, principal, route):
    start = time.monotonic()
    # structured log context
    req_id = request.headers.get("x-request-id") or request.headers.get("x-correlation-id") or ""
    raw = await request.body()
    # Build headers: first strip Veil auth, then clean hop-by-hop
    forwarded_headers = dict(request.headers)
    forwarded_headers = _strip_veil_auth(forwarded_headers)
    headers = providers.clean_request_headers(forwarded_headers)

    # Per-principal vault
    per_store = tenant_stores.for_principal(principal.id)
    vault = Vault(per_store)
    events_found: list[dict] = []
    body = raw
    wants_stream = False

    parsed = _parse_json(raw, request.headers.get("content-type", ""))
    if parsed is not None:
        if isinstance(parsed, dict):
            wants_stream = bool(parsed.get("stream"))
        audit.inspected_bytes(len(raw), principal=principal.id)

        if policy.mode == MODE_ALERT:
            events_found = redactor.scan_body(parsed)
        elif policy.mode != MODE_OFF:
            parsed = redactor.redact_body(parsed, vault, events_found)
            body = json.dumps(parsed, ensure_ascii=False).encode("utf-8")

        blocking = _blocking_findings(events_found)
        if blocking and policy.mode != MODE_ALERT:
            audit.findings(events_found, route.name, route.path, blocked=True, principal=principal.id, team=principal.team)
            # metrics + log for blocked
            try:
                from .metrics import get_metrics

                get_metrics().observe(time.monotonic() - start, len(events_found), True, 0)
            except Exception:
                pass
            if config.log_format() == "json":
                import json as _js

                _log = {"ts": time.time(), "principal": principal.id, "provider": route.name, "path": route.path, "duration_ms": round((time.monotonic() - start) * 1000), "findings": len(events_found), "blocked": True, "bytes_in": len(raw)}
                if req_id:
                    _log["request_id"] = req_id
                logger.info(_js.dumps(_log))
            return _blocked_response(route, blocking)

    audit.findings(events_found, route.name, route.path, principal=principal.id, team=principal.team)
    # metrics + structured log
    try:
        from .metrics import get_metrics

        get_metrics().observe(time.monotonic() - start, len(events_found), False, 0)
    except Exception:
        pass
    if config.log_format() == "json":
        import json as _js

        _log = {"ts": time.time(), "principal": principal.id, "provider": route.name, "path": route.path, "duration_ms": round((time.monotonic() - start) * 1000), "findings": len(events_found), "blocked": False, "bytes_in": len(raw), "stream": wants_stream}
        if req_id:
            _log["request_id"] = req_id
        logger.info(_js.dumps(_log))

    if wants_stream:
        return await _proxy_stream(request, route, headers, body, vault)
    return await _proxy_buffered(request, route, headers, body, vault)


async def _proxy_stream(request: Request, route: Route, headers: dict, body: bytes, vault: Vault):
    try:
        ctx, upstream = await open_stream(request.method, route.url, headers, body)
    except httpx.HTTPError as exc:
        return _upstream_error(route, exc)

    resp_headers = providers.clean_response_headers(dict(upstream.headers))
    unmasker = make_unmasker(vault, resp_headers.get("content-type", ""), enabled=len(vault.store) > 0)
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

    ct = resp_headers.get("content-type", "")
    if contains_token(content) and _is_restorable_content_type(ct):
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
    if new_policy is not None:
        policy = new_policy
    else:
        # server floor when shared mode
        if config.shared_mode():
            try:
                policy = config.load_server_policy()
            except Exception:
                policy = config.load_policy()
        else:
            policy = config.load_policy()
    set_policy(policy)
    redactor = Redactor(policy)
    return policy
