# Veil Enterprise Design — Single Shared Proxy for All Developers

> **Status:** design only (veil-1). Phased, file-level implementation plan for Jim (veil-3).  
> **Goal:** infra runs ONE Veil server; every developer points `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` etc at `https://veil.internal.company:8443` instead of `127.0.0.1:8788`. No per-developer `veil service install`.  
> **Author:** Pam (pam-msyhqp2j), 2026-08-18. Reviewed against `src/veil/*.py` at `app.py:39-42`, `vault.py:42-56`, `config.py:14-54`, `audit.py:20-42`, `providers.py:25-37`, `cli.py:60-130`, `service.py:69-243`.

---

## Table of Contents
1. [Current architecture & why it doesn't scale](#1-current-architecture--why-it-doesnt-scale)
2. [Threat model for the shared server](#2-threat-model-for-the-shared-server)
3. [Decision log](#3-decision-log)
4. [Target architecture](#4-target-architecture)
5. [Detailed design per requirement](#5-detailed-design-per-requirement)
6. [Phased implementation plan (file-level)](#6-phased-implementation-plan-file-level)
7. [New dependencies & config surface](#7-new-dependencies--config-surface)
8. [Migration & rollout](#8-migration--rollout)
9. [Testing strategy per phase](#9-testing-strategy-per-phase)
10. [Open questions for god/human](#10-open-questions-for-godhuman)

---

## 1. Current architecture & why it doesn't scale

```
Claude Code ─┐
Codex       ─┼──▶ Veil 127.0.0.1:8788 (FastAPI, no auth) ──▶ api.*.com
OpenCode    ─┘        in-process globals: policy, store, audit, redactor
                     per-user LaunchAgent/systemd user unit (service.py)
                     per-user ~/.veil/config.toml controls rules
                     `veil setup` writes 127.0.0.1 into ~/.claude/settings.json etc
```

* `src/veil/app.py:39-42` — four **module-level singletons**: `policy`, `store = TokenStore()`, `audit = Audit(...)`, `redactor = Redactor(policy)`. All guarded only by `127.0.0.1` binding.
* `src/veil/vault.py:42-56` — `TokenStore` is a single `OrderedDict` + `dict`, `threading.RLock`, random 32B HMAC key per process (`_new_key()`), max 20k entries, no TTL by default. `Vault` is a thin per-request wrapper but reads/writes the shared store.
* `src/veil/config.py:15-26` — `~/.veil/config.toml` + `VEIL_*` env overrides. Local file controls `mode`, `enable/disable` rules, `allow` list, `block_rules`, `reversible` — i.e. a developer can turn Veil off.
* `src/veil/audit.py:20-35` — `Audit` is a `threading.Lock` + `Counter` + `deque(maxlen=200)` + append-only `events.jsonl`. No principal field.
* `src/veil/providers.py:25-28` — strips `accept-encoding` so plaintext is visible; forwards `Authorization`/`x-api-key` verbatim (correct).
* `src/veil/cli.py:59-130` — `_root()` assumes `http://127.0.0.1:8788`; `veil setup` has no concept of a remote URL or a Veil-auth token.
* `src/veil/service.py:69-243` — only per-user autostart backends. No system service, no Docker, no k8s.

**Root problem:** moving from loopback trust to network trust without changing any of the above gives (a) open proxy, (b) cross-tenant vault leakage, (c) single-replica SPOF, (d) plaintext on the wire, (e) policy the tenant controls.

---

## 2. Threat model for the shared server

Assume Veil is on the corp LAN behind TLS, not on the public internet. Adversaries:

* **Malicious tenant** probing another tenant's vault via crafted responses/requests; attempting to downgrade policy.
* **Compromised provider creds** not in scope — Veil still forwards `x-api-key` opaquely, never logs it.
* **Network eavesdropper** on the LAN (requires TLS).
* **Honest-but-curious infra logs** — audit log must never store raw secrets (already correct per `audit.py:1-10`, preserve this).

Non-goals: WAF/generic L7 filtering, DLP for non-prompt exfil paths (file exfil outside the proxy is out-of-band).

---

## 3. Decision log

| # | Decision | Rationale | Alternative rejected |
|---|----------|-----------|----------------------|
| D1 | **Bearer-token auth** (`Authorization: Bearer veil_<...>`) issued out-of-band by infra | Simple for every SDK (already sends `Authorization`), no custom header negotiation, easy rotation | mTLS per dev (operationally heavy, not all SDKs support client certs) |
| D2 | **Per-tenant vault namespace**, not a global map. Default: in-memory partitioned by HMAC key per tenant (Phase 1), pluggable Redis later (Phase 2) | Fixes cross-tenant leakage with zero infra day-1; keeps stable-token guarantee per tenant | Single global store + prefix check (still leaks timing, bloats) |
| D3 | **Stateless PII tokens option** (encrypted, self-contained) for true scale-out, alongside the stateful Redis option | Redis is operationally simpler for most; stateless tokens remove shared-store SPOF entirely for large fleets. Offer both behind a flag | Sticky sessions only (breaks HA guarantees under rolling deploys) |
| D4 | **Server-authoritative policy**: `~/.veil/config.toml` becomes *client* defaults only; server loads `/etc/veil/policy.toml` (or env) as floor that clients cannot weaken | Must prevent `VEIL_MODE=off` on client from disabling redaction server-side | Honour client-merged policy (insecure) |
| D5 | **TLS via reverse proxy first, native second** | Infra already runs a LB/ingress; adding native cert handling is nice but not blocking | Require native TLS before any release |
| D6 | **Prometheus `/metrics` + structured JSON logs alongside `/veil/stats`** | Infra already scrapes Prometheus; keep `/veil/stats` for humans | Replace `/veil/stats` entirely (breaking change) |
| D7 | **System-level deployment artifacts, not per-user** | One server, one lifecycle | Reuse per-user launchd/systemd (doesn't match infra model) |

---

## 4. Target architecture

```
Developer machines                     Infra cluster
┌─────────────────┐                  ┌──────────────────────────────────┐
│ Claude Code     │  ANTHROPIC_BASE_URL=https://veil.internal:8443 │
│ Codex           │─────────────────▶│  LB/TLS term. ──▶  Veil replica(s) │
│ OpenCode        │  Bearer veil_*** │  (FastAPI, auth middleware,       │
└─────────────────┘   + upstream key │   per-tenant Vault, server policy)│
                                     │       │            │              │
                                     │   /metrics   audit w/ principal   │
                                     │       └────▶ Redis (shared vault)  │
                                     │              or stateless tokens   │
                                     └──────────────────────────────────┘
```

---

## 5. Detailed design per requirement

### 5.1 AuthN/AuthZ — the proxy is no longer loopback

**Requirement:** per-developer (and per-team/service-account) credentials; anonymous callers rejected; attribution threaded through to audit/rate limiting.

**Design:**

* New module `src/veil/auth.py` (~150 lines):
  * `ApiKeyStore` — in-memory set loaded from `VEIL_API_KEYS` env (comma-separated `veil_<random>` or `team:token` pairs) or a file `VEIL_API_KEYS_FILE` (one key per line). Also accepts hashed-at-rest variant (store `sha256(token)`). For production, a `RedisApiKeyStore` or `DatabaseApiKeyStore` backend interface so infra doesn't restart to rotate.
  * `Principal` dataclass: `id: str` (key id or team slug), `team: str|None`, `scopes: frozenset`, `rate_limit_tier: str`.
  * `authenticate(request: Request) -> Principal | None` — reads `Authorization: Bearer <token>` **and** fallback `X-Veil-Api-Key` (some SDKs strip Authorization on retry). Timing-safe compare (`hmac.compare_digest` against stored sha256 hashes). Returns `None` → 401.
  * No auth required for `GET /veil/health` (liveness probe) — everything under `/{path:path}` requires it. Optionally gate `/veil/*` control plane with a separate `VEIL_ADMIN_TOKEN`.

* FastAPI dependency `require_principal` injected into `proxy()` and stats/events endpoints. Changes `src/veil/app.py:164-198`:
  ```python
  principal: Principal = Depends(auth.require_principal)
  # thread through to audit.findings(..., principal=principal.id)
  # and vault = get_vault(principal.id)
  ```

* Error dialect: `401 {"error": {"type":"veil_auth","message":"Missing or invalid Veil API key..."}}` — same shape as blocking errors (`app.py:255-293`) so tooling surfaces it.

* CLI/client: no change to upstream provider keys — they keep flowing in `x-api-key`/`Authorization` (provider). Veil auth is a *separate* header; `providers.clean_request_headers` **must not strip** the Veil bearer before auth runs, so auth middleware runs *before* header cleaning and then strips Veil auth before forwarding (so provider never sees it).

* Rotation: `Authorization` header with old key → 401 + `WWW-Authenticate: Bearer error="invalid_token"`; docs tell infra to use short-lived keys + `VEIL_API_KEYS_FILE` reload via `SIGHUP` or polling.

**Files:** `src/veil/auth.py` (new), `src/veil/app.py` (wire), `src/veil/providers.py` (header allowlist tweak), `src/veil/config.py` (new `VEIL_API_KEYS*` env), `tests/test_auth.py` (new).

### 5.2 Multi-tenant safety of Vault / TokenStore / Audit singletons

**Current risk — `app.py:39-42`:**

* `store` is a single global `OrderedDict`. `Vault.store.token_for(type, value)` derives token as `HMAC(key, type\x00value)[:6 base32]` — deterministic per process, shared across all tenants. Consequence: tenant A's PII token `[[PII_EMAIL_ABC123]]` is in the global map, so tenant B's *response* containing the same token string (e.g. model echoes it) resolves to A's raw value. Also tenant B can probe via `vault.resolve` timing. With `reversible_secrets=False` this is partially mitigated for secrets (one-way `[[REDACTED_*]]`) but PII is reversible.
* `audit` global aggregates `Counter` across tenants — no attribution, no isolation.
* `policy` global is fine if server-authoritative, but currently reloadable per-process only.
* Thread-safety: `TokenStore` uses `RLock` correctly for single-process, but Uvicorn can run with multiple workers (separate processes) — they would each have independent keys/maps. That's the HA problem (next section).

**Design — tenant-partitioned store:**

* Replace `store: TokenStore` with `store: TenantTokenStores` — a `dict[principal_id, TokenStore]` with `RLock`-protected creation/eviction. Each tenant gets its own HMAC key (derived via `HKDF(master_key, principal_id)` so restart is stable if master key is persisted; fallback to random per tenant key).
  ```python
  # new src/veil/vault.py addition
  class TenantTokenStores:
      def __init__(self, master_key: bytes|None, max_per_tenant=20_000):
          self.master = master_key or os.urandom(32)
          self._stores: dict[str, TokenStore] = {}
          self._lock = threading.RLock()
      def for_principal(self, principal_id: str) -> TokenStore: ...
  ```

* `Vault` is already per-request (`app.py:172` constructs `Vault(store)` per request) — change that line to `vault = Vault(tenant_stores.for_principal(principal.id))`. No other caller needs to change.

* `Audit` — add `principal_id` to every entry: `def findings(..., principal: str)` stores `entry["principal"] = principal` and maintains `by_principal: Counter`. Snapshot filters by principal for non-admin callers. Add `principal` to recent deque entries so dashboard can filter.

* Concurrency: existing `TokenStore._lock` is sufficient for single-process threaded mode. Document that `workers=1` is required until Phase 2 (Redis) — `config.py` + `cli.py` will enforce/log a warning if `VEIL_WORKERS>1` without a shared store. FastAPI `lifespan` already holds a single `httpx.AsyncClient` (`app.py:48-61`) — that's shared safely (httpx client is thread-safe for async).

* Memory bounds: per-tenant `max_entries=20k` + `ttl_seconds` (new `VEIL_VAULT_TTL` default 0 = indefinite until evicted). Add `max_tenants` guard (e.g. 500) to avoid unbounded dict growth from random bearer probing.

**Files:** `src/veil/vault.py` (add `TenantTokenStores`), `src/veil/app.py` (replace global, wire principal), `src/veil/audit.py` (extend schema), `src/veil/config.py` (`VEIL_MASTER_KEY`, `VEIL_VAULT_MAX_PER_TENANT`, `VEIL_VAULT_TTL`), `tests/test_multitenancy.py`.

### 5.3 HA / horizontal scale-out — in-memory vault breaks across replicas

**Problem:** two replicas have different `TokenStore._key` and different dicts. Request minted on replica A (`[[PII_EMAIL_XYZ]]`), response returns via B → `resolve()` miss → token leaks to user as placeholder or, worse, model hallucinates.

**Options evaluated:**

* **A) Redis shared store** — add `src/veil/store/redis.py` implementing `TokenStore` interface (`token_for`, `resolve`, `touch`) over Redis HASH + TTL. Write-through: `token_for` does `HSET token->value` + `HSET value_hash->token` + `EXPIRE`. `resolve` does `HGET` + `EXPIRE` (LRU via Redis LRU or app-level). Pros: minimal change to token format, stable tokens stay stable. Cons: extra infra, latency (+~2ms per finding). Mitigate with pipeline + local LRU cache (e.g. `cachetools.LRUCache(2000)` in front of Redis).
* **B) Stateless self-contained tokens** — encrypt `(type, value)` with `AES-GCM-SIV` or `Fernet` under server master key, embed as `[[PII_EMAIL_<base64url ciphertext>]]`. No shared store; any replica can `decrypt(token)`. Pros: truly stateless, zero shared infra. Cons: tokens larger (~80-120 chars vs 6-char digest), may bump prompt-cache misses (Anthropic prompt caching keys on prefix), slightly higher CPU (AES per token). Still reversible for PII; secrets stay one-way (not stateless).
* **C) Sticky sessions** — not proposed as primary; LB cookie pins `(principal, conversation)` to a replica. Fragile under rollouts/autoscaling.

**Recommendation — implement A first, B as feature-flagged alternative:**

* Phase 2a (Jim): `VEIL_STORE=memory|redis` (`VEIL_REDIS_URL`). If `redis`, `TenantTokenStores` delegates to `RedisTokenStore` instead of in-memory `TokenStore`. Keep same `TokenStore` interface so `Vault` + `stream.py` unchanged.
* Phase 2b (follow-up): `VEIL_STORE=stateless` — `Vault.token_for` returns `[[PII_<type>_<fernet> ]]` and `restore` decrypts inline. Provide migration path: server can `resolve` both old digest tokens (via Redis) and new stateless tokens during rollout.

**Create:** `src/veil/store/__init__.py` (protocol/interface), `src/veil/store/memory.py` (refactor existing `TokenStore` there, re-export), `src/veil/store/redis.py` (new), `src/veil/store/stateless.py` (new, `cryptography` Fernet). Update `src/veil/vault.py` to depend on protocol.

### 5.4 TLS / HTTPS

* **Primary path (Phase 3):** Veil sits behind infra LB/ingress that terminates TLS (e.g. ALB, nginx, Cloudflare). Document `X-Forwarded-Proto` trust + `VEIL_BEHIND_PROXY=1` to enforce `https` url generation. No code change required, but add warning when `host != 127.0.0.1` and `VEIL_TLS_CERT` not set and `VEIL_BEHIND_PROXY` not set.
* **Native path:** add `VEIL_TLS_CERT` / `VEIL_TLS_KEY` env → `uvicorn.run(ssl_certfile=..., ssl_keyfile=...)` in `src/veil/cli.py:96`. Also support `VEIL_TLS_CA` for mTLS if infra wants it. Add `src/veil/config.py::tls_config()` helper.

**Files:** `src/veil/cli.py` (ssl args), `src/veil/config.py` (tls env), `deploy/nginx/veil.conf.example` (new), docs.

### 5.5 Centrally managed policy that developers cannot weaken

**Current:** `src/veil/config.py:84-104` merges `~/.veil/config.toml` + `VEIL_*` env. Any `VEIL_MODE=off` on the developer machine disables protection if they control the server — insecure for shared deployment.

**Design — server floor + client ceiling:**

* Server loads authoritative policy from `VEIL_POLICY_FILE` (default `/etc/veil/policy.toml` or `CONFIG_PATH` on the server) — same TOML schema. This file defines **floor**: `mode` minimum (`redact` cannot be downgraded to `off`/`alert` by a request), `detect_secrets/pii` minimums, `block_rules` superset, `allow` entries are *server allow* only (client-supplied allow is ignored).
* Request-level policy resolution (`src/veil/policy.py`):
  ```python
  def resolve_policy(server_policy: Policy, request_principal: Principal) -> Policy:
      # return server_policy as-is for shared mode
      # optionally: per-team overrides via server config map
      # client query params / headers that try to set mode are ignored
  ```
  Do NOT accept `?mode=` or `X-Veil-Mode` from clients. If a team needs an exception, infra edits `/etc/veil/policy.toml` under `[teams.<id>]`.

* Client `~/.veil/config.toml` remains honored for **local mode only** (`127.0.0.1` bind). When Veil is started with `VEIL_SHARED=1` (or `host != 127.0.0.1`), it logs "shared mode: client config ignored" and only reads server policy. This dual behavior keeps backward compat for solo devs.

* Policy hot reload: `SIGHUP` or `POST /veil/admin/reload` (admin token) re-reads file + calls `app.reload_policy`.

**Files:** `src/veil/policy.py` (add `resolve_policy`, `load_server_policy`), `src/veil/config.py` (`VEIL_POLICY_FILE`, `VEIL_SHARED`), `src/veil/app.py` (use resolved policy per request), documentation.

### 5.6 Per-developer / per-team audit attribution

* `src/veil/audit.py` changes:
  * `findings(events, provider, path, principal: str, team: str|None, blocked: bool)` — add `principal`/`team` to entry.
  * `snapshot(principal_filter: str|None)` — if caller is non-admin, only return their own counts; admin sees all + `by_principal` breakdown.
  * `events(limit, principal_filter)` — filtered.
  * Log line becomes `{"ts":..., "principal":"alice", "team":"platform", "provider":"anthropic", "findings":[...]}`.
  * Keep existing `log_path` but add JSONL field; also add `VEIL_AUDIT_FORMAT=jsonl|json` and `VEIL_AUDIT_SINK=file|stdout` (structured logs for infra). `stdout` mode logs one JSON line per audit event to `stderr` or a dedicated logger (`veil.audit`) so infra's log shipper (Fluent Bit, etc.) can scrape without a sidecar file.

* Privacy: continue to log only `hint` (`src/veil/redactor.py:53-57`), never raw value — already correct, preserve.

**Files:** `src/veil/audit.py`, `src/veil/app.py` (pass principal), `src/veil/config.py` (`VEIL_AUDIT_SINK`), tests.

### 5.7 Server-side deployment: Docker + systemd system service + k8s

**New artifacts (all under `deploy/`):**

* `deploy/Dockerfile`:
  ```dockerfile
  FROM python:3.12-slim
  WORKDIR /app
  COPY pyproject.toml README.md ./
  COPY src ./src
  RUN pip install --no-cache-dir .
  EXPOSE 8788
  HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import httpx; httpx.get('http://127.0.0.1:8788/veil/health').raise_for_status()"
  CMD ["python","-m","uvicorn","veil.app:app","--host","0.0.0.0","--port","8788"]
  ```
  Plus `.dockerignore`, note that `VEIL_HOST=0.0.0.0` is required.

* `deploy/systemd/veil.service` (system-level, not user):
  ```ini
  [Unit]
  Description=Veil shared redaction proxy
  After=network.target
  [Service]
  Type=simple
  User=veil
  WorkingDirectory=/opt/veil
  EnvironmentFile=/etc/veil/env
  ExecStart=/opt/veil/.venv/bin/python -m veil start --host 0.0.0.0 --port 8788
  Restart=on-failure
  RestartSec=2
  NoNewPrivileges=true
  PrivateTmp=true
  [Install]
  WantedBy=multi-user.target
  ```
  Keep existing `src/veil/service.py` for **solo dev** use; add `SystemSystemdService` class there or a separate `deploy/systemd/README.md` with `systemctl enable --now veil.service` instructions. Don't break the per-user backends — they are the solo-dev path.

* `deploy/k8s/deployment.yaml` + `service.yaml` + `configmap.yaml` + `secret.yaml`:
  ```yaml
  apiVersion: apps/v1
  kind: Deployment
  metadata: {name: veil}
  spec:
    replicas: 2
    template:
      spec:
        containers:
        - name: veil
          image: ghcr.io/armanaurobindo/veil:latest
          ports: [{containerPort: 8788}]
          envFrom: [{configMapRef: {name: veil-config}}, {secretRef: {name: veil-secrets}}]
          readinessProbe: {httpGet: {path: /veil/health, port: 8788}, initialDelaySeconds: 5}
          livenessProbe:  {httpGet: {path: /veil/health, port: 8788}}
  ---
  apiVersion: v1
  kind: Service
  metadata: {name: veil}
  spec: {selector: {app: veil}, ports: [{port: 443, targetPort: 8788}]}
  ```
  Add `deploy/k8s/ingress.yaml` example (nginx/traefik with TLS secret) and `deploy/docker-compose.yml` for single-host infra that prefers compose over raw systemd.

* Document `VEIL_MASTER_KEY` generation (`openssl rand -hex 32`), `VEIL_API_KEYS_FILE` mounting as k8s Secret, and Redis URL secret.

**Files:** `deploy/Dockerfile`, `deploy/.dockerignore`, `deploy/systemd/veil.service`, `deploy/k8s/*`, `deploy/docker-compose.yml`, `src/veil/service.py` (add system-level helper class, or leave solo — choice documented), `README.md` (add Enterprise Deployment section, link to `docs/ENTERPRISE_DESIGN.md`).

### 5.8 Client-side: `veil setup` for a remote server URL + auth token

**Goal:** `veil setup --remote https://veil.internal:8443 --token veil_xxx` wires tools to that URL instead of `http://127.0.0.1:8788`.

**Design — `src/veil/cli.py` + `src/veil/integrations.py`:**

* Extend `veil setup`/`veil unlink`/`veil status` + global `--host/--port` with:
  ```
  veil setup [--remote URL] [--token TOKEN | --token-file PATH] [--team TEAM] [tool...]
  veil unlink [tool...]          # restores previous gateway if any
  veil config --show             # shows effective server vs local policy
  ```
  * `--remote` (also `VEIL_REMOTE_URL` / `VEIL_SERVER_URL`) — full base URL (`https://veil.internal:8443`). If set, `cli._root()` returns it verbatim instead of deriving from `--host/--port`. Validates `https` unless `--insecure` (for dev).
  * `--token` / `--token-file` — Veil auth bearer. Stored via: (a) env var in shell profile is insecure; prefer (b) `~/.veil/credentials.toml` (`[server] url=..., token=...`) with `0600`, or (c) keychain on macOS (stretch: `keyring` optional dep). Minimal v1: write to `~/.veil/credentials.toml` and inject via `Authorization: Bearer ${VEIL_AUTH_TOKEN}` env export; document `eval "$(veil env --remote)"` as the injection path.
  * `base_url_for()` already correctly appends `/v1` for Codex/OpenCode — keep it, but host is now remote. No logic change needed beyond root URL.
  * `integrations.py` writers: no change to JSON shape except `baseURL` value becomes remote. Still backs up + idempotent. Add `veilPreviousRemote`?

* `veil env` extended:
  ```
  veil env            # old loopback exports (no auth)
  veil env --remote   # includes VEIL_AUTH_TOKEN + VEIL_SERVER_URL
  ```
  Adds `export VEIL_SERVER_URL=...` and `export VEIL_AUTH_TOKEN=...` (optional) so shells that `eval "$(veil env --remote)"` get both. Upstream env exports (`ANTHROPIC_BASE_URL` etc) now point at remote URL.

* `veil status` probes `VEIL_SERVER_URL/veil/health` with bearer if present, reports `auth: ok|missing|invalid` plus tool wiring diff.

* `veil doctor` adds check `remote veil reachable with stored token`.

* Storage choice trade-off documented: `credentials.toml` is simplest; team may prefer `~/.config/opencode` already holds provider keys via `{env:KEY}` references — follow that pattern and let `credentials.toml` be the single source, with `veil env` exporting it, so no plaintext token lands in `~/.claude/settings.json`.

**Files:** `src/veil/cli.py` (parser + `_root` + `cmd_setup`), `src/veil/config.py` (client `Credentials` loader), `src/veil/integrations.py` (no-op except base URL param), new `src/veil/credentials.py` (optional, or inline in config), docs.

### 5.9 Rate limiting / DoS protection

* **In-process token bucket** (`src/veil/ratelimit.py`, new, ~120 lines, no extra dep):
  * `RateLimiter` — `dict[principal_id, TokenBucket]`, `async with limiter.check(principal)` before proxying. Config via `VEIL_RATE_LIMIT_RPS=20` and `VEIL_RATE_LIMIT_BURST=100`. Returns `429 {"error":{"type":"veil_rate_limited","message":"Rate limit exceeded, retry after 2.1s"}}` with `Retry-After` header.
  * Simple sliding window / leaky bucket; `threading.Lock` or `asyncio.Lock` per bucket. Evict idle buckets after `ttl`.
  * Global concurrency cap: `VEIL_MAX_CONCURRENT=200` via `asyncio.Semaphore`.
  * Body size cap: reject `Content-Length > VEIL_MAX_BODY_BYTES` (default 2MB) with `413` before buffering (`app.py:169`).

* Do NOT rate-limit `/veil/health`. Optionally exempt `/veil/metrics` for Prometheus.

* For multi-replica: in-process is acceptable v1 — each replica enforces its share (`rps / replicas`); Redis-backed limiter (Phase 2c) can be added later via `redis-cell` CL.THROTTLE if infra needs global precise limiting.

**Files:** `src/veil/ratelimit.py` (new), `src/veil/app.py` (middleware/limiter hook), `src/veil/config.py` (env).

### 5.10 Observability — `/metrics` and structured logs

* **Prometheus `/metrics`** (`src/veil/metrics.py`, new, ~80 lines, no dep or `prometheus_client` optional):
  ```python
  # minimal exposition without extra dep: plaintext
  # HELP veil_requests_total Total proxied requests by provider and principal
  # TYPE veil_requests_total counter
  veil_requests_total{provider="anthropic",principal="alice"} 42
  veil_findings_total{type="openai_key",category="secret"} 7
  veil_blocked_total{provider="openai"} 1
  veil_tokens_restored_total 18
  veil_request_duration_seconds_bucket{le="0.05"} 30
  ```
  Collect from `audit.py` counters + new `Histogram` for request duration + upstream latency. Implement `app.get("/metrics")` returning `text/plain; version=0.0.4`. If `prometheus_client` is installed, use it; otherwise hand-rolled.

* **Structured JSON logs** (`src/veil/logging.py`, or inline in `app.py`):
  * One line per request: `{"ts":"...","level":"info","principal":"alice","provider":"openai","path":"/v1/responses","status":200,"duration_ms":123,"findings":2,"blocked":false,"bytes_in":5120,"bytes_out":1024}`. Never includes token values, hints only if `VEIL_LOG_HINTS=1`.
  * Config: `VEIL_LOG_FORMAT=text|json`, `VEIL_LOG_LEVEL=info|debug`. Wire via `uvicorn` access log off (`access_log=False` already, `app.py:96`) and add explicit middleware that logs after response.
  * Propagate `X-Request-Id` / `X-Correlation-Id` from client to upstream to logs (helpful for tracing across replicas).

* Keep existing `src/veil/dashboard.py` and `/veil/stats` — gate them behind admin token when in shared mode if desired (`VEIL_DASHBOARD_AUTH=1`).

**Files:** `src/veil/metrics.py` (new), `src/veil/app.py` (`/metrics` route, logging middleware), `src/veil/audit.py` (add duration buckets if not in metrics), `src/veil/dashboard.py` (minor), `src/veil/config.py` (log env), tests.

---

## 6. Phased implementation plan (file-level)

Each phase is a shippable increment. Phases 1–3 are required for a usable company deployment; 4–5 polish.

### Phase 0 — Groundwork (1 day, Pam/Jim)

* Add `VEIL_SHARED`, `VEIL_MODE`, `VEIL_POLICY_FILE` env knobs to `src/veil/config.py` + document them.
* Add `docs/ENTERPRISE_DESIGN.md` (this file) + `deploy/` scaffolding (empty placeholders) so phases have a place to land.
* Add `src/veil/__init__.py` version bump policy (no functional change).
* **Done when:** `pytest -q` green, no behavior change for `127.0.0.1` solo users.

### Phase 1 — Auth + tenant-isolated vault + principal-aware audit (3–4 days)

**Goal:** a single Veil process can safely serve a whole team with no cross-tenant leakage.

1. `src/veil/auth.py` — create. Implement `ApiKeyStore` (env + file), `Principal`, `authenticate()`.
2. `src/veil/vault.py` — add `TenantTokenStores`; keep `TokenStore` intact; add `HKDF` key derivation. Unit tests in `tests/test_vault_tenant.py` (prove `principal A` tokens not resolvable under `principal B`).
3. `src/veil/audit.py` — add `principal`/`team` to entry + counters + `by_principal`. Preserve `hint`-only invariant. Update `snapshot()`/`events()` signatures.
4. `src/veil/app.py` — thread `Principal` through:
   * `require_principal` dependency (skip for `/veil/health`, require for proxy + `/veil/stats|events|reset`).
   * Replace `store = TokenStore()` with `tenant_stores = TenantTokenStores(master_key=config.master_key())`.
   * Per-request `vault = Vault(tenant_stores.for_principal(principal.id))`.
   * `audit.findings(..., principal=principal.id, team=principal.team)`.
   * Strip Veil auth header before forwarding (`providers.clean_request_headers` after auth).
   * Keep solo path: if `config.veils_shared()` is False and `VEIL_API_KEYS` unset, bypass auth (backward compat, log warning if bound to non-loopback without keys).
5. `src/veil/providers.py` — change `STRIP_REQUEST_HEADERS` to *not* include `authorization` when it is a Veil bearer? Instead auth runs before `clean_request_headers` and header is removed explicitly there — minimal change: add `VEIL_AUTH_HEADER = "x-veil-api-key"` handling.
6. `src/veil/config.py` — add `master_key()`, `api_keys()` helpers, `shared_mode()` predicate.
7. Tests: `tests/test_auth.py` (valid/invalid bearer, hashed keys, timing), `tests/test_multitenancy.py` (A/B isolation), `tests/test_audit_principal.py`.

**Done when:** `curl -H 'Authorization: Bearer bad' https://veil/.../v1/messages` → 401; two tenants mint same PII value and get different token namespaces; audit entries carry `principal`.

### Phase 2 — HA / scale-out (2–3 days, after Phase 1)

**Phase 2a — Redis shared store:**

1. `src/veil/store/__init__.py` — define `TokenStoreProtocol` (`token_for`, `resolve`, `touch`, `__len__`).
2. `src/veil/store/memory.py` — move existing `TokenStore` there, re-export from `vault.py` for compat.
3. `src/veil/store/redis.py` — new. `RedisTokenStore(prefix=f"veil:tenant:{id}:")` over `redis.asyncio`. Implement pipeline `token_for` (HMAC digest same as memory, store both directions + `EXPIRE VEIL_VAULT_TTL`). Local `LRUCache` front to avoid Redis on every chunk. Add `VEIL_REDIS_URL` / `VEIL_STORE` handling in `src/veil/config.py`. Fallback to memory if Redis down (log + emit metric `veil_redis_errors_total`).
4. `src/veil/vault.py` — `TenantTokenStores` selects `Memory` vs `Redis` per `config.store_backend()`.
5. `src/veil/app.py` — `lifespan` creates/closes Redis client if needed; handles `workers>1` warning removal (now safe).
6. `pyproject.toml` — add `redis[hiredis]>=5` as optional `enterprise` extra, or required if team wants it.

**Phase 2b — Stateless tokens (optional, feature-flagged):**

1. `src/veil/store/stateless.py` — `StatelessStore` using `cryptography.fernet.Fernet` (or `AES-GCM`). `token_for` → `[[PII_<type>_<fernet>]]`, `resolve` → decrypt. Secrets still one-way.
2. `src/veil/vault.py` — add `VEIL_STORE=stateless` path.
3. Document trade-off (token size vs no shared store) in `docs/ENTERPRISE_DESIGN.md` and `README.md`.

**Done when:** 2 replicas + Redis: mint on A, restore on B succeeds; stateless mode passes same test without Redis.

### Phase 3 — TLS + server deployment artifacts (1–2 days, parallelizable with Phase 2)

1. `src/veil/cli.py` — add `ssl_certfile`/`ssl_keyfile` wiring; `tls_config()` echo in startup banner.
2. `src/veil/config.py` — `VEIL_TLS_CERT`, `VEIL_TLS_KEY`, `VEIL_BEHIND_PROXY`.
3. `deploy/Dockerfile` + `.dockerignore` — build from `pyproject.toml`.
4. `deploy/docker-compose.yml` — single-host example with `veil` + `redis` + `nginx` (TLS).
5. `deploy/systemd/veil.service` — system unit (see §5.7), plus `deploy/systemd/README.md`.
6. `deploy/k8s/{deployment,service,configmap,secret,ingress}.yaml` — with probes on `/veil/health`.
7. `deploy/nginx/veil.conf.example` — TLS termination example.
8. `README.md` — new "Enterprise Deployment" section linking here, with `docker build` / `k8s apply` snippets. Keep existing "Autostart (solo)" section.

**Done when:** `docker build -t veil && docker run -p 8788:8788 -e VEIL_API_KEYS=veil_test veil` serves health; k8s manifests apply in `kind`/`minikube`.

### Phase 4 — Remote `veil setup` client flow + server-policy hardening (2 days)

1. `src/veil/credentials.py` (or in `src/veil/config.py`) — `Credentials` loader for `~/.veil/credentials.toml` (`[server] url`, `token`).
2. `src/veil/cli.py` — `--remote/--token/--token-file/--insecure` on `setup`/`status`/`doctor`/`env`; `_root()` remote path; `cmd_setup` handles `credentials.toml` write (0600); `cmd_status` probes remote health with bearer.
3. `src/veil/integrations.py` — confirm `base_url_for` with remote root works; add `veil-anthropic`/`veil-openai` baseURL = `https://veil.internal/.../v1`.
4. `src/veil/policy.py` + `src/veil/app.py` + `src/veil/config.py` — implement `resolve_policy` / server-floor semantics (§5.5); add `POST /veil/admin/reload` (admin token); reject client-supplied `mode` overrides.
5. Docs: `docs/CLIENT_SETUP.md` (or section in this doc) — `veil setup --remote https://veil.internal:8443 --token veil_...` → restart tool.

**Done when:** fresh dev VM: `veil setup --remote https://veil.internal:8443 --token veil_xxx && veil doctor` passes; server policy cannot be downgraded via `VEIL_MODE=off` on client.

### Phase 5 — Rate limiting + observability (1–2 days)

1. `src/veil/ratelimit.py` — token bucket + semaphore + body-size guard.
2. `src/veil/app.py` — check rate limit before buffering body; add `429` path with `Retry-After`; add concurrency semaphore in `lifespan`.
3. `src/veil/metrics.py` — `/metrics` Prometheus exposition; `Histogram` for durations.
4. `src/veil/app.py` — structured JSON request log middleware (after response), `X-Request-Id` propagation to upstream.
5. `src/veil/audit.py` — optional duration metric feed.
6. `src/veil/config.py` — `VEIL_RATE_LIMIT_*`, `VEIL_MAX_*`, `VEIL_LOG_*` env.
7. `src/veil/dashboard.py` — gate with `VEIL_DASHBOARD_AUTH` if desired.

**Done when:** `curl` flood → 429 with `Retry-After`; `curl /metrics` scrapeable; JSON logs filtered to `principal` without raw values.

---

## 7. New dependencies & config surface

### Dependencies

* Required for shared mode (keep solo dep set lean via extras):
  * `redis[hiredis]>=5` — Phase 2a (optional `enterprise` extra if you want solo install to stay tiny).
  * `cryptography>=41` — Phase 2b stateless tokens (or `fernet` via `cryptography`).
* No new required dep for Phase 1/3 — auth is stdlib (`hmac`, `hashlib`, `secrets`), rate limiting is stdlib, metrics hand-rolled.

Update `pyproject.toml`:
```toml
[project.optional-dependencies]
enterprise = ["redis[hiredis]>=5", "cryptography>=41"]
```

### New env vars (server side, all prefixed `VEIL_`)

| Var | Default | Phase | Purpose |
|-----|---------|-------|---------|
| `VEIL_SHARED` | `0` (auto `1` if `host != 127.0.0.1`) | 1 | Enable shared-mode semantics (auth required, server policy). |
| `VEIL_API_KEYS` / `VEIL_API_KEYS_FILE` | — | 1 | Bearer tokens (plaintext or `sha256:...`). |
| `VEIL_ADMIN_TOKEN` | — | 1 | Controls `/veil/admin/*`, optionally `/veil/stats`. |
| `VEIL_MASTER_KEY` | random per process | 1 | HKDF master for per-tenant HMAC; persist for stable tokens across restarts. |
| `VEIL_VAULT_MAX_PER_TENANT` | `20000` | 1 | Per-tenant LRU cap. |
| `VEIL_VAULT_TTL` | `0` (no TTL) | 1 | Token TTL secs. |
| `VEIL_STORE` | `memory` | 2 | `memory\|redis\|stateless`. |
| `VEIL_REDIS_URL` | — | 2 | e.g. `redis://redis:6379/0`. |
| `VEIL_TLS_CERT` / `VEIL_TLS_KEY` | — | 3 | Native TLS. |
| `VEIL_BEHIND_PROXY` | `0` | 3 | Trust `X-Forwarded-*`. |
| `VEIL_POLICY_FILE` | `/etc/veil/policy.toml` in shared mode | 4 | Server-floor policy path. |
| `VEIL_RATE_LIMIT_RPS` / `VEIL_RATE_LIMIT_BURST` | `20` / `100` | 5 | Per-principal bucket. |
| `VEIL_MAX_CONCURRENT` | `200` | 5 | Global semaphore. |
| `VEIL_MAX_BODY_BYTES` | `2097152` | 5 | 413 guard. |
| `VEIL_LOG_FORMAT` / `VEIL_LOG_LEVEL` / `VEIL_LOG_HINTS` | `text` / `info` / `0` | 5 | Structured logs. |
| `VEIL_DASHBOARD_AUTH` | `0` | 5 | Gate `/veil/` behind bearer. |

Client vars: `VEIL_SERVER_URL`/`VEIL_REMOTE_URL`, `VEIL_AUTH_TOKEN` (or `~/.veil/credentials.toml`).

---

## 8. Migration & rollout

1. **Solo users unchanged** — `host=127.0.0.1` and no `VEIL_API_KEYS` → old loopback path, no auth header, same `~/.veil/config.toml`. No flag day.
2. **Infra installs server** (Phase 3) on one VM with `VEIL_SHARED=1`, `VEIL_API_KEYS_FILE=/etc/veil/keys`, `VEIL_MASTER_KEY` persisted to `/etc/veil/master.key`. Provisions one `veil_<token>` per developer (or per team service account) out-of-band (1Password, Vault).
3. **Developer onboarding** — `veil setup --remote https://veil.internal:8443 --token veil_xxx` (Phase 4) → rewires `~/.claude/settings.json` etc to remote base URL. Old `127.0.0.1` wiring is saved in `veilPrevious`. `veil doctor` confirms.
4. **Rolling Redis upgrade** (Phase 2a) — deploy with `VEIL_STORE=redis` after `TenantTokenStores` ships; no client change. Monitor `veil_redis_errors_total`.
5. **Policy cutover** — copy current `~/.veil/config.toml` defaults to `/etc/veil/policy.toml` on server, then tighten `allow`/`disable` server-side. Communicate that client policy edits no longer affect redaction.

---

## 9. Testing strategy per phase

* Unit: `pytest -q` — keep 194 existing tests green; add `tests/test_auth.py`, `tests/test_multitenancy.py`, `tests/test_store_*.py`, `tests/test_ratelimit.py`, `tests/test_metrics.py`. Test vault isolation explicitly: tenant A token not resolvable by B, even with same plaintext value via HKDF.
* Integration (examples): reuse `examples/mock_upstream.py` (1-char-per-SSE event) — run Veil with bearer + Redis, curl through LB, assert placeholder split across events still reassembles and restores correctly across replicas (`examples/test_ha.py` new).
* Load: `locust` or `wrk` with N principals × RPS — assert p50/p95 latency delta < 5ms vs direct, no cross-tenant restoration, 429 behavior.
* Security: scan `src/veil/auth.py` for timing leaks (must use `compare_digest`), confirm `clean_request_headers` doesn't leak Veil bearer upstream, confirm audit JSONL never contains raw values (grep tests).

---

## 10. Open questions for god/human

1. **Redis vs stateless default** — does infra already run Redis (or ElastiCache/Memorystore)? If yes, Phase 2a is the right default; if not, lean toward stateless to avoid new infra. **Recommendation:** ship 2a, flag 2b, decide default after infra review.
2. **Key distribution** — 1Password/Vault vs static file vs OIDC-issued short-lived tokens (e.g. `veil auth login --oidc`)? Current design assumes static bearer file (simplest). Confirm.
3. **Audit retention** — `events.jsonl` on disk vs ship to Loki/CloudWatch vs S3? Current design logs to file + optional stdout JSONL; confirm sink and retention.
4. **Dashboard auth** — should `/veil/` and `/veil/stats` require `VEIL_ADMIN_TOKEN` in shared mode, or remain open with principal-filtered views? Default proposed: stats/events principal-filtered, dashboard open with redacted views.
5. **Per-team policy exceptions** — needed day-1 or can wait until policy hardening post-launch? Proposed: ship floor-only v1, add `[teams.<slug>]` overrides in a follow-up if needed.

---

## Appendix A — File change checklist (for Jim)

| File | Action | Phases |
|------|--------|--------|
| `src/veil/auth.py` | **create** | 1 |
| `src/veil/vault.py` | **edit** — add `TenantTokenStores`, HKDF, pluggable store protocol | 1, 2 |
| `src/veil/store/__init__.py` | **create** | 2 |
| `src/veil/store/memory.py` | **create** (refactor) | 2 |
| `src/veil/store/redis.py` | **create** | 2a |
| `src/veil/store/stateless.py` | **create** | 2b |
| `src/veil/audit.py` | **edit** — principal/team attribution, sinks | 1, 5 |
| `src/veil/app.py` | **edit** — auth dep, tenant vault, rate limit hook, `/metrics`, logging middleware, admin reload | 1, 2, 5 |
| `src/veil/providers.py` | **edit** — auth header ordering | 1 |
| `src/veil/policy.py` | **edit** — `resolve_policy`, server floor | 4 |
| `src/veil/config.py` | **edit** — all new env knobs | 1–5 |
| `src/veil/cli.py` | **edit** — `--remote/--token`, TLS, `veil env --remote`, startup banner | 3, 4 |
| `src/veil/credentials.py` | **create** (or inline) | 4 |
| `src/veil/ratelimit.py` | **create** | 5 |
| `src/veil/metrics.py` | **create** | 5 |
| `src/veil/service.py` | **minor** — keep solo, add system-unit note | 3 |
| `src/veil/integrations.py` | **no-op** (baseURL is already parametric) | 4 |
| `deploy/Dockerfile` | **create** | 3 |
| `deploy/.dockerignore` | **create** | 3 |
| `deploy/docker-compose.yml` | **create** | 3 |
| `deploy/systemd/veil.service` | **create** | 3 |
| `deploy/k8s/*` | **create** | 3 |
| `deploy/nginx/veil.conf.example` | **create** | 3 |
| `pyproject.toml` | **edit** — `enterprise` extra, `uvicorn[standard]` stays | 2 |
| `README.md` | **edit** — add Enterprise Deployment section | 3, 4 |
| `tests/*` | **create** — `test_auth.py`, `test_multitenancy.py`, etc. | 1–5 |

---

*End of design. Next step: Jim implements Phase 1 once god approves.*
