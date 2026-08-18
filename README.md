# Veil

**A localhost proxy that strips secrets and PII out of your AI coding tool's prompts before they leave your machine.**

Claude Code, Codex and OpenCode read your `.env` files, your customer data, your
staging credentials — and ship all of it to a model API on every turn. Veil sits
in between, on loopback, and removes it first.

```
  Claude Code ─┐
  Codex       ─┼──▶  Veil (127.0.0.1:8788)  ──▶  api.anthropic.com
  OpenCode    ─┘        detect · redact            api.openai.com
                        restore on the way back
```

```bash
pip install veil-proxy
veil setup          # wires Claude Code, Codex and OpenCode
veil start
```

That's it. Restart your tool and it keeps working exactly as before — same
models, same API key, same streaming — except the credential in the file it just
read never reaches the provider.

---

## What it actually does

```
$ veil scan .env
found  .env  3 finding(s)
   .env:1  critical  OpenAI API key         [openai_key]    sk-…n4
   .env:2  critical  India Aadhaar number   [aadhaar]       234…24
   .env:3  medium    Email address          [email]         jan…ev
```

The same detectors run on every request body. What the upstream receives:

```diff
- "Email jane.doe@acme.dev the invoice. Card 4242 4242 4242 4242.
-  Aadhaar 2345 6789 0124. Key sk-ant-api03-Qx7Rm2Kd9Wf4…"
+ "Email [[PII_EMAIL_UQOCSB]] the invoice. Card [[PII_CREDIT_CARD_HPWA72]].
+  Aadhaar [[PII_AADHAAR_S2FOS7]]. Key [[REDACTED_ANTHROPIC_KEY]]"
```

The model reasons about the placeholders, and Veil swaps the real values back
into the response — including mid-stream — so what you read is unchanged.

---

## Why a proxy and not a network monitor

Traffic to model APIs is TLS-encrypted, so a packet sniffer sees ciphertext.
Reading the prompt off the wire means installing a **root CA** and doing
system-wide TLS interception — behaviourally identical to spyware, impossible to
ship on the Mac App Store, and an impossible sell to exactly the
security-conscious people who want this.

Veil sidesteps all of it. The tool is *configured* to send its request here, so
Veil sees plaintext with **no root CA, no network extension, no TLS
interception, and no traffic it wasn't explicitly handed.** The opt-in is the
security model.

---

## Detection

**85 detectors. 14 of them confirm a check digit before reporting anything.**

### Secrets — 59 rules

Vendor prefixes are the ground truth here, which is why regex beats a
classifier at this specific job: `sk-ant-`, `ghp_`, `AKIA`, `glpat-`, `dop_v1_`
are *definitionally* what the credential looks like — both dash-style
(`sk-proj-…`) and underscore-style (`sk_live_…`) prefixes are covered, since
the prefix is whatever the vendor picked. Covered: Anthropic, OpenAI, Google,
OpenRouter, Groq, Hugging Face, Perplexity, Cohere · AWS, GCP, Azure,
DigitalOcean, Cloudflare · GitHub, GitLab, npm, PyPI, Docker, crates.io ·
Stripe, Slack, Discord, Telegram, SendGrid, Twilio, Shopify, Square, Atlassian,
Linear, Notion, Figma, Datadog, New Relic, Sentry, Databricks, PlanetScale,
Supabase · JWTs, PEM private keys, age keys, bearer/basic credentials, database
connection URIs.

**No-prefix keys — Heroku, MongoDB Atlas, and anything else that just issues a
raw UUID or hex blob as a credential — are caught by a keyword-gated fallback**
(`HEROKU_API_KEY=…`, `X-Api-Key: …`, `.env` assignments ending `_KEY`/`_TOKEN`/
`_SECRET`), not a dedicated per-vendor rule, because there's no format to key
on. A **bare** UUID with nothing identifying it as a credential — no
assignment, no header, no keyword nearby — is deliberately left alone: it's
indistinguishable from an order id, trace id, or any other non-secret UUID in
your codebase, and flagging every one would drown the real findings in noise.
This is the same trade every scanner in this space makes (gitleaks and
trufflehog gate their own Heroku/UUID-shaped rules the same way).

### PII — 26 rules

Shape is *not* enough for numeric identifiers. Any 16 digits look like a card;
any 12 look like an Aadhaar number; a codebase is wall-to-wall ids and
timestamps. So every numeric rule runs the real algorithm:

| Identifier | Validation |
|---|---|
| Payment cards | Luhn **+ issuer range and length** (Visa/MC/Amex/Discover/JCB/Diners/UnionPay) |
| India Aadhaar | Verhoeff |
| UK NHS number | Mod-11, weights 10→2 |
| Brazil CPF / CNPJ | Double mod-11 |
| IBAN | ISO 13616 mod-97 |
| US routing number | ABA 3-7-1 weighted mod-10 |
| Canada SIN | Luhn + issuance rules |
| UK NINO, India PAN, US SSN/ITIN | Structural + administrative exclusions |

Plus email, phone (E.164 and formatted), passport, driver's licence, date of
birth, medical record number, SWIFT/BIC, and crypto addresses. IP and MAC
addresses ship **off** — they're PII under GDPR but pure noise inside a
codebase; turn them on when your threat model needs them.

Luhn alone is not a card check: a 14-digit timestamp like `20240517120000`
passes Luhn roughly one time in ten. That's a
[regression test](tests/test_detectors.py), not a hypothetical.

### What is deliberately *not* regex

Person names, street addresses, employer references, "is this proprietary
code" — regex cannot do these and Veil doesn't pretend. They're an optional
[on-device NER stage](src/veil/semantic.py), off by default:

```bash
pip install "veil-proxy[semantic]" && python -m spacy download en_core_web_sm
VEIL_SEMANTIC=1 veil start
```

Nothing in that path touches the network. A privacy proxy that ships your prompt
to a third-party NER service has just moved the leak.

### And what it must *not* flag

Coding agents read `.env.example` and READMEs constantly. `API_KEY=your_key_here`,
`user@example.com` (RFC 2606), `ghp_aaaa…`, and snake_case config values behind a
`password =` keyword are all suppressed. A scanner that cries wolf gets turned
off, and a scanner that's turned off protects nothing.

---

## Running the proxy

```bash
veil start                              # foreground, 127.0.0.1:8788, redact mode
veil start --port 9000                  # a different port
veil start --mode block                 # fail closed instead of redacting
veil start --upstream https://api.openai.com   # pin every route to one provider
```

`veil start` runs in the foreground and logs to the terminal — good for seeing
what it's doing the first time. For everyday use you want it running in the
background automatically; see [Autostart](#autostart-run-veil-at-login--boot)
below. Either way, confirm it's alive before wiring a tool to it:

```bash
curl -s localhost:8788/veil/health
# {"ok":true,"version":"1.0.0","mode":"redact", ...}
```

`veil start` always reads `~/.veil/config.toml` first (`mode`, `port`,
detector policy) and env vars override it for that one run — nothing below
requires editing the config file if a flag or `VEIL_*` var does the job.

---

## Tool support

One Veil instance serves all three at once — the upstream is chosen per request
from the path, so Claude Code and Codex can share a port while talking different
protocols. `veil setup` does all of this for you:

```bash
veil start &                # or: veil service install  (see Autostart)
veil setup                  # wires Claude Code, Codex, and OpenCode in one pass
veil status                 # confirm what's actually wired
```

Restart each tool afterward — they read their config at startup, not live.
Everything below is what `veil setup` does per tool, for when you want to wire
one by hand, wire a machine that can't reach `veil` on PATH, or just want to
know what changed.

### Claude Code

Wire protocol: **Anthropic Messages** (`/v1/messages`).

```bash
veil setup claude-code
```

writes `~/.claude/settings.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8788"
  }
}
```

Your existing `model`, `permissions`, and every other key in that file are left
untouched — only `env.ANTHROPIC_BASE_URL` is added or updated. If the key was
already set to something else (a corporate gateway, say), the old value is
saved under `veilPrevious` so `veil unlink claude-code` can restore it exactly.

By hand, without touching the config file:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8788
claude
```

Claude Code appends `/v1/messages` itself, so it gets the **bare** proxy root —
no `/v1` suffix. Your `ANTHROPIC_API_KEY` (or Claude subscription auth) is
untouched; it still flows straight through to `api.anthropic.com` in the
`x-api-key` / OAuth header. Veil only ever touches the prompt body.

Verify: run `claude`, ask it something, then `curl -s localhost:8788/veil/stats`
— `requests` should have incremented.

### Codex

Wire protocol: **OpenAI Responses** (`/v1/responses`). Codex retired Chat
Completions as a provider option — every custom provider must declare
`wire_api = "responses"`, which is exactly what Veil speaks, so nothing is lost
by proxying it.

```bash
veil setup codex
```

writes `~/.codex/config.toml`:

```toml
model_provider = "veil"

[model_providers.veil]
name = "Veil (local redaction proxy)"
base_url = "http://127.0.0.1:8788/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
```

Anything else already in that file — `model`, `approval_policy`, sandbox
settings — is preserved; the writer only touches the block above (delimited so
`veil unlink codex` removes exactly what it added, nothing more).

By hand:

```toml
# ~/.codex/config.toml
model_provider = "veil"

[model_providers.veil]
name = "Veil"
base_url = "http://127.0.0.1:8788/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
```

Codex needs the **`/v1`** suffix (unlike Claude Code) because it appends
`/responses` itself. `env_key` just tells Codex which environment variable
holds your real OpenAI key — Codex reads it locally and sends it straight to
Veil, which forwards it unmodified to `api.openai.com`.

Verify: run `codex`, give it a task, then check `curl -s localhost:8788/veil/stats`.

### OpenCode

Wire protocol: whichever AI SDK provider you configure — most commonly
Anthropic or an OpenAI-compatible endpoint, and Veil answers both on the same
port by routing on the request path.

```bash
veil setup opencode
```

writes `opencode.json` (`~/.config/opencode/opencode.json` by default, or the
project-local one with `veil setup --project opencode`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "provider": {
    "veil-anthropic": {
      "npm": "@ai-sdk/anthropic",
      "name": "Veil → Anthropic",
      "options": { "baseURL": "http://127.0.0.1:8788/v1", "apiKey": "{env:ANTHROPIC_API_KEY}" },
      "models": { "claude-sonnet-4-5": { "name": "Claude Sonnet 4.5 (via Veil)" } }
    },
    "veil-openai": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Veil → OpenAI",
      "options": { "baseURL": "http://127.0.0.1:8788/v1", "apiKey": "{env:OPENAI_API_KEY}" },
      "models": { "gpt-5.1": { "name": "GPT-5.1 (via Veil)" } }
    }
  }
}
```

Every other provider and setting already in `opencode.json` is preserved; only
the `veil-anthropic` / `veil-openai` provider entries are added. Pick either as
your active model in OpenCode's model picker (`/models` or the config's
`model` field) — both routes end up back at the same Veil instance.

By hand, the same block above dropped into your `opencode.json`'s `provider`
key works unmodified.

Verify: switch OpenCode's model to one of the `veil-*` providers, send a
message, then check `curl -s localhost:8788/veil/stats`.

### Anything else

Cursor, Gemini CLI, aider, a raw `curl`, a Python script — anything that reads
`ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` from the environment:

```bash
eval "$(veil env)"
# export ANTHROPIC_BASE_URL=http://127.0.0.1:8788
# export OPENAI_BASE_URL=http://127.0.0.1:8788/v1
# export OPENAI_API_BASE=http://127.0.0.1:8788/v1
# export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8788
```

### Undoing all of it

```bash
veil unlink            # every tool
veil unlink codex       # just one
```

Setup is idempotent (running it twice changes nothing) and backs up every file
before touching it (`*.veil-backup-<timestamp>` next to the original).
`veil unlink` restores a pre-existing gateway URL if there was one, or removes
the key entirely if Veil is all that was ever there.

**Your real API key is never affected by any of this.** Auth headers pass
through to the real provider verbatim in every case above — Veil redacts the
*prompt body*, never the credential your tool authenticates with.

---

## Autostart: run Veil at login / boot

Wiring the tools is pointless if the proxy isn't already running when they
start. `veil service install` registers Veil with your OS's native service
manager — no custom daemon, no cron job, so you get real crash-restart and
correct boot ordering for free:

```bash
veil service install          # register + start now
veil service status           # is it registered, is it running
veil service uninstall        # stop and remove it
```

| OS | Backend | Where it's registered |
|---|---|---|
| macOS | `launchd` (per-user LaunchAgent) | `~/Library/LaunchAgents/dev.veil.proxy.plist` |
| Linux | `systemd` (per-user unit) | `~/.config/systemd/user/veil.service` |
| Windows | Task Scheduler (on-logon task) | Task Scheduler Library → "Veil Proxy" |

All three run `{the interpreter Veil is installed into} -m veil start` — never
a `veil` resolved off some other PATH, which is the usual way a background
service silently starts the wrong version. Settings come from
`~/.veil/config.toml`, so `veil config --show` / edit it and restart the
service rather than reinstalling.

```bash
veil service install --port 9000     # non-default port, if you're using one
```

**Linux only, headless/server machines:** a per-user systemd unit normally
stops when you log out. Run this once so it keeps running:

```bash
loginctl enable-linger $(whoami)
```

Logs: `veil service install` prints the exact command for your platform
(`tail -f ~/.veil/service.log` on macOS, `journalctl --user -u veil.service -f`
on Linux).

---

## Modes

| `VEIL_MODE` | Behaviour |
|---|---|
| `redact` *(default)* | Mask secrets one-way, mask PII reversibly, forward |
| `block` | Refuse the request if a secret is found — fail closed |
| `alert` | Never modify; only record what *would* have leaked |
| `off` | Plain pass-through proxy |

Blocked requests come back in the upstream's own error dialect, so the tool
renders a real message instead of a parse failure:

```json
{ "type": "error",
  "error": { "type": "invalid_request_error",
             "message": "Blocked by Veil before leaving this machine: GitHub token. …" } }
```

Individual rules can hard-block even in `redact` mode — `private_key_block` does
by default.

---

## Design decisions worth knowing about

**Tokens are stable across turns.** An agent replays the entire conversation
every turn. If one email became `[[PII_EMAIL_1]]` in turn 1 and `[[PII_EMAIL_3]]`
in turn 2, the model would lose referential identity *and* every Anthropic
prompt-cache prefix would miss — a real line on your bill. So a token is a keyed
HMAC of (type, value): deterministic, unguessable without the key, and stable
for the life of the process. The mapping lives only in memory. It is never
logged, never written to disk, never sent upstream.

**Secrets are one-way; PII is reversible.** The model never needs your key, and
you never want it coming back through a tool call into a file on disk. PII is
different — the model has to reason about it, and you have to read the answer.
(`[secrets] reversible = true` if you genuinely need round-tripping.)

**The body walk is shape-agnostic.** Anthropic Messages, Chat Completions and
Responses disagree about where prompt text lives, and all three keep moving.
Veil walks *every* string in the JSON body and deny-lists the places redaction
would be wrong — tool schemas, ids, model names, base64 image blobs. A
per-vendor field map silently springs a leak the day a provider ships a new
field; this doesn't.

**Streaming is SSE-aware, not byte-level.** This is the part a naive
implementation gets wrong. Models emit a few characters per delta, so a
placeholder routinely arrives as `{"delta":{"text":"[[PII_"}}` in one event and
`{"delta":{"text":"EMAIL_4F2A]]"}}` in the next. Search-and-replace over the
byte stream can *never* match that — `"}}\n\ndata: {"` sits between the halves.
Veil reassembles the token across events inside the decoded text field, and
holds bytes back only when a partial token is actually in flight, so ordinary
output streams with zero added latency.

**The audit log stores fingerprints, never values.** Events look like
`{"type": "openai_key", "hint": "sk…n4 (len 28)"}`. A security tool that writes
every secret it finds into a log file is a vulnerability with a dashboard.

---

## CLI

```
veil start                 run the proxy in the foreground
veil service install       register it with launchd/systemd/Task Scheduler
veil service status        is the autostart service registered and running
veil service uninstall     stop and remove the autostart service
veil setup [tool…]         wire Claude Code / Codex / OpenCode (default: all)
veil unlink [tool…]        put every config file back
veil status                what's wired, and is the proxy up
veil scan FILE|DIR|-       run the detectors over files, a diff, or stdin
veil rules                 list all 85 detectors and which are active
veil stats                 counters from a running proxy
veil env                   shell exports for any other client
veil doctor                verify the whole setup end to end
veil config --show         create / print ~/.veil/config.toml
```

`veil scan` doubles as a pre-commit and CI check:

```bash
git diff --cached | veil scan --strict -     # exits 1 on any finding
veil scan --strict --exclude '*/fixtures/*' src/
```

Add `# veil:allow` to a line to suppress it. That's scan-only by design — in the
proxy, a "comment" is attacker-supplied text inside somebody's prompt.

---

## Dashboard

`http://127.0.0.1:8788/veil/` — live counters, detector breakdown, recent
findings. Self-contained HTML: no build step, no CDN, no fonts, no telemetry. It
reads the same `/veil/stats` and `/veil/events` endpoints any script can, and
those endpoints don't carry raw values, so it can't display one.

---

## Configuration

`~/.veil/config.toml` (`veil config` writes an annotated default). Every value
has an env override.

```toml
mode = "redact"
port = 8788

[detect]
secrets = true
pii     = true
enable  = ["ipv4"]            # rules that ship off by default
disable = ["eth_address"]

[allow]
values = ["support@acme.dev", "/ACME-\\d+/"]   # slashes = regex

[block]
rules = ["private_key_block"]  # hard-block even in redact mode

[secrets]
reversible = false

[log]
enabled = true
path = "~/.veil/events.jsonl"
```

Route overrides: `VEIL_UPSTREAM` pins every request to one base URL;
`VEIL_UPSTREAM_ANTHROPIC` / `_OPENAI` / `_GOOGLE` / `_OPENROUTER` retarget
individual providers (an internal gateway, a local model, LiteLLM).

---

## Try it without touching a real API

```bash
uvicorn examples.mock_upstream:app --port 9999      # echoes what it receives
VEIL_UPSTREAM=http://localhost:9999 veil start

curl -s localhost:8788/v1/messages -H 'content-type: application/json' -d '{
  "model":"claude-sonnet-4-5","max_tokens":100,
  "messages":[{"role":"user","content":"mail jane@acme.dev, card 4242 4242 4242 4242"}]}'

cat received.log     # exactly what left the machine — masked
```

The mock streams **one character per SSE event**, which splits every placeholder
across event boundaries on purpose. If the un-masker is wrong, you see it
immediately.

---

## Tests

```bash
pip install -e ".[dev]" && pytest -q      # 194 tests
```

Covering: every checksum against known-good and known-bad values; detector
recall on 20+ credential formats and precision on real source-code lines;
request shapes for all three tools including tool results and image blobs; token
stability across turns; SSE reassembly under 1-byte chunking; all four modes;
the config-file writers round-tripped; and the launchd/systemd/Task Scheduler
service backends against a mocked OS (install/uninstall/status, and that the
generated unit always points at the running interpreter).

CI also runs `veil scan --strict` over Veil's own source. If the detectors fire
on this codebase, they're too loose to sit in anyone's request path.

---

## Limitations

- **Not a sandbox.** Veil sees what the tool sends it. A tool configured to
  bypass the proxy bypasses the proxy.
- **Names and addresses need the semantic stage.** Regex will not find them.
- **Keyword-gated PII.** `passport`, `drivers_license`, `swift_bic`, `date_of_birth`,
  `medical_record_number`, `imei`, and `aba_routing` all require an adjacent
  keyword (`Passport No:`, `DOB:`, `MRN:`, `IMEI:`, `routing number`, etc.). A
  bare `X1234567` — or a bare 9-digit number, or a bare 15-digit number — in a
  CSV dump with no header is indistinguishable from any other id of the same
  shape. A keyword-free variant of both `aba_routing` and `imei` was tried and
  removed: their checksums are only mod-10/Luhn, which ~1 in 10 *random*
  numbers of the right length pass by chance, so an unkeyed rule would have
  cried wolf on a meaningful fraction of ordinary numeric literals in any real
  codebase (measured empirically — see `tests/test_detectors.py`). If your
  threat model includes header-less CSV/JSON customer dumps, enable the
  semantic NER stage (`VEIL_SEMANTIC=1`) or add a pre-processing column-header
  check outside Veil.
- **Redaction can confuse a model.** Asking an agent to "fix the regex that
  parses this email" when the email is masked will produce a worse answer. Use
  `[allow]` for values that must stay visible.
- **Prompt-cache warm-up.** The first turn after a new value appears is a cache
  miss. Stable tokens mean every later turn hits.

---

## License

MIT
