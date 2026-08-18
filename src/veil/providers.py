"""
Upstream routing.

One Veil instance serves every tool at once. That matters because the three
targets do not speak the same wire protocol:

  Claude Code  ->  Anthropic Messages API      POST /v1/messages
  Codex        ->  OpenAI Responses API        POST /v1/responses   (wire_api = "responses";
                                                                     Chat Completions was
                                                                     removed as an option)
  OpenCode     ->  whichever provider you wired in opencode.json - most commonly
                   OpenAI-compatible Chat Completions, or Anthropic directly

Rather than run a proxy per vendor, Veil picks the upstream from the request
itself: explicit path prefix first, then the API path, then protocol-revealing
headers, then the configured default. Every route can be overridden by env.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

# Hop-by-hop and recomputed headers. `accept-encoding` is dropped so the
# upstream answers in plaintext and the un-masker can see token boundaries.
STRIP_REQUEST_HEADERS = frozenset({
    "host", "content-length", "connection", "keep-alive", "accept-encoding",
    "transfer-encoding", "upgrade", "proxy-authorization", "proxy-connection",
    "te", "trailer", "expect",
})

STRIP_RESPONSE_HEADERS = frozenset({
    "content-length", "content-encoding", "transfer-encoding", "connection",
    "keep-alive",
})


@dataclass(frozen=True)
class Provider:
    name: str
    default_base: str
    env_var: str
    doc: str

    @property
    def base(self) -> str:
        return os.environ.get(self.env_var, self.default_base).rstrip("/")


ANTHROPIC = Provider("anthropic", "https://api.anthropic.com", "VEIL_UPSTREAM_ANTHROPIC",
                     "Claude Code, OpenCode (anthropic provider), Anthropic SDKs")
OPENAI = Provider("openai", "https://api.openai.com", "VEIL_UPSTREAM_OPENAI",
                  "Codex (Responses API), OpenCode (openai-compatible), OpenAI SDKs")
GOOGLE = Provider("google", "https://generativelanguage.googleapis.com", "VEIL_UPSTREAM_GOOGLE",
                  "Gemini CLI and google-genai clients")
OPENROUTER = Provider("openrouter", "https://openrouter.ai/api", "VEIL_UPSTREAM_OPENROUTER",
                      "OpenRouter-backed clients")

PROVIDERS = {p.name: p for p in (ANTHROPIC, OPENAI, GOOGLE, OPENROUTER)}

# Explicit prefixes let you pin a provider regardless of path shape:
#   ANTHROPIC_BASE_URL=http://127.0.0.1:8788/anthropic
_PREFIXES = {f"/{name}": p for name, p in PROVIDERS.items()}

# Path-based routing for the default, prefix-free setup.
_ANTHROPIC_PATHS = ("/v1/messages", "/v1/complete", "/v1/organizations", "/v1/files")
_OPENAI_PATHS = (
    "/v1/responses", "/v1/chat/completions", "/v1/completions", "/v1/embeddings",
    "/v1/moderations", "/v1/audio", "/v1/images", "/v1/assistants", "/v1/conversations",
)
_GOOGLE_PATHS = ("/v1beta/models", "/v1beta/openai")


@dataclass(frozen=True)
class Route:
    provider: Provider
    url: str
    path: str

    @property
    def name(self) -> str:
        return self.provider.name


def _looks_anthropic(headers) -> bool:
    lower = {k.lower() for k in headers.keys()}
    if "anthropic-version" in lower or "anthropic-beta" in lower:
        return True
    return "x-api-key" in lower and "authorization" not in lower


def resolve(path: str, headers, query: str = "", forced: str | None = None) -> Route:
    """Pick the upstream for one request.

    ``forced`` (from ``VEIL_UPSTREAM``) short-circuits everything, which keeps
    the single-upstream setup from the 0.x releases working unchanged.
    """
    path = "/" + path.lstrip("/")
    # M4: reject path traversal attempts
    # Check for literal ".." segments or encoded variants
    lower = path.lower()
    if ".." in path or "%2e%2e" in lower or "%252e" in lower:
        # Allow only if not a path segment
        segments = path.split("/")
        if ".." in segments or any("%2e%2e" in s.lower() for s in segments):
            from fastapi import HTTPException

            raise HTTPException(status_code=400, detail="invalid path")

    provider: Provider | None = None
    base: str | None = None

    for prefix, p in _PREFIXES.items():
        if path == prefix or path.startswith(prefix + "/"):
            provider = p
            path = path[len(prefix):] or "/"
            break

    if provider is None:
        if forced:
            base = forced.rstrip("/")
            provider = _guess(path, headers)
        else:
            provider = _guess(path, headers)

    if base is None:
        base = provider.base

    url = f"{base}{path}"
    if query:
        url = f"{url}?{query}"
    return Route(provider, url, path)


def _guess(path: str, headers) -> Provider:
    if path.startswith(_ANTHROPIC_PATHS):
        return ANTHROPIC
    if path.startswith(_OPENAI_PATHS):
        return OPENAI
    if path.startswith(_GOOGLE_PATHS):
        return GOOGLE
    if _looks_anthropic(headers):
        return ANTHROPIC
    return OPENAI


def clean_request_headers(headers) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in STRIP_REQUEST_HEADERS}


def clean_response_headers(headers: dict) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in STRIP_RESPONSE_HEADERS}
