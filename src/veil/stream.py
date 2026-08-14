"""
Streaming response un-masking.

Every tool Veil targets streams by default, so this is the normal path, not an
edge case. It has to survive three separate ways a placeholder gets torn apart
on its way back:

  1. **Chunk boundaries.** ``[[PII_EM`` arrives, ``AIL_4F2A]]`` arrives next.
  2. **UTF-8 boundaries.** A code point split across chunks. Calling
     ``bytes.decode()`` per chunk turns every emoji in a model response into a
     replacement character, so an incremental decoder is mandatory.
  3. **SSE event boundaries.** This is the one that actually matters and the one
     a naive implementation gets wrong. Models emit a few characters per delta,
     so a placeholder routinely arrives as ``{"delta":{"text":"[[PII_"}}`` in
     one event and ``{"delta":{"text":"EMAIL_4F2A]]"}}`` in the next. Byte-level
     search-and-replace can never match that, because ``"}}\\n\\ndata: {"`` sits
     between the two halves. The token has to be reassembled *across events, in
     the decoded text field*, which is what :class:`SSEUnmasker` does.

So there are two implementations: an SSE-aware one for ``text/event-stream``,
and a plain byte-level one for everything else.
"""
from __future__ import annotations

import codecs
import json
from typing import Any

from .vault import MAX_TOKEN_LEN, TOKEN_RE, Vault

# Where each provider puts the incremental text of a streamed response. This is
# the one place per-vendor knowledge is worth having: it is small, it is stable,
# and getting it right is what makes cross-event reassembly possible.
_DELTA_PATHS: tuple[tuple[str, ...], ...] = (
    ("delta", "text"),                        # Anthropic content_block_delta
    ("delta", "partial_json"),                # Anthropic tool_use input
    ("delta", "thinking"),                    # Anthropic extended thinking
    ("choices", "0", "delta", "content"),     # OpenAI chat completions
    ("choices", "0", "text"),                 # OpenAI legacy completions
    ("delta",),                               # OpenAI Responses *.delta events
)


def _get_path(obj: Any, path: tuple[str, ...]) -> str | None:
    node = obj
    for key in path:
        if isinstance(node, list):
            if not key.isdigit() or int(key) >= len(node):
                return None
            node = node[int(key)]
        elif isinstance(node, dict):
            if key not in node:
                return None
            node = node[key]
        else:
            return None
    return node if isinstance(node, str) else None


def _set_path(obj: Any, path: tuple[str, ...], value: str) -> None:
    node = obj
    for key in path[:-1]:
        node = node[int(key)] if isinstance(node, list) else node[key]
    last = path[-1]
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value


class _Swapper:
    """Token substitution plus the carry logic shared by both implementations."""

    def __init__(self, vault: Vault) -> None:
        self.vault = vault
        self.restored = 0
        self._carry = ""

    def swap(self, text: str) -> str:
        if "[[" not in text:
            return text

        def repl(m):
            original = self.vault.resolve(m.group(0))
            if original is None:
                return m.group(0)
            self.restored += 1
            return original

        return TOKEN_RE.sub(repl, text)

    def split(self, buf: str) -> tuple[str, str]:
        """Return (emit, carry), holding back only an unterminated ``[``.

        A complete token has already been substituted, so the only thing worth
        keeping is a possible token head whose closing ``]]`` is still in
        flight. Take the *earliest* such position - taking the last one would
        slice the token's own opening bracket off and corrupt it.
        """
        idx = buf.find("[", max(0, len(buf) - MAX_TOKEN_LEN))
        while idx != -1:
            if "]]" not in buf[idx:]:
                return buf[:idx], buf[idx:]
            idx = buf.find("[", idx + 1)
        return buf, ""

    def push(self, text: str) -> str:
        """Feed the next piece of a logically continuous text stream."""
        emit, self._carry = self.split(self.swap(self._carry + text))
        return emit

    def drain(self) -> str:
        tail, self._carry = self.swap(self._carry), ""
        return tail

    @property
    def pending(self) -> bool:
        return bool(self._carry)


class StreamUnmasker:
    """Byte-level un-masker. Correct for any stream whose placeholders are not
    split by an encoding layer - plain JSON streams, NDJSON, raw text."""

    def __init__(self, vault: Vault, enabled: bool = True) -> None:
        self.enabled = enabled
        self._s = _Swapper(vault)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    @property
    def restored(self) -> int:
        return self._s.restored

    def feed(self, chunk: bytes) -> bytes:
        if not self.enabled:
            return chunk
        text = self._decoder.decode(chunk)
        if not text and not self._s.pending:
            return b""
        return self._s.push(text).encode("utf-8")

    def flush(self) -> bytes:
        if not self.enabled:
            return b""
        return (self._s.push(self._decoder.decode(b"", final=True)) + self._s.drain()).encode("utf-8")


class SSEUnmasker:
    """Event-aware un-masker for ``text/event-stream``.

    Events are buffered until complete, the text delta is pulled out of the
    JSON payload, and the token stream is reassembled across events. A held-back
    partial token is carried into the next event's text, so ordering and SSE
    framing are preserved exactly - only the split point moves.
    """

    def __init__(self, vault: Vault, enabled: bool = True) -> None:
        self.enabled = enabled
        self._s = _Swapper(vault)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buf = ""
        self._last_template: tuple[tuple[str, ...], dict] | None = None

    @property
    def restored(self) -> int:
        return self._s.restored

    # --- api ---
    def feed(self, chunk: bytes) -> bytes:
        if not self.enabled:
            return chunk
        self._buf += self._decoder.decode(chunk)
        out: list[str] = []
        while True:
            idx = self._buf.find("\n\n")
            if idx == -1:
                break
            block, self._buf = self._buf[: idx + 2], self._buf[idx + 2:]
            out.append(self._event(block))
        return "".join(out).encode("utf-8")

    def flush(self) -> bytes:
        if not self.enabled:
            return b""
        self._buf += self._decoder.decode(b"", final=True)
        out = self._event(self._buf) if self._buf.strip() else ""
        self._buf = ""
        tail = self._s.drain()
        if tail:
            out += self._synthetic(tail)
        return out.encode("utf-8")

    # --- internals ---
    def _event(self, block: str) -> str:
        lines = block.split("\n")
        data_idx = [i for i, ln in enumerate(lines) if ln.startswith("data:")]
        if not data_idx:
            return block

        payload = "\n".join(lines[i][5:].lstrip() for i in data_idx)
        if payload.strip() in ("", "[DONE]"):
            return block

        try:
            obj = json.loads(payload)
        except json.JSONDecodeError:
            # Not JSON: fall back to a plain in-place substitution.
            return self._s.swap(block)

        for path in _DELTA_PATHS:
            value = _get_path(obj, path)
            if value is None:
                continue
            _set_path(obj, path, self._s.push(value))
            self._last_template = (path, obj)
            return self._rebuild(lines, data_idx, obj)

        # No known delta field: substitute complete tokens wherever they appear.
        return self._rebuild(lines, data_idx, _swap_tree(obj, self._s.swap))

    @staticmethod
    def _rebuild(lines: list[str], data_idx: list[int], obj: Any) -> str:
        """Re-render the event, collapsing a multi-line data payload into one."""
        rendered = f"data: {json.dumps(obj, ensure_ascii=False)}"
        first, extra = data_idx[0], set(data_idx[1:])
        return "\n".join(
            rendered if i == first else ln
            for i, ln in enumerate(lines)
            if i not in extra
        )

    def _synthetic(self, text: str) -> str:
        """Emit whatever is still held when the stream ends, reusing the shape
        of the last delta event so the client parses it like any other."""
        if self._last_template is None:
            return text
        path, obj = self._last_template
        clone = json.loads(json.dumps(obj))
        _set_path(clone, path, text)
        return f"data: {json.dumps(clone, ensure_ascii=False)}\n\n"


def _swap_tree(node: Any, swap) -> Any:
    if isinstance(node, str):
        return swap(node)
    if isinstance(node, dict):
        return {k: _swap_tree(v, swap) for k, v in node.items()}
    if isinstance(node, list):
        return [_swap_tree(v, swap) for v in node]
    return node


def make_unmasker(vault: Vault, content_type: str, enabled: bool = True):
    """Pick the right implementation from the upstream's declared content type."""
    if "event-stream" in (content_type or "").lower():
        return SSEUnmasker(vault, enabled)
    return StreamUnmasker(vault, enabled)
