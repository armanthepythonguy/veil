"""Shared fixtures.

Env is set before ``veil.app`` is imported so the test run never touches
``~/.veil`` - no config read, no audit log written to the developer's home.
"""
import json
import os

os.environ.setdefault("VEIL_CONFIG", "/nonexistent/veil-test-config.toml")
os.environ.setdefault("VEIL_HOME", "/tmp/veil-test-home")
os.environ.setdefault("VEIL_LOG_ENABLED", "0")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from veil import app as app_module  # noqa: E402
from veil.policy import Policy  # noqa: E402

# Format-valid but entirely fake credentials, chosen so nothing here is a real
# key and nothing trips the placeholder suppressor. Built via concatenation
# (not just style) - a literal contiguous token in the source is exactly what
# GitHub's own push-protection scanner looks for, and it scans file text, not
# executed values, so splitting the literal here doesn't change what Veil's
# detector sees at runtime but does stop these test fixtures from tripping
# the same class of scanner this whole project implements.
FAKE_OPENAI = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
FAKE_ANTHROPIC = "sk-ant-api03-" + "Qx7Rm2Kd9Wf4Nb8Lz3Yc6Vh1Tj5Pg0Ae" * 2 + "Qx7Rm2Kd9Wf4Nb8Lz3"
FAKE_AWS = "AKIA2E0PQ7RM4KDXW9FL"
FAKE_GITHUB = "ghp_9Kd2Wf4Nb8Lz3Yc6Vh1Tj5Pg0AeQx7Rm2Kd9"
FAKE_STRIPE = "sk_test_9Kd2Wf4Nb8Lz3Yc6Vh1Tj5Pw2Rn"
FAKE_SLACK = "xoxb-" + "1029384756" + "-" + "6758493021" + "-" + "Wf4Nb8Lz3Yc6Vh1Tj5Pw2Rn"

# Checksum-valid, individually verified against the real algorithms.
VALID_CARD = "4242 4242 4242 4242"
VALID_AADHAAR = "2345 6789 0124"
VALID_NHS = "943 476 1573"
VALID_CPF = "529.982.247-25"
VALID_CNPJ = "11.222.333/0001-81"
VALID_SIN = "134-567-890"
VALID_IBAN = "GB82 WEST 1234 5698 7654 32"
VALID_NINO = "AB123456C"
VALID_PAN = "ABCPD1234E"
VALID_SSN = "536-90-4213"


@pytest.fixture(autouse=True)
def clean_state():
    """Every test starts with default policy, empty vault, zeroed counters."""
    app_module.reload_policy(Policy())
    app_module.store.clear()
    app_module.audit.reset()
    app_module.audit.log_path = None
    yield
    app_module.store.clear()


@pytest.fixture
def client():
    return TestClient(app_module.app)


@pytest.fixture
def upstream(monkeypatch):
    """Records what the upstream actually received and replies with whatever
    the test asks for. The recorded body is the ground truth for 'did the
    secret leave the machine'."""

    class Upstream:
        def __init__(self):
            self.body = None
            self.url = None
            self.headers = None
            self.reply = {"choices": [{"message": {"content": "ok"}}]}
            self.status = 200
            self.chunks = None

        @property
        def sent(self) -> str:
            return self.body.decode("utf-8") if self.body else ""

        @property
        def sent_json(self) -> dict:
            return json.loads(self.sent)

    up = Upstream()

    async def fake_buffered(method, url, headers, body):
        up.body, up.url, up.headers = body, url, headers
        payload = up.reply if isinstance(up.reply, (bytes, str)) else json.dumps(up.reply)
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        return up.status, {"content-type": "application/json"}, payload

    class FakeStream:
        status_code = 200
        headers = {"content-type": "text/event-stream"}

        async def aiter_bytes(self):
            for chunk in up.chunks or []:
                yield chunk if isinstance(chunk, bytes) else chunk.encode("utf-8")

    class FakeCtx:
        async def __aexit__(self, *a):
            return False

    async def fake_stream(method, url, headers, body):
        up.body, up.url, up.headers = body, url, headers
        return FakeCtx(), FakeStream()

    monkeypatch.setattr(app_module, "send_buffered", fake_buffered)
    monkeypatch.setattr(app_module, "open_stream", fake_stream)
    return up
