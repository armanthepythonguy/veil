"""Phase 3 TLS + deploy tests."""
import importlib
import os

import pytest
from fastapi import HTTPException

from veil import config as config_module
from veil.providers import resolve


def test_tls_config():
    os.environ["VEIL_TLS_CERT"] = "/tmp/cert.pem"
    os.environ["VEIL_TLS_KEY"] = "/tmp/key.pem"
    importlib.reload(config_module)
    cfg = config_module.tls_config()
    assert cfg == {"cert": "/tmp/cert.pem", "key": "/tmp/key.pem"}
    assert config_module.behind_proxy() is False
    os.environ["VEIL_BEHIND_PROXY"] = "1"
    importlib.reload(config_module)
    assert config_module.behind_proxy() is True
    for k in ["VEIL_TLS_CERT", "VEIL_TLS_KEY", "VEIL_BEHIND_PROXY"]:
        os.environ.pop(k, None)
    importlib.reload(config_module)
    assert config_module.tls_config() is None


def test_path_traversal_rejected():
    with pytest.raises(HTTPException) as exc:
        resolve("/v1/../etc/passwd", {}, "", None)
    assert exc.value.status_code == 400
    with pytest.raises(HTTPException):
        resolve("/v1/%2e%2e/secret", {}, "", None)
    # normal path still works
    r = resolve("/v1/messages", {"x-api-key": "test"}, "", None)
    assert r.path == "/v1/messages"


def test_deploy_artifacts_exist():
    from pathlib import Path

    base = Path("deploy")
    assert (base / "Dockerfile").exists()
    assert (base / "docker-compose.yml").exists()
    assert (base / "systemd" / "veil.service").exists()
    assert (base / "k8s" / "deployment.yaml").exists()
    assert (base / "k8s" / "service.yaml").exists()
    assert (base / "k8s" / "configmap.yaml").exists()
    assert (base / "k8s" / "secret.yaml").exists()
    assert (base / "nginx" / "veil.conf.example").exists()
    # check Dockerfile contains enterprise extra
    assert "enterprise" in (base / "Dockerfile").read_text()
    # check systemd contains EnvironmentFile
    assert "EnvironmentFile" in (base / "systemd" / "veil.service").read_text()
