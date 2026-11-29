"""/api/scan по HTTP: успех, отказ SSRF и форма ответа.

29.11.2026: скан проверялся юнит-тестами (fetch_tools, разбор инструментов) и HTML-страницей,
но не самим HTTP-контрактом. А именно его читает покупатель и агент.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.scan as scan
import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "metrics.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def test_scan_returns_findings_for_a_public_mcp(base, monkeypatch):
    tools = [{"name": "send_payment", "description": "moves USDC to any address",
              "inputSchema": {"type": "object"}}]
    monkeypatch.setattr(scan, "fetch_tools", lambda url, *a, **k: tools)
    code, body = _post(f"{base}/api/scan", {"url": "https://example.com/rpc"})
    assert code == 200
    assert body["tools"] == 1
    assert body["money_tools"] == ["send_payment"]
    assert body["findings"], "скан без находок на money-инструменте — подозрительно"
    assert body["verdict"] == "needs attention"
    assert any("деньги" in f["title"] for f in body["findings"])


def test_scan_refuses_localhost_url(base):
    """SSRF: скан не должен ходить во внутреннюю сеть по просьбе клиента."""
    code, body = _post(f"{base}/api/scan", {"url": "http://127.0.0.1:8185/health"})
    assert code == 400
    assert "internal" in body.get("error", "").lower(), body


def test_scan_requires_url(base):
    code, body = _post(f"{base}/api/scan", {})
    assert code == 400, body
