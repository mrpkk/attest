"""Примеры в /docs/api должны работать при копипасте.

29.11.2026: `you@example.com` Cloudflare подменял на «[email protected]» — клиент копировал
пример и получал невалидный email. Плейсхолдер без «@» маскировка не трогает.
"""
from __future__ import annotations

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    monkeypatch.setattr(service.AttestHandler, "free_tier", service.FreeTier(daily_limit=5))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_no_email_that_cloudflare_masks(base):
    page = urllib.request.urlopen(f"{base}/docs/api", timeout=15).read().decode()
    assert "you@example.com" not in page
    assert "YOUR_EMAIL" in page


def test_health_and_log_head_examples_work(base):
    assert json.loads(urllib.request.urlopen(f"{base}/health", timeout=15).read())["status"] == "ok"
    head = json.loads(urllib.request.urlopen(f"{base}/log/head", timeout=15).read())
    assert head


def test_verify_example_from_the_page_returns_a_verdict(base):
    payload = json.dumps({"artifact": {"findings": [{"id": "f1", "title": "checked the schema"}]}}).encode()
    req = urllib.request.Request(f"{base}/verify", data=payload, method="POST",
                                 headers={"Content-Type": "application/json"})
    body = json.loads(urllib.request.urlopen(req, timeout=20).read())
    assert body.get("verdict") and body.get("trust_score") is not None
