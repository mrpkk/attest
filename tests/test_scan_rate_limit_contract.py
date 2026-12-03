"""429 на /api/scan: документация обещает Retry-After — сервис обязан его отдать.

03.12.2026: `/docs/api` писала «burst-limited per IP; 429 with Retry-After», а в ответе не было ни заголовка,
ни `code`, ни `retryable` — клиент повторял сразу и получал ещё один 429. Лимит в тексте был «burst», то есть
никакой: теперь цифра одна на код и на документацию.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service
from attest.docs_api import page_html


@pytest.fixture()
def site(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    service.AttestHandler._scan_hits.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()
    service.AttestHandler._scan_hits.clear()


def _post(base: str) -> tuple[int, dict, dict]:
    req = urllib.request.Request(f"{base}/api/scan", data=json.dumps({"url": "http://x"}).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read()), dict(r.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}"), dict(exc.headers)


def test_429_carries_retry_after_and_the_error_contract(site):
    for _ in range(service.AttestHandler.SCAN_PER_HOUR):
        code, _, _ = _post(site)
        assert code != 429, "лимит сработал раньше заявленного"
    code, body, headers = _post(site)
    assert code == 429
    assert body.get("code") == "RATE_LIMITED" and body.get("retryable") is True
    assert body.get("hint"), "клиенту нужно сказать, когда повторять"
    wait = headers.get("Retry-After")
    assert wait and wait.isdigit() and 1 <= int(wait) <= 3600, headers


def test_retry_after_is_not_longer_than_the_window(site):
    service.AttestHandler._scan_hits.clear()
    code, _, headers = _post(site)
    assert code != 429
    # после 10 отказов ждём не больше часа — окно фиксированное
    for _ in range(service.AttestHandler.SCAN_PER_HOUR):
        _post(site)
    _, _, headers = _post(site)
    assert 1 <= int(headers["Retry-After"]) <= 3600


def test_docs_state_the_same_limit_as_the_code():
    html = page_html()
    assert f"{service.AttestHandler.SCAN_PER_HOUR} scans per hour" in html
    assert "RATE_LIMITED" in html and "Retry-After" in html
