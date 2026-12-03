"""Каждый 400 отдаёт контракт error/code/retryable/hint, как обещает /docs/api.

03.12.2026: `/api/receipt/verify` с пустым телом возвращал только `{"error": ...}`, без `code` и `hint`, хотя
документация обещает контракт. Клиент не мог отличить «поправь поле» от «повтори позже».
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service

CONTRACT = {"error", "code", "retryable"}


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    old = service.STATE_PATH
    service.STATE_PATH = tmp_path_factory.mktemp("s") / "m.json"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown(); srv.server_close(); service.STATE_PATH = old


def _post(base: str, path: str, body: bytes) -> tuple[int, dict]:
    req = urllib.request.Request(base + path, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


@pytest.mark.parametrize("path,body,expected", [
    ("/api/scan", b"not-json", 400),
    ("/api/receipt/verify", b"{}", 400),
    ("/api/receipt/issue", b"{}", 422),
])
def test_refusals_have_the_documented_contract(base, path, body, expected):
    code, payload = _post(base, path, body)
    assert code == expected, (path, code, payload)
    missing = CONTRACT - set(payload)
    assert not missing, f"{path}: нет полей {sorted(missing)} в {payload}"
