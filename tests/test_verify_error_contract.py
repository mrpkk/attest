"""Контракт ошибок /verify по HTTP: код, retryable, подсказка — не только текст.

29.11.2026: коды (ARTIFACT_REQUIRED, INVALID_JSON, BODY_TOO_LARGE) были описаны в /docs/api,
но HTTP-теста не было: проверялся только успешный путь. Клиент должен видеть машинный код.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "metrics.json")
    monkeypatch.setattr(service.AttestHandler, "free_tier", service.FreeTier(daily_limit=1))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _post(url: str, raw: bytes):
    req = urllib.request.Request(url, data=raw, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def test_missing_artifact_has_machine_code(base):
    code, body = _post(f"{base}/verify", json.dumps({"schema": {}}).encode())
    assert code == 400
    assert body.get("code") == "ARTIFACT_REQUIRED"
    assert body.get("retryable") is False
    assert body.get("hint")


def test_invalid_json_has_machine_code(base):
    code, body = _post(f"{base}/verify", b"{not json")
    assert code == 400
    assert body.get("code") == "INVALID_JSON"
    assert body.get("retryable") is False


def test_oversized_body_is_413_before_quota(base):
    huge = b'{"artifact": "' + b"x" * (service.MAX_BODY_BYTES + 10) + b'"}'
    code, body = _post(f"{base}/verify", huge)
    assert code == 413
    assert body.get("code") == "BODY_TOO_LARGE"
    assert "free_remaining" not in body or body.get("free_remaining") != 0, "квота не должна тратиться"


def test_unknown_path_is_404_with_code(base):
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(f"{base}/no-such-path-29-11", timeout=15)
    assert exc.value.code == 404
    body = json.loads(exc.value.read().decode())
    assert body.get("code") == "NOT_FOUND"
    assert body.get("path")
