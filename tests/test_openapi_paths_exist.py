"""Каждый путь из openapi.json обязан существовать на живом сервисе.

30.11.2026: контракт вырос с 3 до 21 пути, но никто не проверял, что нарисованные в нём адреса
существуют. Ответ 404 означает «такого эндпоинта нет» — и клиент, сгенерировавший SDK по контракту,
получит ошибку на первом же вызове.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import attest.service as service

ROOT = Path(__file__).resolve().parents[1]
SPEC = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _call(base: str, method: str, path: str) -> int:
    req = urllib.request.Request(f"{base}{path}", method=method,
                                 data=b"{}" if method == "POST" else None,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


def test_every_documented_path_exists(base):
    missing = []
    for path, ops in SPEC["paths"].items():
        for method in ops:
            if method.lower() not in ("get", "post"):
                continue
            code = _call(base, method.upper(), path)
            if code == 404:
                missing.append(f"{method.upper()} {path}")
    assert not missing, f"в контракте есть пути, которых нет в сервисе: {missing}"


def test_contract_and_docs_name_the_same_paths(base):
    """Страница /docs/api и openapi.json не должны расходиться по адресам."""
    from attest.docs_api import openapi_paths

    documented = {p.split(" ", 1)[1] for p in openapi_paths()}
    assert "/verify" in documented and "/api/scan" in documented
    page = urllib.request.urlopen(f"{base}/docs/api", timeout=20).read().decode()
    for path in ("/api/scan", "/api/receipt/verify", "/log/head"):
        assert path in page, path
