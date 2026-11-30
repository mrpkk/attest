"""Трафик на /scan должен быть измерим: страница + канал, а не только «кто-то зашёл».

01.12.2026: просмотры считались по каналу (`ref`/Referer), но не по странице — поэтому вопрос
«сколько людей пришло на /scan» не имел ответа, хотя /scan считается с 28.11. Теперь /stats отдаёт
`pages` и `channels`, а просмотр страницы пишется с её путём.
"""
from __future__ import annotations

import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.metrics as metrics_mod
import attest.service as service


@pytest.fixture()
def live(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    monkeypatch.setenv("ATTEST_METRICS", "1")
    metrics_mod.METRICS.enabled = True
    metrics_mod.METRICS.pages.clear()
    metrics_mod.METRICS.views.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=20) as resp:
        return resp.status, resp.read().decode()


def test_scan_view_is_counted_under_its_own_page(live):
    code, _ = _get(f"{live}/scan?ref=catalog-test")
    assert code == 200
    code, body = _get(f"{live}/stats")
    assert code == 200
    data = json.loads(body)
    assert data["pages"].get("/scan") == 1, data["pages"]
    assert data["channels"].get("catalog-test") == 1, data["channels"]


def test_ref_is_kept_separate_from_the_page(live):
    _get(f"{live}/scan?ref=x-thread")
    _get(f"{live}/store?ref=x-thread")
    _, body = _get(f"{live}/stats")
    data = json.loads(body)
    assert data["channels"]["x-thread"] == 2
    assert data["pages"]["/scan"] == 1 and data["pages"]["/store"] == 1


def test_stats_does_not_leak_client_data(live):
    _, body = _get(f"{live}/stats")
    for needle in ("client", "email", "ip", "payer"):
        assert needle not in body.lower(), needle
