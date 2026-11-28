"""Публичные страницы денежного пути: /pay, /thanks, /subscribe, /start, /verify (GET).

29.11.2026: они были покрыты только косвенно (исходник, юнит-функции). Если любая из них отдаст 500,
покупатель увидит «сломалось» ровно в момент оплаты, а suite останется зелёным.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from attest.service import AttestHandler


@pytest.fixture()
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def test_pay_page_is_html(base):
    code, body = _get(f"{base}/pay")
    assert code == 200
    assert "<html" in body.lower()
    assert "USDC" in body or "usdc" in body


def test_thanks_page_answers_without_key(base):
    code, body = _get(f"{base}/thanks")
    assert code == 200, "страница благодарности не должна падать без key"
    assert "<html" in body.lower()


def test_subscribe_offers_are_stated(base):
    code, body = _get(f"{base}/subscribe")
    assert code == 200
    assert "x402" in body.lower() or "usdc" in body.lower()


def test_start_page_is_html(base):
    code, body = _get(f"{base}/start")
    assert code == 200
    assert "<html" in body.lower()


def test_verify_get_explains_that_post_is_needed(base):
    code, body = _get(f"{base}/verify")
    assert code == 200, "GET /verify должен объяснять, а не отдавать 404/500"
    assert "post" in body.lower()


def test_pricing_json_has_plans(base):
    code, body = _get(f"{base}/pricing")
    assert code == 200
    data = json.loads(body)
    assert data, "пустой прайс"
