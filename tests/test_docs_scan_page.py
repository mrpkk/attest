"""Страница /docs/scan: отвечает 200 и говорит ровно то, что делает скан.

03.12.2026: страница уже содержит разделы «что проверяется», «лимиты», «пример» и «чего скан не делает»,
но ни один тест не проверял ни отдачу страницы, ни совпадение лимитов и обязательных колонок с кодом.
Здесь проверяем именно связку «страница ↔ реализация», а не только наличие текста.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.free_scan as free_scan
import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _page(base: str, path: str) -> tuple[int, str]:
    with urllib.request.urlopen(f"{base}{path}", timeout=20) as resp:
        return resp.status, resp.read().decode("utf-8", "ignore")


def test_scan_docs_page_is_served(base):
    code, html = _page(base, "/docs/scan")
    assert code == 200
    for section in ("What is checked", "Limits, exactly", "What the scan does not do",
                    "Try it with a sample file"):
        assert section in html, f"на странице нет раздела {section}"


def test_page_names_the_required_columns(base):
    _, html = _page(base, "/docs/scan")
    for column in free_scan.EXPECTED_COLUMNS:
        assert column in html, f"страница не называет обязательную колонку {column}"


def test_sample_file_link_is_real(base):
    """Пример со страницы обязан скачиваться: битая ссылка на «пример» — это обещание без товара."""
    _, html = _page(base, "/docs/scan")
    assert "/docs/scan/sample.csv" in html
    code, body = _page(base, "/docs/scan/sample.csv")
    assert code == 200 and body.strip(), "пример пустой"
    header = body.splitlines()[0].lower()
    for column in free_scan.EXPECTED_COLUMNS:
        assert column in header, f"в примере нет колонки {column}"


def test_page_does_not_promise_more_than_the_file_limit(base, monkeypatch):
    """Лимит на странице и в коде — одно число; иначе клиент узнает правду отказом."""
    _, html = _page(base, "/docs/scan")
    kb = str(free_scan.MAX_CSV_BYTES // 1024)
    assert f"{kb} KB" in html or f"{kb} КБ" in html or f"{kb} kB" in html, f"страница не называет лимит {kb}"
