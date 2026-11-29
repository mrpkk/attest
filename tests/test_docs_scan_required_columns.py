"""Страница /docs/scan называет колонки, которые реально нужны сканеру.

30.11.2026: страница подробно объясняла проверки, но не говорила, какой файл присылать. Покупатель
узнавал про формат только после отказа. Колонки берутся из `free_scan.EXPECTED_COLUMNS`, а не из текста.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service
from attest.free_scan import EXPECTED_COLUMNS, parse_csv


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_page_lists_every_expected_column(base):
    page = urllib.request.urlopen(f"{base}/docs/scan", timeout=20).read().decode()
    for column in EXPECTED_COLUMNS:
        assert f"<code>{column}</code>" in page, column


def test_page_promises_named_missing_columns_not_guessed(base):
    page = urllib.request.urlopen(f"{base}/docs/scan", timeout=20).read().decode()
    assert "names what could not be checked" in page
    assert "we do not guess the header" in page


def test_scanner_still_accepts_a_file_without_all_columns():
    """Обещание «присылайте как есть» проверяется поведением парсера, а не текстом."""
    result = parse_csv("date,amount\n2026-11-01,0.42\n2026-11-01,0.42\n")
    assert result["rows"] == 2
    assert result["columns"] == ["date", "amount"]
