"""Число строк в примере одно на весь продукт: 4 и 6 одновременно — это несогласованность.

30.11.2026: на /free-scan инлайн-пример был из 4 строк и подпись «4 rows», на /docs/scan скачивался
sample.csv из 6 строк с подписью «6 rows», а пример ответа говорил «Read: 4 rows». Покупатель видел две
разные цифры в одном продукте.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service
from attest.free_scan import SAMPLE_CSV


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _rows() -> int:
    return len([line for line in SAMPLE_CSV.strip().splitlines()[1:] if line.strip()])


def test_every_page_names_the_same_number_of_rows(base):
    rows = _rows()
    for path in ("/free-scan", "/docs/scan"):
        page = urllib.request.urlopen(f"{base}{path}", timeout=20).read().decode()
        assert f"{rows} rows" in page, f"{path} не называет {rows} rows"
        assert "4 rows" not in page, f"{path} всё ещё обещает 4 rows"


def test_reply_example_reads_the_same_number(base):
    page = urllib.request.urlopen(f"{base}/docs/scan", timeout=20).read().decode()
    assert f"Read: {_rows()} rows" in page


def test_downloaded_sample_matches_the_constant(base):
    body = urllib.request.urlopen(f"{base}/docs/scan/sample.csv", timeout=15).read().decode()
    assert body.strip() == SAMPLE_CSV.strip()
