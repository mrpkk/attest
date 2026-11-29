"""/docs/scan: пример должен быть скачиваемым и совпадать с описанием на странице.

29.11.2026: пример ответа был текстом, но проверить его было нечем — покупатель не мог прогнать
тот же файл. Теперь есть /docs/scan/sample.csv, синтетический.
"""
from __future__ import annotations

import io
import threading
import urllib.request
from http.server import ThreadingHTTPServer

from attest.free_scan import EXPECTED_COLUMNS, SAMPLE_CSV, parse_csv
from attest.product_pages import scan_docs_page
from attest.service import AttestHandler


def test_sample_csv_parses_and_matches_expected_columns():
    parsed = parse_csv(SAMPLE_CSV)
    assert parsed["rows"] == 6
    assert parsed["missing"] == []
    for column in EXPECTED_COLUMNS:
        assert column in parsed["columns"]


def test_sample_is_synthetic_not_personal():
    low = SAMPLE_CSV.lower()
    assert "@" not in low, "в примере не должно быть почт"
    assert "0xaaaa" in low and "api.vendor.example" in low


def test_sample_is_served_as_csv():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/docs/scan/sample.csv",
                                    timeout=15) as r:
            assert r.status == 200
            assert r.headers["Content-Type"].startswith("text/csv")
            body = r.read().decode()
        assert body.splitlines()[0] == "date,amount,asset,payee,tx_hash"
    finally:
        srv.shutdown()
        srv.server_close()


def test_page_links_the_sample():
    page = scan_docs_page(5)
    assert 'href="/docs/scan/sample.csv?ref=docs-scan"' in page
    assert "Download sample.csv" in page
    assert "6 rows" in page
