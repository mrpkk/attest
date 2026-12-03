"""Пример ответа на /docs/scan считается кодом, а не пишется руками.

03.12.2026: «Read: 6 rows», «1 duplicate», «~300 bytes» были вписаны в HTML. Правка синтетического
CSV сделала бы пример ложью. Теперь страница берёт числа из example_facts(), а тест сверяет их.
"""
from __future__ import annotations

import re

from attest.free_scan import SAMPLE_CSV, example_facts
from attest.product_pages import scan_docs_page


def test_example_numbers_come_from_the_sample():
    page = scan_docs_page(5)
    ex = example_facts()
    assert f"Read: {ex['rows']} rows, columns: {','.join(ex['columns'])}" in page
    assert f"Found: {ex['duplicates']} duplicate" in page
    assert f"{len(ex['columns'])} columns, {ex['rows']} rows, {ex['bytes']} bytes" in page


def test_example_changes_when_the_sample_changes():
    """Если кто-то допишет строку в SAMPLE_CSV, страница обязана сказать новое число, а не старое."""
    bigger = SAMPLE_CSV + "2026-11-06,0.42,USDC,api.vendor.example,0x1111111111111111111111111111111111111111111111111111111111111111\n"
    ex = example_facts(bigger)
    assert ex["rows"] == 7


def test_limits_and_refusals_are_on_the_page():
    page = scan_docs_page(5)
    assert "200 KB" in page, "лимит размера должен совпадать с MAX_CSV_BYTES"
    assert "What the scan does not do" in page
    assert "Not an automated verdict" in page, "человеческое чтение должно быть сказано прямо"


def test_page_served_200_with_example():
    """Страница отдаётся по HTTP вместе с примером — это то, что видит читатель."""
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from attest.service import AttestHandler

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/docs/scan"
        with urllib.request.urlopen(url, timeout=15) as r:
            body = r.read().decode("utf-8")
            assert r.status == 200
            assert r.headers["Content-Type"].startswith("text/html")
        ex = example_facts()
        assert "Example of what a reply looks like" in body
        assert f"Read: {ex['rows']} rows" in body
    finally:
        srv.shutdown()
        srv.server_close()
