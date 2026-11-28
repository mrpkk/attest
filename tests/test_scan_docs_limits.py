"""/docs/scan: числа и обещания страницы берутся из кода, а не из рукописи.

29.11.2026: лимит скана читался из free_tier (подставлялся), а «200 KB» и «6 проверок» были
вписаны руками в трёх местах. Смена MAX_CSV_BYTES или состава CHECKS сделала бы страницу враньём.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

from attest.free_scan import CHECKS, MAX_CSV_BYTES
from attest.product_pages import scan_docs_page
from attest.service import AttestHandler


def test_no_unfilled_placeholders():
    page = scan_docs_page(5)
    assert not re.findall(r"__[A-Z_]+__", page)


def test_daily_limit_comes_from_the_server():
    assert "7 scans per day" in scan_docs_page(7)


def test_csv_limit_comes_from_the_constant(monkeypatch):
    monkeypatch.setattr("attest.free_scan.MAX_CSV_BYTES", 100 * 1024)
    page = scan_docs_page(5)
    assert "100 KB" in page
    assert "200 KB" not in page, "жёсткое «200 KB» осталось — страница разойдётся с лимитом"


def test_every_check_from_code_is_named_on_the_page():
    page = scan_docs_page(5)
    for check in CHECKS:
        assert check["title"] in page, f"на странице нет проверки {check['title']!r} из кода"


def test_page_states_what_the_scan_does_not_do():
    page = scan_docs_page(5)
    assert "What the scan does not do" in page
    for needle in ("Not an automated verdict", "Not a security review", "Not financial or legal advice"):
        assert needle in page, needle


def test_jsonld_answers_use_the_same_numbers():
    page = scan_docs_page(5)
    m = re.search(r'<script type="application/ld\+json">(.*?)</script>', page, re.S)
    assert m, "нет FAQPage"
    data = json.loads(m.group(1))
    text = " ".join(x["acceptedAnswer"]["text"] for x in data["mainEntity"])
    assert f"{MAX_CSV_BYTES // 1024} KB" in text, "в FAQPage другие цифры, чем на странице"


def test_docs_scan_returns_200():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/docs/scan", timeout=15) as r:
            body = r.read().decode("utf-8")
            assert r.status == 200
            assert r.headers["Content-Type"].startswith("text/html")
        assert "How the free scan works" in body
        assert f"{MAX_CSV_BYTES // 1024} KB" in body
    finally:
        srv.shutdown()
        srv.server_close()
