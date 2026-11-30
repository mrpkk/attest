"""Форма принимает только CSV — страница должна сказать это до отправки.

30.11.2026: ни `/docs/scan`, ни `/free-scan` не упоминали Excel и PDF, а форма принимает только
`.csv,text/csv,text/plain`. Клиент с .xlsx (то есть большинство) не мог понять, что делать, и уходил.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _page(base: str, path: str) -> str:
    return urllib.request.urlopen(f"{base}{path}", timeout=20).read().decode()


def test_docs_scan_says_excel_needs_saving_as_csv(base):
    page = _page(base, "/docs/scan")
    assert "Save as" in page and "CSV" in page
    assert "not accepted" in page


def test_free_scan_form_explains_the_same_rule(base):
    page = _page(base, "/free-scan")
    assert "CSV only" in page
    assert "PDF" in page


def test_form_still_accepts_csv_only(base):
    """Обещание совпадает с атрибутом формы, а не наоборот."""
    page = _page(base, "/free-scan")
    assert 'accept=".csv,text/csv,text/plain"' in page
