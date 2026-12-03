"""Со страниц документации есть ссылка на сам скан — иначе справка живёт без продукта.

03.12.2026: `/docs/api` и `/docs/scan` не содержали ни одной ссылки на `/scan`. Человек читал справку и не мог
нажать «попробовать», а поиск не видел внутренних ссылок на продукт.
"""
from __future__ import annotations

import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture(scope="module")
def get(tmp_path_factory):
    old = service.STATE_PATH
    service.STATE_PATH = tmp_path_factory.mktemp("s") / "m.json"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def _get(path: str) -> str:
        with urllib.request.urlopen(f"{base}{path}", timeout=20) as resp:
            return resp.read().decode("utf-8", "ignore")

    yield _get
    srv.shutdown(); srv.server_close(); service.STATE_PATH = old


@pytest.mark.parametrize("page,ref", [("/docs/scan", "docs-scan"), ("/docs/api", "docs-api")])
def test_docs_link_to_the_tool_with_ref(get, page, ref):
    html = get(page)
    assert f'href="/scan?ref={ref}"' in html, f"на {page} нет ссылки на скан с ref={ref}"


def test_scan_links_do_not_break_the_page(get):
    for page in ("/docs/scan", "/docs/api"):
        assert "Try it now" in get(page) or "Just need one scan" in get(page)
