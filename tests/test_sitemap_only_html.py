"""Sitemap перечисляет страницы, а не JSON-эндпоинты.

30.11.2026: в карте стояли `/health` и `/suite.json`. Для поисковика это мусор: JSON не индексируется
как страница, а карта должна вести туда, что человек может открыть.
"""
from __future__ import annotations

import re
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


def _paths(base: str) -> list[str]:
    xml = urllib.request.urlopen(f"{base}/sitemap.xml", timeout=15).read().decode()
    return [u.replace("https://attest.rta.lat", "") or "/" for u in re.findall(r"<loc>([^<]+)</loc>", xml)]


def test_no_json_endpoints_in_sitemap(base):
    paths = _paths(base)
    assert "/health" not in paths
    assert not [p for p in paths if p.endswith(".json")], "JSON в карте — мусор для индексации"


def test_sitemap_keeps_the_selling_pages(base):
    paths = _paths(base)
    for page in ("/scan", "/store", "/docs/scan", "/mcp-scan-guide"):
        assert page in paths, page


def test_every_sitemap_path_is_html(base):
    """Каждый URL карты отвечает 200 и отдаёт HTML, а не JSON/CSV."""
    for path in _paths(base):
        with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
            ctype = resp.headers.get("content-type", "")
            assert resp.status == 200, path
            assert "text/html" in ctype, f"{path} → {ctype}"
