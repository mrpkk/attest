"""robots.txt и sitemap не должны противоречить друг другу.

29.11.2026: robots запрещал весь префикс /mcp, а sitemap при этом отдавал 5 страниц /mcp/* —
поисковик получал «не ходи» и «индексируй» одновременно.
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


def _get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=15) as r:
        return r.read().decode()


def test_robots_does_not_block_sitemap_pages(base):
    robots = _get(f"{base}/robots.txt")
    assert "Disallow: /mcp$" in robots
    assert "Disallow: /mcp\n" not in robots
    sitemap = _get(f"{base}/sitemap.xml")
    blocked = [loc for loc in re.findall(r"<loc>https://[^/]+(/[^<]*)</loc>", sitemap)
               if re.match(r"^/mcp/", loc)]
    assert blocked, "в sitemap должны быть страницы /mcp/*"
    assert "Disallow: /mcp/" not in robots, f"robots закрывает {blocked[:2]}"


def test_scan_is_in_sitemap_and_allowed(base):
    sitemap = _get(f"{base}/sitemap.xml")
    assert "https://attest.rta.lat/scan</loc>" in sitemap
    assert "Disallow: /scan" not in _get(f"{base}/robots.txt")
