"""Все страницы продукта должны давать превью, а не голый URL.

30.11.2026: `mcp_pages._shell` вообще не имел OG-тегов (MCP Pass, EU AI Act и др.), а
`product_pages._shell` — картинки и большой карточки. Проверяем обе оболочки и живые страницы.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service

SAMPLE = ("/mcp-security", "/mcp-security-pass", "/eu-ai-act", "/trust-desk", "/plans",
          "/mcp-scan-guide", "/tools", "/store", "/scan")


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


def test_every_sampled_page_has_image_and_large_card(base):
    bad = []
    for path in SAMPLE:
        page = _page(base, path)
        if 'property="og:image"' not in page or "summary_large_image" not in page:
            bad.append(path)
    assert not bad, f"без картинки превью: {bad}"


def test_og_image_url_is_absolute_and_served(base):
    for path in ("/mcp-security", "/mcp-scan-guide"):
        page = _page(base, path)
        urls = set(re.findall(r'property="og:image" content="([^"]+)"', page))
        assert urls == {"https://attest.rta.lat/og.png"}, (path, urls)
    with urllib.request.urlopen(f"{base}/og.png", timeout=15) as resp:
        assert resp.status == 200 and resp.headers.get("content-type", "").startswith("image/")


def test_titles_are_not_duplicated_across_pages(base):
    """Одинаковый og:title на разных страницах — это ошибка, а не экономия."""
    titles = {}
    for path in SAMPLE:
        match = re.search(r'property="og:title" content="([^"]+)"', _page(base, path))
        assert match, path
        titles.setdefault(match.group(1), []).append(path)
    dups = {t: p for t, p in titles.items() if len(p) > 1}
    assert not dups, f"повторяющиеся og:title: {dups}"
