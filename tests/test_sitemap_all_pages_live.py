"""Карта сайта обещает краулеру 31 адрес — каждый обязан открываться и иметь один канонический адрес.

03.12.2026: тесты проверяли, что в карте только HTML-страницы, но не что они отвечают 200. Мёртвый адрес в
карте — это потраченный бюджет обхода и сигнал «сайт сломан». Заодно нашлось: у шести страниц не было
canonical, и /article?ref=x считался отдельным адресом.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _paths(base: str) -> list[str]:
    xml = urllib.request.urlopen(f"{base}/sitemap.xml", timeout=15).read().decode()
    return [re.sub(r"^https?://[^/]+", "", u) or "/" for u in re.findall(r"<loc>([^<]+)</loc>", xml)]


def _get(base: str, path: str) -> tuple[int, str, dict]:
    with urllib.request.urlopen(base + path, timeout=15) as r:
        return r.status, r.read().decode("utf-8"), dict(r.headers)


def test_every_sitemap_url_returns_200_html(base):
    bad = []
    for path in _paths(base):
        code, body, headers = _get(base, path)
        if code != 200 or not headers.get("Content-Type", "").startswith("text/html"):
            bad.append((path, code, headers.get("Content-Type")))
        if "<title>" not in body:
            bad.append((path, "нет title"))
    assert not bad, bad


def test_every_sitemap_page_has_exactly_one_canonical(base):
    bad = []
    for path in _paths(base):
        _, body, _ = _get(base, path)
        n = body.count('rel="canonical"')
        if n != 1:
            bad.append((path, n))
    assert not bad, f"canonical не один: {bad}"


def test_canonical_ignores_query_variants(base):
    """?ref= и ?utm= не создают новых адресов: canonical указывает на путь без параметров."""
    _, body, _ = _get(base, "/scan?ref=probe&utm_source=x")
    assert re.search(r'<link rel="canonical" href="https://[^"]+/scan"', body)


def test_noindex_page_gets_no_canonical(base):
    """Черновик оферты не индексируется — canonical ему не нужен и мог бы спорить с noindex."""
    _, body, _ = _get(base, "/offer")
    assert "noindex" in body
    assert 'rel="canonical"' not in body


def test_scan_title_targets_the_query(base):
    _, body, _ = _get(base, "/scan")
    title = re.search(r"<title>(.*?)</title>", body, re.S).group(1).strip()
    assert title.lower().startswith("mcp server scan"), title
    assert len(title) <= 62, (len(title), title)
