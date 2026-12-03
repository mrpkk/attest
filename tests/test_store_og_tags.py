"""Магазин: полный набор og-тегов — иначе ссылка в мессенджере разворачивается криво.

03.12.2026: на /store были og:title/description/image/site_name, но не было `og:url` и `og:type`. Мессенджеры
и каталоги берут URL из canonical, а без типа карточка может не отрисоваться вовсе.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture(scope="module")
def html(tmp_path_factory):
    old = service.STATE_PATH
    service.STATE_PATH = tmp_path_factory.mktemp("s") / "m.json"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/store", timeout=25) as resp:
        page = resp.read().decode("utf-8", "ignore")
    srv.shutdown(); srv.server_close(); service.STATE_PATH = old
    return page


def test_og_type_and_url_present(html):
    assert re.search(r'property="og:type" content="website"', html)
    assert re.search(r'property="og:url" content="https://attest\.rta\.lat/store"', html)


def test_og_url_matches_canonical(html):
    og = re.search(r'property="og:url" content="([^"]+)"', html)
    canon = re.search(r'<link rel="canonical" href="([^"]+)"', html)
    assert og and canon and og.group(1) == canon.group(1), (og and og.group(1), canon and canon.group(1))


def test_image_is_absolute(html):
    img = re.search(r'property="og:image" content="([^"]+)"', html)
    assert img and img.group(1).startswith("https://"), img and img.group(1)
