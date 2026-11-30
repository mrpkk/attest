"""Ссылка на /scan должна давать превью: без OG-тегов она видна как голый URL.

30.11.2026: у /scan и /mcp-scan-guide не было ни одного og:-тега, а картинка `/og.png` в тот момент
отдавала 502 (лежал туннель). Без превью клик из X/TG/HN дешевле не становится — он просто не происходит.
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


def _page(base: str) -> str:
    return urllib.request.urlopen(f"{base}/scan", timeout=20).read().decode()


def test_scan_has_open_graph_tags(base):
    page = _page(base)
    for tag in ("og:title", "og:description", "og:url", "og:image", "og:type"):
        assert f'property="{tag}"' in page, tag


def test_scan_has_twitter_card(base):
    page = _page(base)
    assert 'name="twitter:card"' in page and "summary_large_image" in page


def test_og_image_actually_serves(base):
    """Превью с битой картинкой хуже, чем без картинки: соцсеть покажет пустой блок."""
    import urllib.error

    page = _page(base)
    assert "https://attest.rta.lat/og.png" in page
    with urllib.request.urlopen(f"{base}/og.png", timeout=15) as resp:
        assert resp.status == 200
        assert resp.headers.get("content-type", "").startswith("image/")
