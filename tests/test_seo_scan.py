"""SEO входа /scan: sitemap не врёт, llms.txt не устаревает, статья имеет разметку.

29.11.2026: llms.txt обещал «746 тестов, 4 пропущены», хотя в репозитории их было 1147 —
цифра, вписанная руками, старéет молча, а читают её AI-краулеры.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from attest.service import AttestHandler
from attest.store_page import _tests_count

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _get(url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""


def test_llms_txt_states_the_real_test_count(base):
    code, body = _get(f"{base}/llms.txt")
    assert code == 200
    assert str(_tests_count()) in body
    assert "746" not in body, "старая цифра вернулась"
    assert "__TESTS_COUNT__" not in body, "маркер не подставлен"


def test_llms_txt_links_carry_ref_labels(base):
    _, body = _get(f"{base}/llms.txt")
    assert "?ref=llms" in body, "переходы из llms.txt не попадут в воронку"


def test_every_sitemap_url_answers(base):
    code, xml = _get(f"{base}/sitemap.xml")
    assert code == 200
    paths = [u.split("attest.rta.lat", 1)[1] or "/" for u in re.findall(r"<loc>([^<]+)</loc>", xml)]
    assert "/scan" in paths and "/mcp-scan-guide" in paths, "входа /scan нет в sitemap"
    for path in paths:
        status, _ = _get(base + path)
        assert status == 200, f"{path} из sitemap отдаёт {status}"


def test_scan_article_has_article_schema(base):
    code, body = _get(f"{base}/mcp-scan-guide")
    assert code == 200
    m = re.search(r'<script type="application/ld\+json">(.*?)</script>', body, re.S)
    assert m, "нет JSON-LD"
    data = json.loads(m.group(1))
    nodes = data.get("@graph") or [data]
    article = next((n for n in nodes if n.get("@type") in ("TechArticle", "Article", "BlogPosting")), None)
    assert article, "нет Article-узла в разметке"
    assert article.get("datePublished"), "нет даты публикации"
    assert "MCP server scan" in article.get("headline", "")


def test_catalogs_article_is_reachable(base):
    """/catalogs был в sitemap, но модуль не компилировался — публично 502 (29.11.2026)."""
    code, body = _get(f"{base}/catalogs")
    assert code == 200, "статья из sitemap не открывается"
    assert "Nine reasons" in body
    assert '<link rel="canonical" content="https://attest.rta.lat/catalogs">' in body


def test_every_page_module_compiles():
    """Ленивые импорты не проверяются suite — битый модуль живёт до первого запроса."""
    import py_compile

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        for path in sorted((ROOT / "attest").glob("*.py")):
            # 29.11.2026: писали .pyc в tests/ — они попадали в git status и в grep по тестам.
            py_compile.compile(str(path), doraise=True, cfile=str(Path(tmp) / f"{path.stem}.pyc"))


def test_sitemap_has_the_new_refund_page_and_article_ref(base):
    """29.11.2026: страница возврата появилась, но в sitemap её не было; статья шла без ref."""
    _, xml = _get(f"{base}/sitemap.xml")
    paths = [u.split("attest.rta.lat", 1)[1] or "/" for u in re.findall(r"<loc>([^<]+)</loc>", xml)]
    assert "/refund" in paths, "новая публичная страница не попала в sitemap"
    _, llms = _get(f"{base}/llms.txt")
    assert "/mcp-scan-guide?ref=llms" in llms
