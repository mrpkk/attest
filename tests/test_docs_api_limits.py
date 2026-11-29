"""/docs/api: лимиты и примеры должны соответствовать коду, а не рукописи.

29.11.2026: страница обещала 256 КБ, а сервис принимает 512 КБ (MAX_BODY_BYTES).
"""
from __future__ import annotations

import re

from attest.docs_api import CURL, limits_from_code, page_html
from attest.service import DEFAULT_FREE_DAILY, MAX_BODY_BYTES


def test_body_limit_matches_the_constant():
    page = page_html()
    kb = MAX_BODY_BYTES // 1024
    assert f"{kb} KB maximum" in page
    assert "256 KB maximum" not in page, "старое заниженное число вернулось"


def test_free_limit_matches_the_constant():
    page = page_html()
    assert f"{DEFAULT_FREE_DAILY} per day per client" in page


def test_every_curl_example_targets_a_documented_path():
    page = page_html()
    paths = set(re.findall(r"<code>(/[a-z0-9/._-]+)</code>", page))
    for title, block in CURL:
        m = re.search(r"https://attest\.rta\.lat(/[a-z0-9/._-]+)", block)
        assert m, f"{title}: в примере нет URL"
        assert m.group(1) in page, f"{title}: путь {m.group(1)} не описан на странице"


def test_page_returns_kb_from_code_not_hardcoded(monkeypatch):
    import attest.service as service

    monkeypatch.setattr(service, "MAX_BODY_BYTES", 128 * 1024)
    page = page_html(limits_from_code())
    assert "128 KB maximum" in page


def test_key_endpoints_have_a_runnable_example():
    """29.11.2026: примеры были не у всех ручек — интегратор писал запрос сам."""
    page = page_html()
    for path in ("/verify", "/mcp", "/api/scan", "/api/free-scan", "/api/receipt/verify", "/log/head"):
        assert path in page, path
    blocks = " ".join(block for _title, block in CURL)
    for path in ("/verify", "/mcp", "/api/scan", "/api/free-scan", "/api/receipt/verify", "/log/head"):
        assert path in blocks, f"нет curl-примера для {path}"
