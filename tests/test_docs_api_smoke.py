"""Смоук /docs/api: логика сверки страницы и схемы (без сети)."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import smoke_docs_api as sm  # noqa: E402


def _fake(page_html: str, schema_paths: dict, page_code: int = 200):
    def fetcher(url: str):
        if url.endswith("/docs/api"):
            return page_code, page_html
        if url.endswith("/openapi.json"):
            return 200, __import__("json").dumps({"paths": schema_paths})
        return 404, ""

    return fetcher


def test_clean_when_schema_paths_on_page():
    page = "Endpoints Limits Errors Copy-paste examples /verify /mcp"
    assert sm.check("https://x", _fake(page, {"/verify": {}, "/mcp": {}})) == []


def test_missing_section_and_schema_path_reported():
    page = "Endpoints Limits"
    problems = sm.check("https://x", _fake(page, {"/verify": {}}))
    assert any("раздела «Errors»" in p for p in problems)
    assert any("/verify" in p for p in problems)


def test_health_not_required_on_page():
    page = "Endpoints Limits Errors Copy-paste examples"
    assert sm.check("https://x", _fake(page, {"/health": {}})) == []


def test_page_down_is_reported():
    assert sm.check("https://x", _fake("", {}, page_code=502))[0].startswith("/docs/api: HTTP 502")
