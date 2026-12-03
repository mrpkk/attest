"""Хлебные крошки на статье: три уровня, адреса существуют, последний = canonical.

03.12.2026: в JSON-LD гайда были TechArticle и FAQPage, но не было BreadcrumbList — поиск не показывает путь
«attest → MCP server scan → гайд», а внутренние ссылки не передают вес.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture(scope="module")
def data(tmp_path_factory):
    old = service.STATE_PATH
    service.STATE_PATH = tmp_path_factory.mktemp("s") / "m.json"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def get(path: str) -> tuple[int, str]:
        with urllib.request.urlopen(f"{base}{path}", timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", "ignore")

    page = get("/mcp-scan-guide")[1]
    graph = json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', page, re.S).group(1))["@graph"]
    yield {"graph": graph, "get": get}
    srv.shutdown(); srv.server_close(); service.STATE_PATH = old


def test_breadcrumb_list_exists_with_three_levels(data):
    crumbs = [n for n in data["graph"] if n["@type"] == "BreadcrumbList"]
    assert crumbs, "нет BreadcrumbList в JSON-LD"
    items = crumbs[0]["itemListElement"]
    assert [i["position"] for i in items] == [1, 2, 3]


def test_breadcrumb_paths_resolve_locally(data):
    crumbs = [n for n in data["graph"] if n["@type"] == "BreadcrumbList"][0]
    for item in crumbs["itemListElement"]:
        path = item["item"].replace("https://attest.rta.lat", "") or "/"
        code, _ = data["get"](path)
        assert code == 200, (path, code)


def test_last_crumb_points_at_the_guide(data):
    crumbs = [n for n in data["graph"] if n["@type"] == "BreadcrumbList"][0]
    assert crumbs["itemListElement"][-1]["item"].endswith("/mcp-scan-guide")
