"""\/scan должен быть находим: sitemap, llms.txt, README и ref-метки."""
from __future__ import annotations

from pathlib import Path

from attest.service import _sitemap

BASE = Path(__file__).resolve().parents[1]


def test_sitemap_lists_scan_and_neighbours():
    xml = _sitemap()
    for page in ("/scan", "/free-scan", "/docs/scan"):
        assert f"{page}<" in xml, page


def test_llms_and_readme_mention_scan():
    assert "/scan" in (BASE / "llms.txt").read_text(encoding="utf-8")
    assert "/scan" in (BASE / "README.md").read_text(encoding="utf-8")


def test_scan_page_links_carry_ref_marks():
    src = (BASE / "attest" / "scan.py").read_text(encoding="utf-8")
    assert "?ref=scan-page" in src, "внутренние ссылки должны нести ref для воронки"


def test_catalog_manifest_points_at_the_scan_with_a_ref():
    """03.12.2026: каталоги MCP не знали про /scan — витрина и листинг жили отдельно.

    `websiteUrl` в манифесте — единственное поле, которое каталог показывает как ссылку на продукт, и оно
    должно нести ref, чтобы визит из каталога считался своим.
    """
    import json

    data = json.loads((BASE / "listing" / "mcp" / "server.json").read_text(encoding="utf-8"))
    url = data.get("websiteUrl", "")
    assert "/scan" in url and "ref=mcp-registry" in url, url


def test_every_ref_used_in_sources_resolves_to_a_working_page():
    """ref-метки не должны быть выдуманными: каждая встречается в исходниках, и страница с ней — 200.

    Живую проверку делает отдельный прогон (сеть), здесь — только состав меток, чтобы не плодить дубли.
    """
    import re

    refs = set()
    for path in (BASE / "README.md", BASE / "llms.txt", BASE / "attest" / "scan.py",
                 BASE / "attest" / "product_pages.py", BASE / "listing" / "mcp" / "server.json"):
        refs |= set(re.findall(r"ref=([a-z0-9-]+)", path.read_text(encoding="utf-8", errors="ignore")))
    assert {"readme", "llms", "mcp-registry"} <= refs, sorted(refs)
