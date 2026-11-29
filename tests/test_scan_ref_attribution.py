"""Каждая ссылка на скан несёт ref: иначе источник исчезает на первом же переходе.

30.11.2026: страница возврата вела на `/docs/scan` без ref — человек приходил из письма о возврате,
уходил на скан, и в воронке это записывалось как «прямой заход». Нашлось статическим прогоном по href.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = sorted((ROOT / "attest").glob("*.py"))
# только <a href>, не <link rel="canonical">: канонический адрес обязан быть без ref
SCAN_LINK = re.compile(r'<a\b[^>]*href="([^"]*?/scan[^"]*)"')


def _links() -> list[tuple[str, str]]:
    out = []
    for path in PAGES:
        for match in SCAN_LINK.finditer(path.read_text(encoding="utf-8")):
            out.append((path.name, match.group(1)))
    return out


def test_every_anchor_to_scan_carries_a_ref():
    missing = [(f, l) for f, l in _links() if "ref=" not in l]
    assert not missing, f"ссылки на скан без ref: {missing}"


def test_canonical_is_not_expected_to_have_ref():
    """canonical — не переход: ref там был бы ошибкой, поэтому он остаётся чистым."""
    scan = (ROOT / "attest" / "scan.py").read_text(encoding="utf-8")
    assert '<link rel="canonical" href="https://attest.rta.lat/scan">' in scan
    assert all("canonical" not in link for _, link in _links())


def test_refund_page_names_its_own_source():
    page = (ROOT / "attest" / "refund_page.py").read_text(encoding="utf-8")
    assert 'href="/docs/scan?ref=refund"' in page
