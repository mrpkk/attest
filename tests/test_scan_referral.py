"""Входящий ref /scan не должен теряться на внутренних ссылках.

29.11.2026: ссылки были жёстко `ref=scan-page`, поэтому переход в /store из поста Reddit
записывался как «scan-page» — источник терялся.
"""
from __future__ import annotations

from attest.scan import _ref_token, scan_page


def test_incoming_ref_is_appended_to_internal_links():
    html = scan_page(ref="reddit")
    assert "/store?ref=scan-page:reddit" in html
    assert "/docs/scan?ref=scan-page:reddit" in html
    assert "ref=scan-page\"" not in html


def test_no_ref_keeps_plain_scan_page():
    html = scan_page()
    assert "/store?ref=scan-page\"" in html or "/store?ref=scan-page" in html
    assert "scan-page:" not in html


def test_ref_is_sanitized():
    # «/» вырезается, «.» разрешён — важно, что путь не остаётся путём
    assert "/" not in _ref_token("../../etc/passwd") and "passwd" in _ref_token("../../etc/passwd")
    assert _ref_token("<script>") == "script"
    assert _ref_token("a" * 40) == "a" * 24
    assert _ref_token("") == ""


def test_scan_page_still_renders_numbers():
    html = scan_page(ref="hn")
    assert "{FREE_FINDINGS}" not in html and "{SCAN_FAQ_JSONLD}" not in html
    assert "FAQ" in html
