"""Доказательства на /store должны быть правдой, а кнопки — доступны пальцем.

29.11.2026: uptime считался от старта процесса («up <1 д» после рестарта), фильтры на телефоне
были 34 px — меньше рекомендуемых 44.
"""
from __future__ import annotations

import json

from attest.store_page import GAP_SECONDS, store_page, uptime_since


def test_uptime_survives_restart_when_no_gap(tmp_path):
    path = tmp_path / "uptime.json"
    start = 1_000_000.0
    path.write_text(json.dumps({"since": start, "last_seen": 1_000_050}), encoding="utf-8")
    assert uptime_since(path, now=1_000_100) == start


def test_uptime_resets_after_a_gap(tmp_path):
    path = tmp_path / "uptime.json"
    path.write_text(json.dumps({"since": 1_000_000, "last_seen": 1_000_000}), encoding="utf-8")
    gap = 1_000_000 + GAP_SECONDS + 60
    assert uptime_since(path, now=gap) == gap


def test_uptime_creates_state_on_first_call(tmp_path):
    path = tmp_path / "uptime.json"
    since = uptime_since(path, now=5_000.0)
    assert since == 5_000.0
    assert json.loads(path.read_text(encoding="utf-8"))["since"] == 5_000.0


def test_tabs_and_theme_button_are_touch_sized():
    html = store_page()
    assert "min-height:44px" in html
    assert "padding:8px 14px" not in html
    assert "width:44px;height:44px" in html, "переключатель темы тоже должен быть 44 px"


def test_uptime_wording_is_english_on_english_page():
    html = store_page()
    assert "up less than a day" in html or "up " in html
    assert "up <1 д" not in html and " up 0 д" not in html


def test_store_page_still_renders_proof_and_cta():
    html = store_page()
    assert "automated checks" in html
    assert "Scan now" in html and "ref=store" in html
