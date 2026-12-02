"""Публичный замер: страница собирается из data/benchmark.json и не называет серверы."""
import json
import pytest

from attest import benchmark_page as bp


def test_page_is_graceful_without_data(monkeypatch, tmp_path):
    monkeypatch.setattr(bp, "DATA", tmp_path / "missing.json")
    html = bp.benchmark_page()
    assert "being collected" in html


def test_page_renders_numbers_and_hides_names(monkeypatch, tmp_path):
    data = {"summary": {"attempted": 120, "reachable": 69, "unreachable": 51, "tools_median": 7,
                        "with_money": 6, "with_write": 36, "no_annotations": 8, "no_budget": 57,
                        "no_kill": 67, "no_receipt": 65, "score_over_50": 6, "pct_money": "9%",
                        "pct_write": "52%", "pct_no_annotations": "12%", "pct_no_receipt": "94%",
                        "pct_no_kill": "97%", "pct_no_budget": "83%", "pct_over_50": "9%"},
            "servers": [{"host": "secret.example", "tools": 20, "money": 2, "write": 5, "score": 50}],
            "failed": []}
    path = tmp_path / "bench.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(bp, "DATA", path)
    html = bp.benchmark_page()
    assert "94%" in html and "97%" in html
    assert "secret.example" not in html
    assert 'href="/scan?ref=benchmark"' in html
