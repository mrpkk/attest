"""Журнал проверок продуктов: доля «всё живо» и частый виновник считаются по данным.

03.12.2026: сторож писал только текущее состояние, поэтому «продукт был жив» и «чаще всего падала касса»
проверялись памятью. Теперь каждый прогон оставляет строку.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pwdog", ROOT / "scripts" / "products_watchdog.py")
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)


def test_history_row_is_appended(tmp_path):
    path = tmp_path / "h.jsonl"
    W.append_history({"ok": False, "broken": ["sheet-doctor"]}, 1234, path=path)
    W.append_history({"ok": True, "broken": []}, 900, path=path)
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2 and rows[0]["duration_ms"] == 1234 and rows[1]["ok"] is True


def test_summary_counts_share_and_leader():
    rows = [{"ok": True, "broken": []},
            {"ok": False, "broken": ["sheet-doctor"]},
            {"ok": False, "broken": ["sheet-doctor", "karta-report"]}]
    summary = W.summarize_history(rows)
    assert summary["runs"] == 3 and summary["ok_share"] == 0.333
    assert summary["top_broken"] == ("sheet-doctor", 2)


def test_empty_history_is_not_zero_uptime():
    assert W.summarize_history([])["ok_share"] is None
