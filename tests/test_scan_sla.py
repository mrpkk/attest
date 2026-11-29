"""SLA /docs/scan: обещание «ответ за один рабочий день» проверяется машиной.

29.11.2026: страница давала срок, а очередь заявок никто не считал.
"""
from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sla", ROOT / "scripts" / "scan_sla.py")
sla = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sla)


def _ts(dt: datetime) -> int:
    return int(dt.timestamp())


def test_no_leads_is_clean(tmp_path):
    res = sla.report(rows=[], now=datetime(2026, 11, 30, 12, tzinfo=timezone.utc))
    assert res["total"] == 0 and res["late"] == []


def test_fresh_lead_is_pending_not_late():
    now = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)  # понедельник
    rows = [{"request_id": "fs_1", "ts": _ts(now - timedelta(hours=3))}]
    res = sla.report(rows=rows, now=now)
    assert res["pending"] == 1 and res["late_ids"] == []


def test_lead_older_than_business_day_is_late():
    now = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
    rows = [{"request_id": "fs_2", "ts": _ts(now - timedelta(hours=30))}]
    assert sla.report(rows=rows, now=now)["late_ids"] == ["fs_2"]


def test_friday_evening_does_not_go_late_on_saturday():
    """Обещание «рабочий день» не нарушается в выходные."""
    friday = datetime(2026, 11, 27, 18, tzinfo=timezone.utc)
    saturday = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
    rows = [{"request_id": "fs_3", "ts": _ts(friday)}]
    assert sla.report(rows=rows, now=saturday)["late_ids"] == []
    # срок сдвинут на понедельник 18:00 — до этого момента просрочки нет
    monday_noon = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
    assert sla.report(rows=rows, now=monday_noon)["late_ids"] == []
    monday_evening = datetime(2026, 11, 30, 19, tzinfo=timezone.utc)
    assert sla.report(rows=rows, now=monday_evening)["late_ids"] == ["fs_3"]


def test_answered_lead_is_ignored():
    now = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
    rows = [{"request_id": "fs_4", "ts": _ts(now - timedelta(days=5)), "answered": True}]
    res = sla.report(rows=rows, now=now)
    assert res["late"] == [] and res["pending"] == 0


def test_page_promise_matches_script_window():
    """Страница обещает «один рабочий день» — скрипт обязан мерить тот же срок."""
    page = (ROOT / "attest" / "product_pages.py").read_text(encoding="utf-8")
    assert "one business day" in page
    assert sla.BUSINESS_DAY.total_seconds() == 24 * 3600


def test_page_names_the_weekend_rule():
    """Клиент должен видеть, что заявка с пятницы отвечается в понедельник, а не «через день»."""
    page = (ROOT / "attest" / "product_pages.py").read_text(encoding="utf-8")
    assert "weekends excluded" in page
    assert "answered on Monday" in page
