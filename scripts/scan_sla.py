#!/usr/bin/env python3
"""SLA обещания со страницы /docs/scan: «answered within one business day».

29.11.2026: страница обещает срок, но никто не следил за ним: заявка могла лежать сутками,
и это выглядело как «тишина», а не как нарушение обещания. Скрипт считает просроченные заявки
и шлёт тревогу тем же каналом, что и остальные алерты.

    python3 scripts/scan_sla.py             # отчёт и тревога, если есть просрочка
    python3 scripts/scan_sla.py --dry-run   # только отчёт
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LEADS = ROOT / "data" / "scan_leads.jsonl"
BUSINESS_DAY = timedelta(hours=24)


def due_at(created: datetime) -> datetime:
    """Срок: 24 часа, но не в выходные — тогда ближайший понедельник."""
    due = created + BUSINESS_DAY
    while due.weekday() >= 5:  # сб=5, вс=6
        due += timedelta(days=1)
    return due


def overdue(due: datetime, now: datetime) -> bool:
    if now.weekday() >= 5:
        # В выходные срок «не бежит»: следующая проверка — в понедельник.
        return False
    return now > due


def load(path: Path = LEADS) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def report(rows: list[dict] | None = None, now: datetime | None = None) -> dict:
    rows = load() if rows is None else rows
    now = (now or datetime.now(timezone.utc))
    pending, late = [], []
    for row in rows:
        if row.get("answered"):
            continue
        ts = row.get("ts")
        if not isinstance(ts, (int, float)):
            continue
        created = datetime.fromtimestamp(ts, tz=timezone.utc)
        due = due_at(created)
        item = {"request_id": row.get("request_id"), "created": created.isoformat(timespec="minutes"),
                "due": due.isoformat(timespec="minutes"),
                "age_hours": round((now - created).total_seconds() / 3600, 1)}
        (late if overdue(due, now) else pending).append(item)
    return {"total": len(rows), "pending": len(pending), "late": late,
            "late_ids": [x["request_id"] for x in late]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    res = report()
    print(f"заявок: {res['total']} · ждут ответа: {res['pending']} · просрочено: {len(res['late'])}")
    for item in res["late"]:
        print(f"  ✗ {item['request_id']}: ждёт {item['age_hours']} ч, срок был {item['due']}")
    if res["late"] and not a.dry_run:
        from attest import alerts
        text = ("🔴 attest /docs/scan: просрочено заявок " + str(len(res["late"])) +
                " — " + ", ".join(res["late_ids"][:5]) +
                ". Обещание со страницы: ответ за один рабочий день.")
        ok, why = alerts.post(text)
        print(f"  тревога: {'доставлена' if ok else why}")
    return 1 if res["late"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
