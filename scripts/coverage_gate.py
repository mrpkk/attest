#!/usr/bin/env python3
"""Гейт покрытия критичных путей: оплата, чеки, скан.

30.11.2026: покрытие измерялось (80 %), но ничто не мешало ему упасть. Гейт держит порог только там,
где ошибка стоит денег: оплата, выдача чека, скан. Весь репозиторий не порогом — иначе тест начнут
«чинить» пустыми проверками ради процента.

    python3 scripts/coverage_gate.py            # прогон + проверка
    python3 scripts/coverage_gate.py --report   # только показать цифры
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
#: Модуль → минимальный процент. Пороги ниже реальных (88/77), чтобы гейт не падал от одной
#: непокрытой ветки, но ловил падение «на десять пунктов».
THRESHOLDS = {"attest/payment.py": 80, "attest/payment_receipt.py": 70,
              "attest/free_scan.py": 70, "attest/scan.py": 60}


def run_cov() -> str:
    return subprocess.run([sys.executable, "-m", "pytest", "tests", "-q",
                           "--cov=attest", "--cov-report=term"], cwd=ROOT,
                          capture_output=True, text=True, timeout=1800).stdout


def parse(output: str) -> dict[str, int]:
    found = {}
    for line in output.splitlines():
        match = re.match(r"^(attest/[a-z_/]+\.py)\s+\d+\s+\d+\s+(\d+)%", line.strip())
        if match:
            found[match.group(1)] = int(match.group(2))
    return found


def check(found: dict[str, int], thresholds: dict[str, int] | None = None) -> list[tuple[str, int, int]]:
    thresholds = thresholds or THRESHOLDS
    return [(mod, found[mod], limit) for mod, limit in thresholds.items()
            if mod in found and found[mod] < limit]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", action="store_true")
    a = ap.parse_args()
    found = parse(run_cov())
    if a.report:
        print(json.dumps({m: found.get(m) for m in THRESHOLDS}, indent=1))
        return 0
    missing = [m for m in THRESHOLDS if m not in found]
    if missing:
        print(f"нет данных покрытия по: {missing}")
        return 2
    bad = check(found)
    for mod, got, limit in bad:
        print(f"✗ {mod}: {got}% < {limit}%")
    print("покрытие критичных путей:", "ok" if not bad else f"ниже порога: {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
