"""Сторож проверяет не «не упало», а «почистило правильно».

30.11.2026: `sheet_doctor_ok()` смотрел только `returncode == 0`. Скрипт мог вернуть 0 и не убрать
дубль — сторож был бы зелёным, а продукт сломанным. Теперь результат сверяется с эталоном.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pw4", ROOT / "scripts" / "products_watchdog.py")
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)


class _Result:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


def _patch(monkeypatch, result):
    monkeypatch.setattr(pw.subprocess, "run", lambda *a, **kw: result)
    monkeypatch.setattr(pw, "Path", lambda p: p)  # пути берём как есть
    # скрипт и пример «существуют»: обходим файловую проверку через существующие файлы
    real = Path("/media/Sruti/iamthat/work/sales/sheet-doctor")
    monkeypatch.setattr(pw, "Path", Path)


def test_good_report_is_accepted(monkeypatch):
    good = json.dumps({"rows_in": 6, "empty_dropped": 1, "duplicates_dropped": 1,
                       "cells_trimmed": 5, "dates_normalized": 4, "numbers_normalized": 2, "rows_out": 4})
    monkeypatch.setattr(pw.subprocess, "run", lambda *a, **kw: _Result(stdout=good))
    ok, detail = pw.sheet_doctor_ok()
    assert ok is True and '"rows_out": 4' in detail


def test_wrong_numbers_make_product_broken(monkeypatch):
    """rc=0, но дубль не убран — это поломка продукта, а не успех."""
    bad = json.dumps({"rows_in": 6, "empty_dropped": 1, "duplicates_dropped": 0, "rows_out": 5})
    monkeypatch.setattr(pw.subprocess, "run", lambda *a, **kw: _Result(stdout=bad))
    ok, detail = pw.sheet_doctor_ok()
    assert ok is False and "эталон не совпал" in detail


def test_missing_json_report_is_failure(monkeypatch):
    monkeypatch.setattr(pw.subprocess, "run", lambda *a, **kw: _Result(stdout="ok\n"))
    ok, detail = pw.sheet_doctor_ok()
    assert ok is False and "нет JSON-отчёта" in detail


def test_nonzero_exit_is_failure(monkeypatch):
    monkeypatch.setattr(pw.subprocess, "run",
                        lambda *a, **kw: _Result(stdout="", returncode=2, stderr="boom"))
    ok, _ = pw.sheet_doctor_ok()
    assert ok is False
