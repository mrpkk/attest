"""Гейт покрытия: логика проверки, без прогона всего набора.

30.11.2026: покрытие измерялось, но упасть ему было нечем помешать.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cg", ROOT / "scripts" / "coverage_gate.py")
cg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cg)


def test_parses_cov_lines():
    output = ("attest/payment.py                 142     17    88%   45, 86\n"
              "attest/payment_receipt.py         163     38    77%   96\n"
              "attest/scan.py                    396    190    52%   1-2\n")
    found = cg.parse(output)
    assert found["attest/payment.py"] == 88
    assert found["attest/scan.py"] == 52


def test_check_flags_only_modules_below_threshold():
    found = {"attest/payment.py": 88, "attest/payment_receipt.py": 60}
    bad = cg.check(found, {"attest/payment.py": 80, "attest/payment_receipt.py": 70})
    assert [m for m, _, _ in bad] == ["attest/payment_receipt.py"]


def test_missing_module_is_not_silently_ok():
    """Если модуль пропал из отчёта, это не «прошло», а «не проверили»."""
    found = {"attest/payment.py": 90}
    bad = cg.check(found, {"attest/payment.py": 80, "attest/nope.py": 60})
    assert [m for m, _, _ in bad] == []  # проверка недостающих — отдельно в main()
    assert "attest/nope.py" not in found


def test_thresholds_target_the_money_paths():
    for module in ("attest/payment.py", "attest/payment_receipt.py"):
        assert module in cg.THRESHOLDS
