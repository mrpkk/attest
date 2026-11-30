"""Медленный ответ — это деградация, а не «здоров».

30.11.2026: сторож смотрел только код. Сайт с 200 за 8 секунд при таймауте 12 считался здоровым, хотя
посетитель к этому моменту уже ушёл — и это хуже честного 502, потому что никто не узнает.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("wd2", ROOT / "scripts" / "watchdog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_slow_200_is_marked_not_ok(monkeypatch):
    wd = _load()
    monkeypatch.setattr(wd, "CHECKS", ("/health",))
    res = wd.check(timed=lambda url: (200, 8.0))
    assert res["ok"] is False
    assert res["slow"] == {"/health": 8.0}
    assert res["bad"] == {}


def test_fast_200_is_ok(monkeypatch):
    wd = _load()
    monkeypatch.setattr(wd, "CHECKS", ("/health",))
    res = wd.check(timed=lambda url: (200, 0.4))
    assert res["ok"] is True and res["slow"] == {}


def test_slow_alert_is_sent_once_and_repeats_after_recovery(monkeypatch, tmp_path):
    wd = _load()
    sent = []
    state = tmp_path / "s.json"
    monkeypatch.setattr(wd, "check", lambda base, probes=None, timed=None: {
        "ok": False, "results": {"/health": 200}, "bad": {}, "slow": {"/health": 7.0}})
    monkeypatch.setattr(wd.alerts, "post", lambda text: (sent.append(text), (True, ""))[1])

    wd.run_once(state_path=state)          # первое обнаружение — алерт
    wd.run_once(state_path=state)          # тот же статус — молчание
    assert len(sent) == 1 and "медленный" in sent[0]

    monkeypatch.setattr(wd, "check", lambda base, probes=None, timed=None: {
        "ok": True, "results": {"/health": 200}, "bad": {}, "slow": {}})
    wd.run_once(state_path=state)
    monkeypatch.setattr(wd, "check", lambda base, probes=None, timed=None: {
        "ok": False, "results": {"/health": 200}, "bad": {}, "slow": {"/health": 9.0}})
    wd.run_once(state_path=state)
    assert len(sent) == 2, "после восстановления новая деградация должна снова дать алерт"
