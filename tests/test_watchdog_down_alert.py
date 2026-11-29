"""Сторож обязан звать alert_down, а не только слать текст.

30.11.2026: `alert_down` существовал, но вызывался ТОЛЬКО в тестах. Сторож слал сообщение напрямую,
поэтому `/health` показывал `last_down_alert_at: null`, хотя 29.11 сайт лежал (530) — состояние врало.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_watchdog():
    spec = importlib.util.spec_from_file_location("wd", ROOT / "scripts" / "watchdog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_down_transition_calls_alert_down(monkeypatch, tmp_path):
    wd = _load_watchdog()
    calls = []

    def fake_alert_down(reason="", now=None, cooldown=900.0, url=None):
        calls.append(reason)
        return {"sent": True, "reason": ""}

    monkeypatch.setattr(wd.alerts, "alert_down", fake_alert_down)
    monkeypatch.setattr(wd, "check", lambda base, probes=None: {
        "ok": False, "bad": {"/health": 530}, "results": {"/health": 530}})
    res = wd.run_once(state_path=tmp_path / "s.json")
    assert res["status"] == "down"
    assert calls and "530" in calls[0]


def test_recovery_resets_cooldown(monkeypatch, tmp_path):
    wd = _load_watchdog()
    reset_called = []
    monkeypatch.setattr(wd.alerts, "reset", lambda: reset_called.append(True))
    state = tmp_path / "s.json"
    state.write_text(json.dumps({"status": "down"}), encoding="utf-8")
    monkeypatch.setattr(wd, "check", lambda base, probes=None: {
        "ok": True, "bad": {}, "results": {"/health": 200}})
    monkeypatch.setattr(wd.alerts, "post", lambda text: (True, ""))
    wd.run_once(state_path=state)
    assert reset_called, "без сброса следующее падение в 15 минут осталось бы без тревоги"


def test_no_alert_when_still_down(monkeypatch, tmp_path):
    """Повторный прогон при том же статусе не должен спамить."""
    wd = _load_watchdog()
    calls = []
    monkeypatch.setattr(wd.alerts, "alert_down", lambda **kw: calls.append(kw) or {"sent": True})
    monkeypatch.setattr(wd, "check", lambda base, probes=None: {
        "ok": False, "bad": {"/health": 502}, "results": {"/health": 502}})
    state = tmp_path / "s.json"
    state.write_text(json.dumps({"status": "down"}), encoding="utf-8")
    wd.run_once(state_path=state)
    assert calls == []
