"""Переотправка алертов: старые тревоги не должны догонять владельца после восстановления.

30.11.2026: в очереди висели 2 алерта (telegram_no_response), автоматической переотправки не было,
а `--redeliver` без TTL отправил бы и ту тревогу «сломано», которая уже неверна.
"""
from __future__ import annotations

import json
import time

import pytest

from attest import alerts


@pytest.fixture()
def queue(tmp_path, monkeypatch):
    path = tmp_path / "undelivered.jsonl"
    monkeypatch.setattr(alerts, "UNDELIVERED", path)
    return path


def _add(path, ago_seconds: int, text: str):
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": time.time() - ago_seconds, "why": "telegram_no_response",
                             "text": text}, ensure_ascii=False) + "\n")


def test_fresh_alert_is_retried(queue):
    _add(queue, 60, "свежая тревога")
    sent = []
    res = alerts.redeliver(sender=lambda t: (sent.append(t), (True, ""))[1])
    assert res["delivered"] == 1 and sent == ["свежая тревога"]
    assert res["left"] == 0


def test_stale_alert_is_dropped_not_sent(queue):
    _add(queue, alerts.UNDELIVERED_TTL_SECONDS + 600, "старая тревога")
    sent = []
    res = alerts.redeliver(sender=lambda t: (sent.append(t), (True, ""))[1])
    assert sent == [], "устаревшую тревогу отправлять нельзя"
    assert res["stale_dropped"] == 1 and res["delivered"] == 0


def test_mixed_queue_keeps_only_failures(queue):
    _add(queue, 60, "свежая")
    _add(queue, alerts.UNDELIVERED_TTL_SECONDS + 60, "старая")
    res = alerts.redeliver(sender=lambda t: (False, "no_response"))
    assert res["tried"] == 1 and res["stale_dropped"] == 1
    assert alerts.undelivered()[0]["text"] == "свежая"
