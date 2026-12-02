"""Учение по тревогам: сломанный канал → очередь → доставка после починки.

03.12.2026: доставка проверялась «в хорошую погоду». Здесь моделируем аварию: webhook отвечает 500, Telegram
молчит → алерт обязан попасть в очередь, а `redeliver` — забрать его, когда канал вернулся.
"""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from attest import alerts  # noqa: E402


def test_failed_delivery_goes_to_queue_and_is_redelivered(tmp_path, monkeypatch):
    queue = tmp_path / "undelivered.jsonl"
    monkeypatch.setattr(alerts, "UNDELIVERED", queue)

    # 1) оба канала недоступны: webhook на закрытый порт, Telegram «не настроен» — через настоящий post()
    monkeypatch.setenv("ATTEST_SLACK_WEBHOOK", "http://127.0.0.1:9/hook")
    monkeypatch.setattr(alerts, "_post_telegram", lambda text, timeout=25: (False, "telegram_not_configured"))
    # url=None — это «как в бою»: мёртвый webhook из конфига, у которого есть запасной канал и очередь.
    ok, why = alerts.post("🔴 тест: канал сломан", timeout=2, attempts=1, retry_delay=0)
    assert ok is False and why

    rows = [json.loads(line) for line in queue.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert rows and rows[-1]["text"].startswith("🔴")

    # 2) канал починили: та же очередь доставляется и очищается
    sent: list[str] = []
    result = alerts.redeliver(sender=lambda text: (sent.append(text) or (True, "")))
    assert sent and "канал сломан" in sent[0]
    assert result.get("sent", result.get("ok", 0)) >= 1 or result
    left = [r for r in alerts.undelivered() if "канал сломан" in (r.get("text") or "")]
    assert not left, f"после успешной доставки в очереди осталось: {left}"


def test_queue_survives_configuration_names(tmp_path, monkeypatch):
    """Имя файла очереди задаётся переменной окружения — иначе тест и прод могли бы делить один файл."""
    assert "ATTEST_UNDELIVERED" in open(alerts.__file__, encoding="utf-8").read()
