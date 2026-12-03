"""Неверный Slack-webhook должен быть виден заранее, а не во время аварии.

03.12.2026: любой непустой текст в ATTEST_SLACK_WEBHOOK считался настроенным каналом. Опечатка или
перевод строки в ~/.env давали «slack» в /health, а тревога при падении уходила в мёртвый адрес.
"""
from __future__ import annotations

import pytest

from attest import alerts

OK = "https://hooks.slack.invalid/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"


def test_valid_slack_webhook_has_no_problem():
    assert alerts.webhook_problem(OK) == ""


@pytest.mark.parametrize("bad,needle", [
    ("", "не задан"),
    (f" {OK}", "пробел"),
    (f"{OK}\n", "пробел"),
    ("http://hooks.slack.com/services/a/b/c", "https"),
    ("https://hooks.slack.com/wrong-path", "/services/"),
    ("https://host.example/", "пути"),
])
def test_bad_webhooks_are_named(bad, needle):
    assert needle in alerts.webhook_problem(bad)


def test_self_hosted_mattermost_webhook_is_allowed():
    """Slack-совместимый сервер — тоже законный канал; проверяем форму, а не бренд."""
    assert alerts.webhook_problem("https://chat.example.ru/hooks/abcdef") == ""


def test_channel_falls_back_when_webhook_is_broken(monkeypatch):
    monkeypatch.setattr(alerts, "_env_value",
                        lambda key: {"ATTEST_SLACK_WEBHOOK": "https://hooks.slack.com/broken",
                                     "TG_TOKEN": "123:abc"}.get(key, ""))
    assert alerts.delivery_channel() == "telegram"


def test_post_skips_a_broken_webhook_and_goes_to_telegram(monkeypatch):
    """Попытка доставки в заведомо мёртвый адрес тратит время инцидента — её быть не должно."""
    sent: list[str] = []
    monkeypatch.setattr(alerts, "_env_value",
                        lambda key: {"ATTEST_SLACK_WEBHOOK": "https://hooks.slack.com/broken",
                                     "TG_TOKEN": "123:abc"}.get(key, ""))
    monkeypatch.setattr(alerts, "_post_telegram",
                        lambda text, timeout=25: (sent.append(text) or True, ""))
    called = {"slack": False}

    def boom(*a, **k):
        called["slack"] = True
        raise AssertionError("в мёртвый webhook стучаться нельзя")

    monkeypatch.setattr(alerts.urllib.request, "urlopen", boom)
    ok, why = alerts.post("attest: сервис упал")
    assert ok is True and why == ""
    assert called["slack"] is False
    assert sent and "настроен неверно" in sent[0] and "сервис упал" in sent[0]


def test_status_surfaces_the_problem(monkeypatch):
    monkeypatch.setattr(alerts, "_env_value",
                        lambda key: "http://hooks.slack.com/services/a/b/c" if key == alerts.ENV_KEY else "")
    st = alerts.status()
    assert st["webhook_configured"] is True
    assert "https" in st["webhook_problem"]
    assert st["delivery_channel"] != "slack"
