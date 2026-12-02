"""Общие настройки тестов.

Тесты бьют по тому же глобальному счётчику метрик, что и боевой сервис:
20.10.2026 обнаружено, что 298 из 304 «direct» проверок накручены прогонами
тестов. ATTEST_METRICS=0 отключает запись до импорта attest.service.
"""
import os

import pytest

os.environ.setdefault("ATTEST_METRICS", "0")


@pytest.fixture(autouse=True)
def _no_real_email(monkeypatch):
    """Тесты не отправляют настоящую почту.

    POST /start выдаёт ключ и отправляет письмо. В тестах это означало бы
    реальные письма на выдуманные адреса (и пачку писем при каждом прогоне).
    """
    import attest.service as svc
    monkeypatch.setattr(svc, "_send_key_email", lambda to, token, until: "")


@pytest.fixture(autouse=True)
def _isolate_metrics_state(tmp_path, monkeypatch):
    """Ни один тест не пишет в боевой `~/.local/share/attest/metrics.json`.

    23.10.2026: прогон тестов обнулил живые метрики — 780 просмотров и 304
    проверки превратились в 7 проверок и $0.01. Причина не в одном тесте:
    `Metrics()` по умолчанию читает и пишет реальный STATE_PATH, и любой тест,
    забывший подменить путь, затирал продакшн-файл. `ATTEST_METRICS=0` глушит
    только часть путей записи, поэтому полагаться на него нельзя.

    Изоляция — на уровне модуля и для всех тестов сразу: подмена пути безопасна
    и не мешает тестам, которые подменяют STATE_PATH сами (их патч внутри).
    """
    from attest import metrics as metrics_mod
    monkeypatch.setattr(metrics_mod, "STATE_PATH", tmp_path / "metrics.json")


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001 — нужен только итог
    """Записать итог прогона: страницы берут «сколько тестов проходит» из факта, а не из подсчёта.

    29.11.2026: `/store` и `/llms.txt` показывали 1086 («def test_» в файлах), а прогон давал 1150 —
    параметризованные кейсы не считались. Расхождение выглядит как приписка, даже когда её нет.
    """
    import json
    from pathlib import Path

    reporter = getattr(session.config, "pluginmanager", None)
    stats = getattr(session.config, "_test_stats", None) or {}
    passed = stats.get("passed")
    if passed is None:
        # pytest не отдаёт статистику плагину напрямую — берём из terminalreporter
        tr = reporter.getplugin("terminalreporter") if reporter else None
        passed = len(getattr(tr, "stats", {}).get("passed", [])) if tr else 0
        skipped = len(getattr(tr, "stats", {}).get("skipped", [])) if tr else 0
        failed = sum(len(v) for k, v in getattr(tr, "stats", {}).items() if k in ("failed", "error")) if tr else 0
    else:
        skipped = stats.get("skipped", 0)
        failed = stats.get("failed", 0)
    # Точечный прогон («pytest tests/test_x.py») не должен затирать общий итог числом 6.
    if getattr(session, "testscollected", 0) < 200:
        return
    root = Path(__file__).resolve().parents[1]
    out = root / "data" / "test-suite.json"
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"passed": passed, "skipped": skipped, "failed": failed,
                                   "recorded_at": __import__("datetime").datetime.now().isoformat(timespec="seconds")}),
                       encoding="utf-8")
    except OSError:
        pass


@pytest.fixture(autouse=True)
def _isolate_alert_state(tmp_path, monkeypatch):
    """Алерты не должны писать в реальный ~/.local/state во время тестов.

    29.11.2026: тесты отказов доставки складывали «недоставленные» в настоящий файл, и мой же
    `--redeliver` отправил четыре тестовых сообщения в Telegram владельца.
    """
    from attest import alerts as alerts_mod

    monkeypatch.setattr(alerts_mod, "UNDELIVERED", tmp_path / "undelivered.jsonl")
    monkeypatch.setattr(alerts_mod, "ALERT_STATE", tmp_path / "alerts.json")


import pytest as _pytest


@_pytest.fixture(autouse=True)
def _isolate_receipt_ledger(tmp_path_factory, monkeypatch):
    """03.12.2026: журнал квитанций пишется на диск, поэтому тесты делят его с реальным.

    Без изоляции второй тест с тем же tx_hash получал 409 — падало 18 тестов из-за общего состояния.
    """
    monkeypatch.setenv("ATTEST_RECEIPT_LEDGER",
                       str(tmp_path_factory.mktemp("receipt-ledger") / "ledger.json"))
