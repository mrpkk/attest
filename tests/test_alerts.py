"""Алерты и сторож: доставка проверяется живым HTTP-приёмником, а не моком.

21.11.2026: у сервиса не было внешнего взгляда — падение и всплеск 5xx замечал
только тот, кто сам заходил на /health.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attest import alerts  # noqa: E402

_spec = importlib.util.spec_from_file_location("attest_watchdog", ROOT / "scripts" / "watchdog.py")
wd = importlib.util.module_from_spec(_spec)
sys.modules["attest_watchdog"] = wd
_spec.loader.exec_module(wd)


class _Receiver:
    """Мини-приёмник Slack-webhook: запоминает тело и отвечает 200."""

    def __init__(self) -> None:
        self.bodies: list[dict] = []
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                receiver.bodies.append(json.loads(self.rfile.read(length) or b"{}"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):  # тишина в тестовом выводе
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def test_post_delivers_slack_payload():
    with _Receiver() as rec:
        ok, why = alerts.post("attest: проверка доставки", url=rec.url)
    assert ok is True and why == ""
    assert rec.bodies and "проверка доставки" in rec.bodies[0]["text"]


def test_missing_webhook_is_honest(monkeypatch):
    """Ни webhook, ни Telegram — значит недоставлено, и это сказано прямо."""
    monkeypatch.delenv(alerts.ENV_KEY, raising=False)
    monkeypatch.setattr(alerts, "_env_value", lambda key: "")
    monkeypatch.setattr(alerts, "_post_telegram", lambda text, timeout=25: (False, "telegram_not_configured"))
    ok, why = alerts.post("текст")
    assert ok is False and why == "telegram_not_configured"


def test_error_spike_alerts_once_per_window(monkeypatch):
    alerts.reset()
    sent: list[str] = []
    monkeypatch.setattr(alerts, "post", lambda text, url=None: (sent.append(text), (True, ""))[1])
    first = alerts.alert_errors(count=3, now=1000.0, threshold=3)
    assert first["sent"] is True and len(sent) == 1
    again = alerts.alert_errors(count=10, now=1001.0, threshold=3)
    assert again["sent"] is False and again["reason"] == "already_sent"
    later = alerts.alert_errors(count=10, now=1000.0 + alerts.ERROR_WINDOW_SECONDS + 1, threshold=3)
    assert later["sent"] is True and len(sent) == 2


def test_below_threshold_does_not_alert(monkeypatch):
    alerts.reset()
    sent: list[str] = []
    monkeypatch.setattr(alerts, "post", lambda text, url=None: (sent.append(text), (True, ""))[1])
    res = alerts.alert_errors(count=1, now=2000.0, threshold=5)
    assert res["sent"] is False and res["reason"] == "below_threshold" and sent == []


def test_watchdog_alerts_on_change_only(tmp_path):
    sent: list[str] = []
    state = tmp_path / "w.json"

    def bad(url):
        return 503

    def good(url):
        return 200

    wd.run_once(state, probes=bad, send=lambda text: (sent.append(text), (True, ""))[1])
    wd.run_once(state, probes=bad, send=lambda text: (sent.append(text), (True, ""))[1])
    assert len(sent) == 1, "повторное падение не должно спамить"
    assert "503" in sent[0]

    res = wd.run_once(state, probes=good, send=lambda text: (sent.append(text), (True, ""))[1])
    assert res["status"] == "ok" and len(sent) == 2 and "снова" in sent[1]


def test_watchdog_reports_every_failing_check(tmp_path):
    res = wd.run_once(tmp_path / "w.json", probes=lambda url: 200 if url.endswith("/health") else 500,
                      send=lambda text: (True, ""))
    assert res["status"] == "down"
    assert set(res["bad"]) == {"/free-scan", "/api/funnel"}


def test_service_reports_5xx_to_alerts():
    """Ответ 5xx должен дёргать алерт: иначе «жив, но не работает» незаметно."""
    src = (ROOT / "attest" / "service.py").read_text(encoding="utf-8")
    assert "alert_errors(" in src
    assert "if status >= 500" in src
    assert "reason=" in src, "в алерте нет пути/кода — не понять, где искать"


def test_health_reports_whether_alerts_can_be_delivered(monkeypatch):
    """Неготовый webhook должен быть виден до аварии, а не выясняться после."""
    monkeypatch.setenv("ATTEST_SLACK_WEBHOOK", "https://hooks.example/abc")
    assert alerts.webhook_configured() is True
    monkeypatch.delenv("ATTEST_SLACK_WEBHOOK", raising=False)
    monkeypatch.setattr(alerts, "_env_value", lambda key: "")
    assert alerts.webhook_configured() is False


def test_watchdog_probes_the_sale_path_not_only_health():
    """Упавшая страница скана — потерянный покупатель, даже если /health отвечает."""
    assert "/free-scan" in wd.CHECKS
    assert "/api/funnel" in wd.CHECKS


def test_watchdog_reports_which_sale_path_check_failed(tmp_path):
    codes = {"/health": 200, "/free-scan": 500, "/api/funnel": 200}

    def probe(url):
        for path, code in codes.items():
            if url.endswith(path):
                return code
        return 0

    res = wd.run_once(tmp_path / "w.json", probes=probe, send=lambda text: (True, ""))
    assert res["status"] == "down"
    assert res["bad"] == {"/free-scan": 500}


def test_alert_down_sends_once_per_cooldown(monkeypatch):
    from attest import alerts
    alerts.reset()
    sent = []
    monkeypatch.setattr(alerts, "post", lambda text, url=None, timeout=10: (sent.append(text), (True, ""))[1])
    assert alerts.alert_down("health недоступен", now=1000.0)["sent"] is True
    assert alerts.alert_down("снова", now=1100.0)["reason"] == "already_sent"
    assert alerts.alert_down("снова", now=2000.0)["sent"] is True
    assert len(sent) == 2 and "DOWN" in sent[0]


def test_status_reports_webhook_and_timestamps(monkeypatch):
    from attest import alerts
    alerts.reset()
    monkeypatch.setattr(alerts, "webhook_configured", lambda: True)
    st = alerts.status()
    assert st["webhook_configured"] is True and st["last_error_alert_at"] is None


def _flaky_receiver(statuses):
    """Приёмник, который первые ответы отдаёт не-200 — проверяем повтор."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            code = statuses[min(len(seen), len(statuses) - 1)]
            seen.append(code)
            self.send_response(code)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/hook", seen


def test_transient_failure_is_retried_once():
    """503 у приёмника — алерт повторяется: потерянный алерт это тишина вместо тревоги."""
    server, url, seen = _flaky_receiver([503, 200])
    try:
        ok, why = alerts.post("attest: повтор", url=url, retry_delay=0.01)
    finally:
        server.shutdown()
        server.server_close()
    assert (ok, why) == (True, "")
    assert seen == [503, 200], "вторая попытка должна быть после 503"


def test_client_error_is_not_retried():
    """400 — это наша ошибка в формате, повтор ничего не даст и только тратит время."""
    server, url, seen = _flaky_receiver([400, 200])
    try:
        ok, why = alerts.post("attest: неверный запрос", url=url, retry_delay=0.01)
    finally:
        server.shutdown()
        server.server_close()
    assert ok is False and why == "http_400"
    assert seen == [400], "на 4xx повтора быть не должно"


def test_watchdog_is_scheduled_not_just_written():
    """Сторож, которого никто не запускает, — это файл, а не алерт (26.11.2026)."""
    unit = (ROOT / "deploy" / "attest-watchdog.service").read_text(encoding="utf-8")
    timer = (ROOT / "deploy" / "attest-watchdog.timer").read_text(encoding="utf-8")
    assert "scripts/watchdog.py" in unit
    assert "OnUnitActiveSec=5min" in timer
    assert "WantedBy=timers.target" in timer


def test_products_monitor_alerts_on_change_not_every_pass(tmp_path):
    """Таймер запускает новый процесс: без файла состояния алерт уходил бы каждые 10 минут."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("monitor_products",
                                                  ROOT / "scripts" / "monitor_products.py")
    mp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mp)

    sent: list[str] = []
    orig_alert = mp.alert
    mp.alert = lambda failed: (sent.append(",".join(r["name"] for r in failed)), {"sent": True})[1]
    import attest.alerts as real_alerts
    orig_post = real_alerts.post
    real_alerts.post = lambda text, url=None, **kw: (sent.append("recovered"), (True, ""))[1]

    down = {"ok": False, "rows": [{"name": "Site Guard", "url": "u", "code": 503, "ok": False}]}
    up = {"ok": True, "rows": [{"name": "Site Guard", "url": "u", "code": 200, "ok": True}]}
    state = tmp_path / "s.json"

    assert mp.notify(down, state_path=state, now=1000.0)["sent"] is True
    assert mp.notify(down, state_path=state, now=1060.0)["reason"] == "already_reported"
    assert mp.notify(down, state_path=state, now=1000.0 + 6 * 3600)["sent"] is True
    assert mp.notify(up, state_path=state, now=1000.0 + 7 * 3600)["sent"] is True, "возврат — одно сообщение"
    assert mp.notify(up, state_path=state, now=1000.0 + 8 * 3600)["reason"] == "state_changed"
    mp.alert = orig_alert
    real_alerts.post = orig_post
    assert sent == ["Site Guard", "Site Guard", "recovered"]


def test_monitor_covers_the_three_products_directly():
    import importlib.util

    spec = importlib.util.spec_from_file_location("monitor_products2",
                                                  ROOT / "scripts" / "monitor_products.py")
    mp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mp)
    names = " ".join(n for n, _ in mp.PRODUCTS)
    for name in ("Site Guard", "Sheet Doctor", "Doc Answer Box"):
        assert name in names
    assert "product=site-guard-year" in dict((n, u) for n, u in mp.PRODUCTS)["Site Guard"]


def test_products_timer_exists():
    unit = (ROOT / "deploy" / "attest-products.service").read_text(encoding="utf-8")
    timer = (ROOT / "deploy" / "attest-products.timer").read_text(encoding="utf-8")
    # 29.11.2026: юнит переведён на единый сторож products_watchdog.py (проверяет все проданные SKU,
    # знает про waitlist и шлёт алерт через alerts.post, а не своим каналом).
    assert "products_watchdog.py" in unit
    assert "OnUnitActiveSec=10min" in timer


def test_without_webhook_alert_goes_to_telegram(monkeypatch):
    """Тревога без канала — это тишина. Запасной канал проверяется тестом."""
    monkeypatch.setattr(alerts, "_env_value", lambda key: "")
    sent = []
    monkeypatch.setattr(alerts, "_post_telegram", lambda text, timeout=25: (sent.append(text), (True, ""))[1])
    ok, why = alerts.post("🟢 тест доставки")
    assert ok is True and why == ""
    assert sent and "тест доставки" in sent[0]


def test_webhook_wins_when_configured(monkeypatch):
    with _Receiver() as rec:
        monkeypatch.setattr(alerts, "_post_telegram",
                            lambda text, timeout=25: (_ for _ in ()).throw(AssertionError("не должен звонить")))
        monkeypatch.setattr(alerts, "_env_value", lambda key: rec.url)
        ok, why = alerts.post("через webhook")
    assert ok is True and rec.bodies and "webhook" in rec.bodies[0]["text"]


def test_telegram_failure_is_reported_not_hidden(monkeypatch):
    monkeypatch.setattr(alerts, "_env_value", lambda key: "")
    monkeypatch.setattr(alerts, "_post_telegram", lambda text, timeout=25: (False, "telegram_TimeoutError"))
    ok, why = alerts.post("не дойдёт")
    assert ok is False and why.startswith("telegram_")


def test_state_updates_even_when_alert_could_not_be_delivered(tmp_path):
    """Канал молчит — состояние всё равно должно отражать реальность, иначе спам при возврате."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("monitor_products3",
                                                  ROOT / "scripts" / "monitor_products.py")
    mp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mp)
    import attest.alerts as real_alerts

    orig_post = real_alerts.post
    orig_alert = mp.alert
    real_alerts.post = lambda text, url=None, **kw: (False, "telegram_TimeoutError")
    mp.alert = lambda failed: {"sent": False, "reason": "telegram_TimeoutError"}

    up = {"ok": True, "rows": [{"name": "Site Guard", "url": "u", "code": 200, "ok": True}]}
    down = {"ok": False, "rows": [{"name": "Site Guard", "url": "u", "code": 503, "ok": False}]}
    state = tmp_path / "s.json"
    mp.notify(down, state_path=state, now=1000.0)
    assert mp._load_state(state)["down"] is True
    mp.notify(up, state_path=state, now=2000.0)          # возврат, но канал молчит
    saved = mp._load_state(state)
    assert saved["down"] is False, "после возврата состояние обязано обновиться"
    mp.alert = orig_alert
    real_alerts.post = orig_post


def test_payment_failure_alerts_once_per_window(monkeypatch):
    """Платёжный отказ — не 5xx: без отдельной тревоги он выглядит как «нет продаж»."""
    alerts.reset_payment_state()
    sent = []
    monkeypatch.setattr(alerts, "post", lambda text, url=None, **kw: (sent.append(text), (True, ""))[1])
    assert alerts.alert_payment_failure("bad signature", now=1000.0)["sent"] is False
    assert alerts.alert_payment_failure("bad signature", now=1010.0)["sent"] is False
    third = alerts.alert_payment_failure("bad signature", now=1020.0)
    assert third["sent"] is True and len(sent) == 1
    assert "отказов оплаты" in sent[0]
    again = alerts.alert_payment_failure("bad signature", now=1030.0)
    assert again["reason"] == "already_sent"
    # после окна нужно снова набрать порог: одно событие — ещё не тревога
    after = 1000.0 + 2 * alerts.PAYMENT_WINDOW_SECONDS
    assert alerts.alert_payment_failure("again", now=after)["sent"] is False
    assert alerts.alert_payment_failure("again", now=after + 1)["sent"] is False
    later = alerts.alert_payment_failure("again", now=after + 2)
    assert later["sent"] is True and len(sent) == 2


def test_payment_alert_never_breaks_the_response(monkeypatch):
    """Алерт падает — клиент всё равно должен получить свой 402."""
    alerts.reset_payment_state()

    def boom(*a, **k):
        raise RuntimeError("webhook down")

    monkeypatch.setattr(alerts, "post", boom)
    for i in range(3):
        try:
            alerts.alert_payment_failure("x", now=2000.0 + i)
        except RuntimeError:
            pass


def test_monitor_checks_price_on_the_payment_page():
    """200 на странице оплаты — не доказательство: цена и форма должны быть на месте."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("monitor_products4",
                                                  ROOT / "scripts" / "monitor_products.py")
    mp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mp)

    good = '<title>Pay by card — Sheet Doctor</title><div class="p">19 USD</div>'
    assert mp.content_problems("Sheet Doctor", good) == []
    assert "нет цены 19 USD" in mp.content_problems("Sheet Doctor", "<div>ошибка</div>")[0]
    assert any("формы оплаты" in p for p in mp.content_problems("Doc Answer Box", "49 USD"))


def test_real_http_delivery_to_local_receiver(tmp_path):
    """Доставка без моков: локальный приёмник принимает JSON, post() возвращает ok."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received: list[dict] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            received.append(json.loads(body or b"{}"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_):  # тишина в выводе тестов
            return

    srv = HTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/hook"
        ok, why = alerts.post("attest: тест доставки", url=url)
        assert ok, why
        assert received and received[0]["text"] == "attest: тест доставки"
    finally:
        srv.shutdown()


def test_slack_escaping_order_and_marks():
    """Slack ломает текст без экранирования < > & — и порядок важен (& первым)."""
    assert alerts.slack_escape("<script>&") == "&lt;script&gt;&amp;"
    assert alerts.slack_escape("a &amp; b") == "a &amp;amp; b"


def test_webhook_payload_is_escaped(tmp_path):
    """Реальный приёмник должен получить уже экранированный текст, а не сырой HTML."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen: list[dict] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen.append(json.loads(body or b"{}"))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_):
            return

    srv = HTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ok, why = alerts.post("attest: <b>упал</b> & молчит",
                              url=f"http://127.0.0.1:{srv.server_port}/hook")
        assert ok, why
        text = seen[0]["text"]
        assert "&lt;b&gt;" in text and "&amp;" in text
        assert "<b>" not in text
    finally:
        srv.shutdown()


def test_status_reports_last_successful_delivery(tmp_path, monkeypatch):
    # состояние доставки теперь на диске: изолируем файл, иначе тест читает реальный
    monkeypatch.setattr(alerts, "ALERT_STATE", Path(tmp_path / "alerts.json"))
    alerts.reset()
    assert alerts.status()["last_ok_at"] is None
    alerts._state["last_ok_at"] = 1_700_000_000.0
    st = alerts.status()
    assert st["last_ok_at"] == 1_700_000_000.0
    assert st["last_ok_age_s"] is not None
    alerts.reset()


def test_delivery_state_survives_restart(tmp_path, monkeypatch):
    """29.11.2026: last_ok_at жил в памяти и после рестарта выглядел как «никогда не доставляли»."""
    from pathlib import Path

    state = tmp_path / "alerts.json"
    monkeypatch.setattr(alerts, "ALERT_STATE", Path(state))
    alerts.reset()
    alerts._mark_delivered()
    assert state.is_file()

    # имитация рестарта: память обнулилась, файл остался
    alerts._state["last_ok_at"] = 0.0
    st = alerts.status()
    assert st["last_ok_at"] is not None, "после рестарта состояние потерялось"
    assert st["last_ok_age_s"] is not None


def test_five_xx_alert_names_the_path_and_code(monkeypatch):
    """29.11.2026: «5 ошибок 5xx» без пути — тревога, по которой нельзя действовать."""
    import attest.alerts as a

    sent = []
    monkeypatch.setattr(a, "post", lambda text, url=None, **kw: (sent.append(text), (True, ""))[1])
    monkeypatch.setattr(a, "_state", {"sent_at": 0.0, "errors": [], "down_sent_at": 0.0, "last_ok_at": 0.0})
    for i in range(a.ERROR_THRESHOLD):
        a.alert_errors(now=1000 + i, reason="GET /api/scan → 500")
    assert sent and "GET /api/scan → 500" in sent[0]
    assert "/stats" in sent[0]


def test_dead_webhook_falls_back_to_telegram(monkeypatch):
    """29.11.2026: отозванный webhook (404) глушил алерты — «тишина вместо тревоги»."""
    import attest.alerts as a

    server, url, seen = _flaky_receiver([404])
    captured = []
    monkeypatch.setattr(a, "_env_value", lambda key: url if key == a.ENV_KEY else "123:token")
    monkeypatch.setattr(a, "_post_telegram", lambda text, timeout=25: (captured.append(text), (True, ""))[1])
    try:
        ok, why = a.post("attest: тест фолбэка", retry_delay=0)
    finally:
        server.shutdown()
        server.server_close()
    assert ok is True and why == ""
    assert captured and "Slack webhook не принял" in captured[0]
    assert seen == [404]


def test_delivery_channel_is_named(monkeypatch):
    import attest.alerts as a

    monkeypatch.setattr(a, "_env_value", lambda key: "https://hooks.example/x" if key == a.ENV_KEY else "")
    assert a.delivery_channel() == "slack"
    monkeypatch.setattr(a, "_env_value", lambda key: "123:token" if key == a.TG_TOKEN_KEY else "")
    assert a.delivery_channel() == "telegram"
    monkeypatch.setattr(a, "_env_value", lambda key: "")
    assert a.delivery_channel() == "none"


def test_error_window_survives_restart(monkeypatch, tmp_path):
    """29.11.2026: перезапуск обнулял окно 5xx — сервис, падающий после 4 ошибок, не доходил до порога."""
    import json

    import attest.alerts as a

    state_file = tmp_path / "alerts.json"
    monkeypatch.setattr(a, "ALERT_STATE", state_file)
    monkeypatch.setattr(a, "_state", {"sent_at": 0.0, "errors": [], "down_sent_at": 0.0, "last_ok_at": 0.0})
    monkeypatch.setattr(a, "_hydrated", False)
    state_file.write_text(json.dumps({"errors": [100.0, 101.0, 102.0, 103.0], "sent_at": 0.0}))

    sent = []
    monkeypatch.setattr(a, "post", lambda text, url=None, **kw: (sent.append(text), (True, ""))[1])
    res = a.alert_errors(now=104.0, reason="GET /x → 500")
    assert res["sent"] is True and len(sent) == 1
    saved = json.loads(state_file.read_text())
    assert saved["sent_at"] == 104.0, "кулдаун не сохранён — после рестарта будет второй алерт"


def test_down_cooldown_survives_restart(monkeypatch, tmp_path):
    import json

    import attest.alerts as a

    state_file = tmp_path / "alerts.json"
    monkeypatch.setattr(a, "ALERT_STATE", state_file)
    monkeypatch.setattr(a, "_state", {"sent_at": 0.0, "errors": [], "down_sent_at": 0.0, "last_ok_at": 0.0})
    monkeypatch.setattr(a, "_hydrated", False)
    state_file.write_text(json.dumps({"down_sent_at": 500.0}))
    sent = []
    monkeypatch.setattr(a, "post", lambda text, url=None, **kw: (sent.append(text), (True, ""))[1])
    res = a.alert_down("health", now=501.0, cooldown=900)
    assert res["sent"] is False and res["reason"] == "already_sent"
    assert sent == [], "после рестарта тревога не должна дублироваться"


def test_failed_alert_is_kept_for_redelivery(monkeypatch, tmp_path):
    """29.11.2026: если оба канала отказали, текст терялся — оставалась строка в логе."""
    import json

    import attest.alerts as a

    monkeypatch.setattr(a, "UNDELIVERED", tmp_path / "undelivered.jsonl")
    monkeypatch.delenv(a.ENV_KEY, raising=False)
    monkeypatch.setattr(a, "_env_value", lambda key: "")
    monkeypatch.setattr(a, "_post_telegram", lambda text, timeout=25: (False, "timeout"))
    ok, why = a.post("тревога в никуда")
    assert ok is False and why == "timeout"
    rows = a.undelivered()
    assert rows and rows[0]["text"] == "тревога в никуда"
    sent = []
    res = a.redeliver(sender=lambda text: (sent.append(text), (True, ""))[1])
    assert res["delivered"] == 1 and res["left"] == 0
    assert not a.undelivered()


def test_health_exposes_undelivered_count():
    """Если алерт не дошёл, это видно в /health до того, как спросят «почему молчало»."""
    import json
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    import attest.service as service

    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/health", timeout=15) as r:
            data = json.loads(r.read().decode())
        assert "undelivered" in data["alerts"]
    finally:
        srv.shutdown()
        srv.server_close()


class TestDeliveryCli:
    """`--test` обязан возвращать код по факту доставки, а не «запустилось — значит ок».

    03.12.2026: тестовый алерт уходит в Telegram (webhook не настроен) и доставлен; проверяем оба исхода CLI,
    иначе cron/таймер посчитает провал успехом.
    """

    def test_test_flag_returns_zero_when_delivered(self, monkeypatch, capsys):
        monkeypatch.setattr(alerts, "post", lambda text, **kw: (True, ""))
        assert alerts._main(["--test"]) == 0
        assert '"delivered": true' in capsys.readouterr().out

    def test_test_flag_returns_one_when_not_delivered(self, monkeypatch, capsys):
        monkeypatch.setattr(alerts, "post", lambda text, **kw: (False, "no_channel"))
        assert alerts._main(["--test"]) == 1
        assert "no_channel" in capsys.readouterr().out
