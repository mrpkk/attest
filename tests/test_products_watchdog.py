"""Сторож продуктов: касса + реальная доставка, и честная метка «не собран».

22.11.2026: Site Guard продавался, а его проверки жили в отдельном таймере; Sheet
Doctor — скрипт без сторожа; Channel Vault продавался через waitlist. Общего взгляда
на «жив ли продукт» не было.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("products_watchdog",
                                               ROOT / "scripts" / "products_watchdog.py")
pw = importlib.util.module_from_spec(_spec)
sys.modules["products_watchdog"] = pw
_spec.loader.exec_module(pw)


def test_all_sold_products_are_watched():
    """29.11.2026: на витрине семь SKU, сторож знал четыре. Теперь под наблюдением все продаваемые."""
    assert {"site-guard-year", "sheet-doctor", "doc-answer-box",
            "channel-vault-export"} <= set(pw.PRODUCTS)
    assert {"agent-spend-audit-founding", "drift-kill-switch", "karta-report"} <= set(pw.PRODUCTS)
    assert pw.PRODUCTS["channel-vault-export"] == "not_built"


def test_site_guard_and_sheet_doctor_are_really_executed(monkeypatch):
    """Не «касса 200», а реальные проверки: сайты отвечают, скрипт чистит файл."""
    monkeypatch.setattr(pw, "http_code", lambda url, timeout=15: 200)
    # 02.12.2026: проверка не должна зависеть от сети — иначе «упал сторож» значит «упал интернет».
    slugs = " ".join(pw.PRODUCTS)
    monkeypatch.setattr(pw, "fetch", lambda url, timeout=15: (200, url + " " + slugs))
    monkeypatch.setattr(pw, "site_guard_ok", lambda: (True, "3 сайтов отвечают"))
    monkeypatch.setattr(pw, "sheet_doctor_ok", lambda: (True, '{"rows_in": 6}'))
    res = pw.check_products()
    assert res["ok"] is True
    assert "3 сайтов" in res["products"]["site-guard-year"]["detail"]
    assert "rows_in" in res["products"]["sheet-doctor"]["detail"]


def test_broken_cashier_page_is_a_failure(monkeypatch):
    def code(url, timeout=15):
        if "/buy" in url:
            return (404, "") if "site-guard-year" in url else (200, url)
        return 200, url + " site-guard-year sheet-doctor doc-answer-box channel-vault-export"

    monkeypatch.setattr(pw, "fetch", code)
    monkeypatch.setattr(pw, "site_guard_ok", lambda: (True, "ok"))
    monkeypatch.setattr(pw, "sheet_doctor_ok", lambda: (True, "ok"))
    res = pw.check_products()
    assert res["ok"] is False and "site-guard-year" in res["broken"]


def test_not_built_product_does_not_count_as_broken(monkeypatch):
    """Waitlist — это решение, а не сбой: тревожить владельца из-за него нельзя."""
    def code(url, timeout=15):
        return 200 if "channel-vault" in url else 500

    monkeypatch.setattr(pw, "http_code", code)
    monkeypatch.setattr(pw, "site_guard_ok", lambda: (True, "ok"))
    monkeypatch.setattr(pw, "sheet_doctor_ok", lambda: (True, "ok"))
    res = pw.check_products()
    assert "channel-vault-export" not in res["broken"]
    assert "not_built" == res["products"]["channel-vault-export"]["kind"]


def test_alert_only_on_state_change(tmp_path, monkeypatch):
    sent: list[str] = []
    sender = lambda text: (sent.append(text), (True, ""))[1]  # noqa: E731
    monkeypatch.setattr(pw, "check_products",
                        lambda: {"products": {}, "broken": {"x": {"cashier": 500, "detail": ""}},
                                 "ok": False})
    state = tmp_path / "s.json"
    pw.run_once(state, send=sender)
    pw.run_once(state, send=sender)
    assert len(sent) == 1 and "сломано" in sent[0]

    monkeypatch.setattr(pw, "check_products", lambda: {"products": {}, "broken": {}, "ok": True})
    pw.run_once(state, send=sender)
    assert len(sent) == 2 and "снова" in sent[1]


def test_state_keeps_per_product_status(tmp_path, monkeypatch):
    monkeypatch.setattr(pw, "check_products",
                        lambda: {"products": {"site-guard-year": {"cashier": 200, "ok": True,
                                                                  "kind": "site_guard", "detail": "ok"}},
                                 "broken": {}, "ok": True})
    state = tmp_path / "s.json"
    pw.run_once(state, send=lambda text: (True, ""))
    saved = json.loads(state.read_text())
    assert saved["status"] == "ok" and saved["products"]["site-guard-year"]["cashier"] == 200


def _load_pw():
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_tests", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)
    return pw


class _Guard:
    def __init__(self, sites, result):
        self._sites = sites
        self._result = result

    def load(self):
        return self._sites

    def check_http(self, url):
        return self._result


def test_own_host_restart_is_not_a_product_failure(monkeypatch):
    """Сторож живёт на attest.rta.lat: его перезапуск давал 520 по своему же адресу и ложную тревогу."""
    pw = _load_pw()
    monkeypatch.setattr(pw.time, "sleep", lambda *_: None)
    ok, detail = pw.site_guard_ok(guard=_Guard([{"url": "https://attest.rta.lat"}], (False, 520, "cf")),
                                  own_healthy=lambda host: host == "attest.rta.lat")
    assert ok, detail
    assert "пропущено" in detail


def test_foreign_host_failure_is_still_a_problem(monkeypatch):
    pw = _load_pw()
    monkeypatch.setattr(pw.time, "sleep", lambda *_: None)
    ok, detail = pw.site_guard_ok(guard=_Guard([{"url": "https://client.example"}], (False, 503, "down")),
                                  own_healthy=lambda host: True)
    assert not ok and "client.example" in detail


def test_tunnel_is_distinguished_from_origin():
    """29.11.2026: origin 200 + публично 502 — это туннель, а не сервис."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_tunnel", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    def fetch(mapping):
        return lambda url: mapping[url]

    pub, loc = pw.PUBLIC_STORE, pw.LOCAL_STORE
    assert pw.tunnel_state(code=fetch({pub: 502, loc: 200}))["status"] == "tunnel"
    assert pw.tunnel_state(code=fetch({pub: 502, loc: 502}))["status"] == "origin"
    assert pw.tunnel_state(code=fetch({pub: 200, loc: 200}))["status"] == "ok"


def test_cashier_alerts_only_on_change(tmp_path):
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_cash", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    alerts_sent: list[str] = []
    state = tmp_path / "cashier.json"
    real = pw.tunnel_state
    pw.tunnel_state = lambda: {"status": "tunnel", "public": 502, "local": 200, "detail": "x"}
    stuck = {"status": "tunnel", "public": 502, "local": 200, "detail": "x"}
    pw.cashier_once(state, send=alerts_sent.append, heal=lambda: stuck)
    pw.cashier_once(state, send=alerts_sent.append, heal=lambda: stuck)
    assert len(alerts_sent) == 1, "повторный тик не должен повторять алерт"
    pw.tunnel_state = real


def test_cashier_heals_stuck_tunnel_without_alarm(tmp_path):
    """29.11.2026: публичный /store отдавал 502 при живом origin — туннель с устаревшей конфигурацией.

    Такой случай надо лечить, а не только будить человека: перезапуск занимает секунды.
    """
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_heal", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    sent: list[str] = []
    state = tmp_path / "cashier.json"
    pw.tunnel_state = lambda: {"status": "tunnel", "public": 502, "local": 200, "detail": "origin 200, публично 502"}
    res = pw.cashier_once(state, send=sent.append,
                          heal=lambda: {"status": "ok", "public": 200, "local": 200, "detail": "публично 200"})
    assert res["status"] == "ok" and res["healed"] is True
    assert sent and "перезапущен сам" in sent[0], "без тревоги человек не узнает о самолечении"


def test_cashier_alerts_when_healing_fails(tmp_path):
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_heal_fail", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    sent: list[str] = []
    state = tmp_path / "cashier.json"
    stuck = {"status": "tunnel", "public": 502, "local": 200, "detail": "origin 200, публично 502"}
    pw.tunnel_state = lambda: stuck
    res = pw.cashier_once(state, send=sent.append, heal=lambda: stuck)
    assert res["status"] == "tunnel"
    assert sent and "🔴" in sent[0] and "TUNNEL" in sent[0].upper()


def test_product_must_be_on_the_shelf_not_only_in_cashier():
    """29.11.2026: сторож проверял только страницу оплаты. Карточка, исчезнувшая с витрины,
    товар не продаёт — но «ok» оставался зелёным."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_shelf", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    pages = {"https://attest.rta.lat/store": (200, "site-guard-year $49")}
    assert pw.offer_surface("site-guard-year", pages)[0] is True
    ok, why = pw.offer_surface("sheet-doctor", pages)
    assert ok is False and "нет карточки" in why


def test_cashier_200_without_product_is_not_ok():
    """Страница может ответить 200 и не содержать товара (ошибка рендера, заглушка)."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_mark", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    real_fetch = pw.fetch
    real_check = pw.check_products
    pw.fetch = lambda url, timeout=15: (200, "site guard" if "site-guard" in url else "")
    pw.site_guard_ok = lambda: (True, "")
    pw.sheet_doctor_ok = lambda: (True, "")
    try:
        res = real_check()
    finally:
        pw.fetch = real_fetch
    assert res["products"]["sheet-doctor"]["ok"] is False, "200 без слова «sheet» принят за успех"


def test_heal_tunnel_kills_a_stuck_unit():
    """29.11.2026: cloudflared застревал в deactivating, restart висел — нужен kill + start."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_kill", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    calls = []
    states = iter([{"status": "tunnel"}, {"status": "ok"}])
    res = pw.heal_tunnel(restart=lambda: calls.append("restart"), kill=lambda: calls.append("kill"),
                         start=lambda: calls.append("start"),
                         probe=lambda: next(states))
    assert res["status"] == "ok"
    assert calls == ["restart", "kill", "start"], calls


def test_slow_cashier_is_noted_but_not_broken(monkeypatch):
    """29.11.2026: 200 за 5 секунд — это потеря покупателя, но не падение; фиксируем отдельно."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_slow", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    ticks = iter([0.0, 5.0, 5.0, 5.1, 5.1, 5.2, 5.2, 5.3, 5.3, 5.4, 5.4, 5.5, 5.5, 5.6])
    monkeypatch.setattr(pw.time, "perf_counter", lambda: next(ticks, 10.0))
    pw.fetch = lambda url, timeout=15: (200, url + " site-guard-year sheet-doctor doc-answer-box channel-vault-export не продаётся")
    pw.site_guard_ok = lambda: (True, "")
    pw.sheet_doctor_ok = lambda: (True, "")
    res = pw.check_products()
    entry = res["products"]["site-guard-year"]
    assert entry["ok"] is True
    assert "медленно" in entry["detail"], entry


def test_cashier_heals_when_only_the_payment_page_is_502(tmp_path, monkeypatch):
    """29.11.2026: nidhipati отдавал 502 при живом origin — та же болезнь, что у attest."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("pw_cash", root / "scripts" / "products_watchdog.py")
    pw = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pw)

    calls = []
    checks = iter([False, True])          # до лечения 502, после — 200
    monkeypatch.setattr(pw, "tunnel_state", lambda: {"status": "ok", "public": 200, "local": 200, "detail": "ok"})
    monkeypatch.setattr(pw, "cashier_page_ok", lambda: next(checks))
    res = pw.cashier_once(tmp_path / "c.json", send=lambda t: t,
                          heal=lambda: (calls.append("heal"), {"status": "ok"})[1])
    assert calls == ["heal"] and res.get("healed") is True
