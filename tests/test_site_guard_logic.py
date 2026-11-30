"""Site Guard — платный продукт ($49/год): его правила проверяются без сети.

30.11.2026: `attest/site_guard.py` был покрыт на **33 %** — то есть продукт, за который платят,
в основном не проверялся. Здесь проверяются правила алертов и разбор дат, а не сеть.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from attest.site_guard import _parse_date, evaluate, host_of


def _now(**kw) -> dict:
    base = {"url": "https://shop.example", "up": True, "code": 200, "ssl_days": 90,
            "domain_days": 300, "error": ""}
    base.update(kw)
    return base


def test_fall_down_is_alerted_once():
    alerts = evaluate(_now(), _now(up=False, code=0, error="timeout"))
    assert len(alerts) == 1 and "недоступен" in alerts[0] and "timeout" in alerts[0]


def test_recovery_is_alerted():
    alerts = evaluate(_now(up=False), _now(code=200))
    assert len(alerts) == 1 and "снова отвечает" in alerts[0]


def test_no_alert_when_nothing_changed():
    assert evaluate(_now(), _now()) == []


def test_ssl_expiry_crosses_threshold_once():
    """Алерт при переходе через 14 дней — один раз, а не каждый прогон."""
    assert evaluate(_now(ssl_days=20), _now(ssl_days=10))[0].startswith("⚠️")
    assert evaluate(_now(ssl_days=10), _now(ssl_days=12)) == []


def test_domain_expiry_crosses_threshold_once():
    assert "домен" in evaluate(_now(domain_days=40), _now(domain_days=20))[0]
    assert evaluate(_now(domain_days=20), _now(domain_days=18)) == []


def test_unknown_values_do_not_raise_false_alarm():
    """Если SSL/домен не прочитались (None), тревоги быть не должно."""
    assert evaluate(_now(ssl_days=None), _now(ssl_days=None)) == []
    assert evaluate(_now(domain_days=None), _now(domain_days=None)) == []


def test_date_formats_used_by_whois_and_https():
    for raw in ("2027-05-01T10:00:00Z", "2027-05-01T10:00:00.123Z", "2027-05-01", "01.05.2027"):
        parsed = _parse_date(raw)
        assert parsed is not None, raw
        assert parsed.year == 2027
    assert _parse_date("не дата") is None


def test_host_is_extracted_from_url():
    assert host_of("https://shop.example/path?q=1") == "shop.example"
    assert host_of("shop.example") == "shop.example"


def test_state_survives_save_and_load(tmp_path, monkeypatch):
    """Список сайтов клиента не должен теряться: load/save проверяются на файле."""
    import attest.site_guard as sg

    monkeypatch.setattr(sg, "STATE", tmp_path / "sites.json")
    sites = [{"url": "https://a.example", "chat": "1"}, {"url": "https://b.example", "chat": "2"}]
    sg.save(sites)
    assert sg.load() == sites


def test_broken_state_file_does_not_crash(monkeypatch, tmp_path):
    import attest.site_guard as sg

    broken = tmp_path / "sites.json"
    broken.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(sg, "STATE", broken)
    assert sg.load() == []


def test_probe_collects_only_what_it_can(monkeypatch):
    """Сеть и whois подменены: probe обязан вернуть запись даже без SSL/домена."""
    import attest.site_guard as sg

    monkeypatch.setattr(sg, "check_http", lambda url: (True, 200, ""))
    monkeypatch.setattr(sg, "ssl_days", lambda host: None)
    monkeypatch.setattr(sg, "domain_days", lambda host: None)
    row = sg.probe({"url": "https://shop.example"})
    assert row["up"] is True and row["code"] == 200
    assert row["ssl_days"] is None and row["domain_days"] is None
    assert row["checked_at"]
