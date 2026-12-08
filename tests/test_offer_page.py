"""Оферта: полная без заглушек, черновик — честно помечен и закрыт от индексации."""
from __future__ import annotations

from attest import offer_page as op


def test_draft_is_marked_and_noindex(monkeypatch):
    for key in ("NAME", "INN", "OGRNIP", "CITY", "ADDRESS_CITY", "TG_CONTACT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(op, "ENV", op.Path("/nonexistent/.env"))
    html = op.page()
    assert "Черновик" in html
    assert 'content="noindex"' in html
    assert "{{" not in html, "шаблонные плейсхолдеры не должны утекать в HTML"


def test_full_offer_has_requisites_and_sections(monkeypatch):
    monkeypatch.setenv("NAME", "Иванов Иван Иванович")
    monkeypatch.setenv("INN", "123456789012")
    monkeypatch.setenv("OGRNIP", "320590000000001")
    monkeypatch.setenv("ADDRESS_CITY", "Москва")
    monkeypatch.setenv("TG_CONTACT", "@owner")
    html = op.page()
    assert "Черновик" not in html and "noindex" not in html
    assert "Иванов Иван Иванович" in html and "123456789012" in html and "Москва" in html
    for section in ("Предмет", "Цена и оплата", "Возврат", "Персональные данные"):
        assert section in html, section
    assert "https://attest.rta.lat/docs/refund" in html


def test_page_escapes_personal_data(monkeypatch):
    monkeypatch.setenv("NAME", "<script>alert(1)</script>")
    monkeypatch.setenv("INN", "1")
    monkeypatch.setenv("ADDRESS_CITY", "X")
    monkeypatch.setenv("TG_CONTACT", "@x")
    html = op.page()
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
