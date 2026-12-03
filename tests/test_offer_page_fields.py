"""Оферта: черновик обязан перечислять ВСЕ пустые реквизиты, полная — не иметь баннера.

03.12.2026: для ИП в списке не было ОГРНИП, поэтому страница могла выглядеть «готовой» без обязательного
реквизита. Теперь ОГРНИП — такое же поле, как ФИО и ИНН.
"""
from __future__ import annotations

import importlib
from pathlib import Path

import pytest


@pytest.fixture()
def offer(monkeypatch):
    import attest.offer_page as op
    importlib.reload(op)
    return op


def _set(monkeypatch, op, values: dict[str, str]) -> None:
    for name, env_key in op.FIELDS.values():
        monkeypatch.delenv(env_key, raising=False)
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def _all(op) -> dict[str, str]:
    return {"NAME": "Иванов Иван Иванович", "INN": "590522723490", "OGRNIP": "320590000000001",
            "CITY": "Пермь", "TG_CONTACT": "@owner"}


def test_ogrnip_is_a_requisite(offer):
    monkeypatch = pytest.MonkeyPatch()
    _set(monkeypatch, offer, {k: v for k, v in _all(offer).items() if k != "OGRNIP"})
    html = offer.page()
    assert "Черновик" in html and "ОГРНИП" in html, "отсутствие ОГРНИП не отмечено"
    monkeypatch.undo()


def test_full_requisites_remove_the_banner(offer):
    monkeypatch = pytest.MonkeyPatch()
    _set(monkeypatch, offer, _all(offer))
    html = offer.page()
    assert "Черновик" not in html
    assert "noindex" not in html
    assert "ОГРНИП 320590000000001" in html
    monkeypatch.undo()


def test_draft_is_noindex(offer):
    monkeypatch = pytest.MonkeyPatch()
    _set(monkeypatch, offer, {"NAME": "Иванов Иван Иванович"})
    html = offer.page()
    assert "noindex" in html and "Черновик" in html
    monkeypatch.undo()
