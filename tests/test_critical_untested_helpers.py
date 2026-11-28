"""Два помощника, которые держат критические пути, но своих тестов не имели.

`canonical_body` — байты, которые подписаны в квитанции: если порядок ключей влияет на подпись,
квитанция перестаёт проверяться после любого усовершенствования сериализации.
`parse_csv` — единственный вход пользовательского файла в бесплатный скан: лимит, BOM, кавычки.
"""
from __future__ import annotations

import pytest

from attest.free_scan import ScanError, parse_csv
from attest.payment_receipt import canonical_body


def test_canonical_body_ignores_key_order():
    a = {"b": 1, "a": [1, 2], "nested": {"y": True, "x": "z"}}
    b = {"nested": {"x": "z", "y": True}, "a": [1, 2], "b": 1}
    assert canonical_body(a) == canonical_body(b), "подпись зависит от порядка ключей"


def test_canonical_body_drops_signature_and_key():
    receipt = {"artifact_hash": "abc", "signature": "sig", "public_key": "pk"}
    assert canonical_body(receipt) == canonical_body({"artifact_hash": "abc"})
    assert b"signature" not in canonical_body(receipt)


def test_canonical_body_is_stable_utf8_bytes():
    body = canonical_body({"note": "кириллица"})
    assert isinstance(body, bytes)
    assert "кириллица".encode() in body, "utf-8 не сохранён — подпись разойдётся"


def test_parse_csv_rejects_empty_and_huge():
    with pytest.raises(ScanError):
        parse_csv("   ")
    with pytest.raises(ScanError):
        parse_csv("a,b\n" + "1,2\n" * 200_000)


def test_parse_csv_summarises_without_leaking_cells():
    """parse_csv возвращает сводку, а не данные: клиентские строки не должны протекать в ответ."""
    first = parse_csv('name,note\nbot,"hello, world"\n')
    assert first["rows"] == 1
    assert first["columns"] == ["name", "note"]
    assert "hello, world" not in str(first), "данные клиента попали в сводку"
    assert first["csv_sha256"] == parse_csv('name,note\nbot,"hello, world"\n')["csv_sha256"]
    assert first["csv_sha256"] != parse_csv('name,note\nbot,other\n')["csv_sha256"]
