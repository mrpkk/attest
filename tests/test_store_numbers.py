"""Цены и числа на /store совпадают с источниками, а не написаны «примерно».

30.11.2026: на странице было «1,275 automated checks», «3 findings», «$19/$199/$49/$79» — всё это
числа, у каждого есть источник: прогон тестов, константа, каталог кассы. Проверяем именно совпадение.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from attest.scan import FREE_FINDINGS
from attest.store_page import store_page

ROOT = Path(__file__).resolve().parents[1]
CASHIER = Path("/media/Sruti/iamthat/work/sales/nidhipati")


def _page() -> str:
    return store_page()


def test_free_scan_card_uses_the_constant():
    assert f"{FREE_FINDINGS} findings" in _page()


def test_test_count_comes_from_the_last_run():
    suite = json.loads((ROOT / "data" / "test-suite.json").read_text(encoding="utf-8"))
    passed = suite["passed"]
    assert f"{passed:,}" in _page(), f"на странице нет {passed:,} из последнего прогона"


def test_every_price_on_store_exists_in_the_cashier():
    """Цена на витрине без товара в кассе — это отказ на последнем шаге."""
    import sys

    sys.path.insert(0, str(CASHIER))
    from nidhipati_proof.payment_hub.checkout import PRODUCTS  # noqa: PLC0415

    known = {"$" + str(m["price_usd"]) for m in PRODUCTS.values()} | {"$0"}
    shown = {p.replace("/yr", "") for p in re.findall(r"\$\d+(?:/yr)?", _page())}
    assert shown <= known, f"на витрине цены, которых нет в кассе: {sorted(shown - known)}"


def test_anchor_pair_is_shown_together():
    """founding-цена не должна показываться без якоря $199 — иначе $19 выглядит как обычная цена."""
    page = _page()
    assert "$19 founding audit" in page or "$19</" in page
    assert "$199" in page
