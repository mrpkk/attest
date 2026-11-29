"""Всё, что продаётся на витрине, должно быть под сторожем.

29.11.2026: на /store продавались agent-spend-audit-founding, drift-kill-switch и karta-report,
а `products_watchdog` знал только про четыре товара — падение этих трёх заметил бы покупатель.
"""
from __future__ import annotations

import importlib.util
import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pw2", ROOT / "scripts" / "products_watchdog.py")
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)

import attest.service as service  # noqa: E402


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_every_paid_sku_on_store_is_watched(base):
    store = urllib.request.urlopen(f"{base}/store", timeout=15).read().decode()
    sold = set(re.findall(r"product=([a-z0-9-]+)", store))
    # channel-vault помечен на витрине как «скоро» и кассы не имеет — его не требуем
    sold -= {"channel-vault-export"}
    missing = sold - set(pw.PRODUCTS)
    assert not missing, f"продаётся, но не под сторожем: {sorted(missing)}"


def test_each_watched_product_has_a_marker():
    """200 с пустым телом — не успех: у каждого товара должно быть слово-маркер."""
    for slug in pw.PRODUCTS:
        assert pw.CASHIER_MARK.get(slug), f"нет маркера для {slug}"


def test_waitlist_product_is_explicitly_marked():
    assert pw.PRODUCTS["channel-vault-export"] == "not_built"
