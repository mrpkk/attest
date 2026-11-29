"""Оплаченный вызов по HTTP: квота → 402 → оплата → 200 и учёт в деньгах воронки.

29.11.2026: проверялось по частям (challenge, подпись, метрики), но не сквозной путь. Важное
поведение: PAYMENT-SIGNATURE принимается, когда бесплатная квота исчерпана — до этого клиент идёт
по бесплатному тарифу. Верификатор подменён: настоящая подпись требует кошелька.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest

import attest.service as service
from attest.payment import PaymentError


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "metrics.json")
    monkeypatch.setattr(service.AttestHandler, "free_tier", service.FreeTier(daily_limit=1))
    monkeypatch.setattr(service.AttestHandler, "x402_pay_to", "0x" + "aa" * 20)
    # conftest глушит метрики (ATTEST_METRICS=0), иначе тесты затирают прод-файл.
    was = service.METRICS.enabled
    service.METRICS.enabled = True
    yield_guard = True
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    service.METRICS.enabled = was
    srv.shutdown()
    srv.server_close()


def _post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode()), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}"), dict(e.headers)


def _funnel(base):
    with urllib.request.urlopen(f"{base}/api/funnel", timeout=15) as r:
        return json.loads(r.read().decode())


def test_quota_then_payment_then_paid_call_is_counted(base, monkeypatch):
    monkeypatch.setattr(service.AttestHandler, "_verify_payment",
                        lambda self, header: SimpleNamespace(amount_atoms=5000, payer="0xpayer",
                                            pay_to="0x" + "aa" * 20, nonce="0x" + "11" * 32))
    code, body, _ = _post(f"{base}/verify", {"artifact": {"a": 1}})
    assert code == 200 and body["paid"] is False  # бесплатная единица

    before = _funnel(base)
    code, body, headers = _post(f"{base}/verify", {"artifact": {"a": 1}})
    assert code == 402 and body.get("free_remaining") == 0, body
    assert any(k.lower() == "payment-required" for k in headers), "нет челленджа оплаты"
    joined = json.dumps(body, ensure_ascii=False).lower()
    assert "pay" in joined or "free_pack" in joined, "402 не говорит, как продолжить"

    code, body, _ = _post(f"{base}/verify", {"artifact": {"a": 1}},
                          {"PAYMENT-SIGNATURE": "sealed-payment"})
    assert code == 200 and body.get("paid") is True, body
    after = _funnel(base)
    assert after["paid_actions"] - before["paid_actions"] == 1, "оплаченный вызов не попал в воронку"
    assert after["pay_attempts"] - before["pay_attempts"] >= 1


def test_forged_payment_does_not_become_a_paid_action(base, monkeypatch):
    def boom(self, header):
        raise PaymentError("bad_signature", 402)
    monkeypatch.setattr(service.AttestHandler, "_verify_payment", boom)
    _post(f"{base}/verify", {"artifact": {"a": 1}})  # квота исчерпана
    before = _funnel(base)
    code, body, _ = _post(f"{base}/verify", {"artifact": {"a": 1}},
                          {"PAYMENT-SIGNATURE": "forged"})
    assert code == 402 and body.get("paid") is False, body
    after = _funnel(base)
    assert after["paid_actions"] == before["paid_actions"], "подделка не должна считаться оплатой"
