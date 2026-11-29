"""Публичная страница возврата: нужна модерации эквайринга и покупателю."""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

from attest.service import AttestHandler


def _page() -> tuple[int, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/refund", timeout=15) as r:
            return r.status, r.read().decode()
    finally:
        srv.shutdown()
        srv.server_close()


def test_refund_page_is_public_and_complete():
    code, body = _page()
    assert code == 200
    for needle in ("5 working days", "USDC", "Card", "exchange deposit", "No forms",
                   "Partial refunds are not offered"):
        assert needle in body, f"нет пункта: {needle}"
    assert 'href="/offer"' in body and 'href="/privacy"' in body


def test_footer_links_to_refunds():
    import pathlib

    src = pathlib.Path("attest/service.py").read_text(encoding="utf-8")
    assert '<a href="/refund">refunds</a>' in src


def test_rules_match_the_runbook():
    """Срок и полнота возврата должны совпадать с runbook, иначе страница обещает другое."""
    import pathlib

    runbook = pathlib.Path("docs/REFUND-RUNBOOK.md")
    if not runbook.exists():
        runbook = pathlib.Path("/media/Sruti/iamthat/work/onchain-ai-agent/docs/REFUND-RUNBOOK.md")
    text = runbook.read_text(encoding="utf-8").lower()
    _, body = _page()
    assert "5 рабочих" in text and "5 working days" in body
    assert "100" in text and "Full amount" in body
