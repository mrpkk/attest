"""Страница возврата для покупателя и модерации эквайринга.

29.11.2026: на сайте условия возврата были только строкой внутри оферты. Для проверки карточного
эквайринга нужна отдельная публичная страница: что возвращаем, когда, на какой адрес и как попросить.
Правила те же, что в docs/REFUND-RUNBOOK и оферте — расхождение здесь дороже, чем отсутствие страницы.
"""
from __future__ import annotations

REFUND_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Refund policy — attest</title>
<meta name="description" content="When attest refunds a check, an audit or a paid key, how to ask, and how the money comes back (USDC to the paying address or the card provider's reversal).">
<link rel="canonical" href="https://attest.rta.lat/refund">
<style>
 body{background:#0b0d12;color:#e8ecf4;font:16px/1.65 system-ui,sans-serif;max-width:760px;margin:0 auto;padding:44px 22px 80px}
 h1{font-size:28px;margin:0 0 8px} h2{font-size:19px;margin:30px 0 10px}
 .s{color:#969eac;margin:0 0 22px} table{border-collapse:collapse;width:100%;margin:12px 0}
 th,td{border-bottom:1px solid #232a33;padding:9px 8px;text-align:left;vertical-align:top;font-size:15px}
 a{color:#7fd1b9} code{background:#1b2029;padding:2px 6px;border-radius:5px}
</style></head><body>
<h1>Refund policy</h1>
<p class="s">Last updated 29 November 2026. Plain language, no conditions hidden in a footnote.</p>

<h2>When you get a refund</h2>
<table>
<tr><th>Situation</th><th>Refund</th><th>When</th></tr>
<tr><td>Free scan: we did not read your file</td><td>Nothing was charged</td><td>—</td></tr>
<tr><td>Paid key (30 days) not issued after payment</td><td>Full amount</td><td>Same day</td></tr>
<tr><td>Agent spend audit ($199, or $19 founding) not delivered within 5 working days</td><td>Full amount</td><td>Within 5 working days</td></tr>
<tr><td>Audit delivered, you disagree with the findings</td><td>No refund — we walk through the report with you</td><td>—</td></tr>
</table>
<p>Partial refunds are not offered: the work is either delivered or it is not.</p>

<h2>How to ask</h2>
<p>Reply to the email with your receipt, or write to <a href="mailto:maxim.pkk@gmail.com">maxim.pkk@gmail.com</a>
with the order number. No forms, no scans of documents. One message is enough.</p>

<h2>How the money comes back</h2>
<p><strong>USDC:</strong> the exact amount is sent back to the address that paid, on the same network. If you paid
from an exchange deposit address, tell us a self-custody address in writing — a blind return to an exchange
address can be lost, and we will not send it without your confirmation.</p>
<p><strong>Card:</strong> the reversal goes through the card provider; funds usually appear within 3–5 banking
days. We do not deduct a "processing fee".</p>

<h2>What we do not do</h2>
<p>We do not offer refunds as a bonus instead of a refund, we do not ask for a written statement, and we do not
change the rules depending on the mood. The table above is the whole policy.</p>

<p class="s">Related: <a href="/offer">offer and requisites</a> · <a href="/privacy">privacy</a> ·
<a href="/docs/scan?ref=refund">what the free scan checks</a></p>
</body></html>"""
