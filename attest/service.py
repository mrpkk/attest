"""HTTP-сервис: клиент проверяет артефакт бесплатно, потом платит за вызов.


Зачем сервис, если есть `attest()`: библиотекой пользуются разработчики, а
проверять чужой артефакт должен заказчик, у которого нет кода. Пока сервиса
не было, продукт был недоступен никому, кроме нас, то есть зарабатывать
на нём было нечем.

Бесплатный тариф — не маркетинг, а проверка спроса: если после N бесплатных
проверок никто не возвращается, товар не нужен, и это дешевле узнать
сейчас, чем после полугода разработки. Лимит считается по адресу клиента
и живёт в памяти процесса: при перезапуске счётчик сбрасывается, что
допустимо для бесплатного тарифа и недопустимо для платного.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import hashlib
import hmac
import re
import smtplib
import ssl
import time
from collections import defaultdict
from email.message import EmailMessage
from functools import lru_cache
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
import uuid as _uuid
from datetime import date, datetime, timezone
from urllib.parse import parse_qs, urlparse

from . import __version__
from .core import attest, _coerce_json_field
from .metrics import METRICS, STATE_PATH, channel_of, spent_nonces
from .receipt import cose as _cose
from .receipt import log as _tlog

log = logging.getLogger("attest.service")


def _tlog_public_key(private_key) -> str:
    """Публичный ключ головы дерева — в base64, чтобы проверяющий не ходил к нам."""
    import base64 as _b64
    return _b64.b64encode(private_key.public_key().public_bytes_raw()).decode()
from .signing import public_key_b64
from . import entitlement
from .entitlement import (HEADER as ENT_HEADER, issue as issue_entitlement,
                          redeem, redeem_entitlement,
                          describe as entitlement_describe)
from .generation import GenerationContext, verify_chain
from .provenance import digest as _digest

_GEN_FIELDS = ("model", "model_version", "prompt", "parameters",
              "generated_at", "generator", "generator_version")
from .emptiness import (emptiness_score, emptiness_verdict,
                           scan_for_emptiness)
from .payment import PaymentError
from . import enot
from . import onchain
from .x402 import atomic_to_usd, agent_card, discovery_document

DEFAULT_FREE_DAILY = 5
# Проверка адреса для заявки: нам не нужен RFC-строгий разбор, нужно
# понять, что адрес похож на почту, и не потерять заявку из-за опечатки.
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+\.[A-Za-z]{2,}$")

# Заголовок, которым маркетплейс (api.market) подтверждает свой вызов.
# Секрет задаётся ATTEST_API_MARKET_SECRET на сервере; без него заголовок
# игнорируется целиком — «пустой ключ» не должен открывать платный путь.
GATEWAY_HEADER = "X-API-Market-Secret"
# Прежнее имя заголовка: оно было настроено 20.10.2026 и может остаться
# в чужой панели. Оба имени проверяются одинаково, секрет один.
GATEWAY_HEADER_LEGACY = "X-API-Market-Key"
MAX_BODY_BYTES = 512 * 1024
FREE_TTL_SECONDS = 30 * 24 * 3600

PRICING = {
    "free": {
        "price": "0",
        "unit": "checks per day",
        "what": "full check, artifacts up to 512 KB per request",
    },
    "per_call": {
        "price": "0.005",
        "currency": "USDC",
        "network": "base",
        "what": "check beyond the free tier, paid per call over x402",
    },
    # Раньше здесь стояло «99 USDC в месяц» без кода приёма: тариф был виден
    # в прайсе и не выдавался. Объявленная цена, которую нельзя оплатить,
    # хуже отсутствующей — покупатель уходит и запоминает.
    "subscription": entitlement_describe(),
}

#: Цены пакетов — единственный источник для кассы (`_handle_pack_order`) и для
#: проверки страниц: страница обязана называть ровно эти числа, не свои.
def choose_tier(tiers: dict[str, int], amount_usd: float) -> str:
    """Какой тариф соответствует фактически полученной сумме.

    Проверяется отдельно, потому что ошибка здесь — не косметика: перевод $300
    за отчёт Proof of Place записывался бы как пилот $1,500, и клиент покупал бы
    одно, а получал другое в журнале заказов.
    """
    for name, price in sorted(tiers.items(), key=lambda kv: kv[1], reverse=True):
        if amount_usd >= price:
            return name
    return ""


PACK_TIERS = {
    "trust_desk": {"pilot": 1_500, "desk_month": 299},
    "eu_ai_act": {"base": 1_500, "extended": 3_000},
    "mcp_security": {"audit": 500, "with_fixes": 1_500},
    # Proof of Place: отчёт $300, съёмка от $900, поток $99/мес. Без этих строк
    # перевод $300 попадал в базовый тариф и записывался как пилот $1,500.
    # 04.11.2026: аудит Куберы нашёл, что $2 500 записывался как съёмка $900,
    # а повторная проверка $250 — как поток $99. Добавлены оба тарифа.
    "proof_of_place": {"pop_report": 300, "pop_shoot": 900, "pop_stream": 99,
                       "pop_recheck": 250, "pop_shoot_travel": 2_500},
}

#: Бесплатные/дешёвые опции, которые касса тоже выставляет: триал и PPP.
TRIAL_MIN_USD = 0.01
#: Журнал отказов: от этой суммы /pay/claim выдаёт план deny-30d.
DENY_PRICE_USD = 29.0
#: Аудит трат агента продаётся карточной кассой Nidhipati, не x402-кассой attest.
#: Цена сверена с живой страницей 19.11.2026: `PRICE = "199"`.
AUDIT_PRICE_USD = 199
# Демпинг-цена для первых 10 (21.11.2026): та же работа, ниже рынка, с дедлайном.
AUDIT_FOUNDING_PRICE_USD = 19
AUDIT_PAY_URL = "https://nidhipati.ailegal.legal/buy?product=agent-spend-audit"  # $199


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


FREE_DAILY_LIMIT = _env_int("ATTEST_FREE_DAILY", DEFAULT_FREE_DAILY)



def _schema_block() -> str:
    """Разметка товара для поиска: тип, имя, цена, где найти."""
    data = {
    "@type": "SoftwareApplication",
    "name": "attest",
    "applicationCategory": "DeveloperApplication",
    "operatingSystem": "Any",
    "description": "Four-layer verification for AI agent artifacts: schema, emptiness, generation conditions and mandate authority. Ed25519-signed and verifiable without trusting the service.",
    "url": "https://attest.rta.lat/",
    "offers": {
        "@type": "AggregateOffer",
        "lowPrice": "0",
        "highPrice": "99",
        "priceCurrency": "USDC"
    }
}
    data["@context"] = "https://schema.org"
    return ('<script type="application/ld+json">'
            + json.dumps(data, ensure_ascii=False) + "</script>")


def _with_schema(html: str) -> str:
    """Вставить разметку в HTML. Идемпотентно: повторный вызов не дублирует."""
    if not isinstance(html, str) or "application/ld+json" in html:
        return html
    block = _schema_block()
    lowered = html.lower()
    for marker in ("</head>", "<body", "</title>"):
        pos = lowered.find(marker)
        if pos != -1:
            return html[:pos] + block + html[pos:]
    import re
    m = re.search(r"<meta[^>]+charset[^>]*>", html, re.IGNORECASE)
    if m:
        return html[:m.end()] + block + html[m.end():]
    return block + html

class FreeTierExhausted(Exception):
    """Бесплатные проверки кончились; дальше — по x402."""

    def __init__(self, used: int, limit: int) -> None:
        super().__init__(f"free limit reached: {used}/{limit}")
        self.used = used
        self.limit = limit


class FreeTier:
    """Счётчик бесплатных проверок: клиент → (день, потрачено).

    Хранится в памяти процесса. Это осознанное ограничение: подделать
    счётчик извне нельзя, но и пережить перезапуск он не может.
    """

    def __init__(self, daily_limit: int = FREE_DAILY_LIMIT) -> None:
        self.daily_limit = daily_limit
        self._used: dict[str, tuple[str, int]] = defaultdict(lambda: ("", 0))

    @staticmethod
    def _day(moment: float | None = None) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(moment))

    def used(self, client: str, now: float | None = None) -> int:
        day, count = self._used[client]
        return count if day == self._day(now) else 0

    def remaining(self, client: str, now: float | None = None) -> int:
        return max(0, self.daily_limit - self.used(client, now))

    def spend(self, client: str, now: float | None = None) -> None:
        """Списать одну проверку или отказать, если лимит кончился."""
        day, count = self._used[client]
        if day != self._day(now):
            count = 0
        if count >= self.daily_limit:
            raise FreeTierExhausted(count, self.daily_limit)
        self._used[client] = (self._day(now), count + 1)

    def reset(self, client: str) -> None:
        self._used.pop(client, None)



_FEEDBACK_JS = r"""
(function(){
  var lang = document.documentElement.lang || "en";
  var hi = lang.indexOf("hi") === 0;
  var T = hi ? {
    q: "क्या यह पेज उपयोगी रहा?",
    up: "हाँ", down: "नहीं", send: "भेजें", thanks: "धन्यवाद!",
    ph: "क्या सुधारना चाहेंगे? (वैकल्पिक)"
  } : {
    q: "Was this page useful?",
    up: "Yes", down: "No", send: "Send", thanks: "Thanks!",
    ph: "What would you improve? (optional)"
  };
  var key = "attest-fb:" + location.pathname;
  try { if (localStorage.getItem(key)) return; } catch (e) {}
  var box = document.createElement("div");
  box.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:9999;background:#141821;border:1px solid #1f242e;border-radius:12px;padding:10px 12px;color:#e8ecf4;font:13px/1.4 system-ui,sans-serif;opacity:.92;max-width:260px;box-shadow:0 8px 24px rgba(0,0,0,.4)";
  box.innerHTML = '<div style="margin-bottom:6px">' + T.q + '</div>';
  var row = document.createElement("div");
  function mk(txt, verdict) {
    var b = document.createElement("button");
    b.textContent = txt;
    b.style.cssText = "margin-right:6px;padding:4px 10px;border-radius:8px;border:1px solid #2a3140;background:#0b0d12;color:#e8ecf4;cursor:pointer";
    b.onclick = function(){ ask(verdict); };
    return b;
  }
  row.appendChild(mk(T.up, "up"));
  row.appendChild(mk(T.down, "down"));
  box.appendChild(row);
  function ask(verdict) {
    var f = document.createElement("div");
    var ta = document.createElement("textarea");
    ta.placeholder = T.ph;
    ta.style.cssText = "width:100%;min-height:48px;margin:8px 0;background:#0b0d12;color:#e8ecf4;border:1px solid #2a3140;border-radius:8px;padding:6px 8px;font:12px/1.4 system-ui,sans-serif;box-sizing:border-box";
    var sb = document.createElement("button");
    sb.textContent = T.send;
    sb.style.cssText = "padding:4px 10px;border-radius:8px;border:1px solid #2a3140;background:#0b0d12;color:#e8ecf4;cursor:pointer";
    sb.onclick = function(){
      fetch("/feedback", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({verdict: verdict, comment: ta.value.slice(0, 500), page: location.pathname})
      }).finally(function(){
        try { localStorage.setItem(key, "1"); } catch (e) {}
        box.textContent = T.thanks;
        setTimeout(function(){ box.remove(); }, 2500);
      });
    };
    f.appendChild(ta); f.appendChild(sb);
    box.appendChild(f); ta.focus();
  }
  function mount(){ if (!document.body.contains(box)) document.body.appendChild(box); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount); else mount();
})();
"""

_VERIFY_GET_HTML = """<!doctype html><meta charset=utf-8><title>attest</title>
<style>body{background:#0b0d12;color:#e8ecf4;font:16px/1.6 system-ui,sans-serif;
max-width:720px;margin:60px auto;padding:0 24px}code{background:#141821;padding:2px 6px;
border-radius:5px;color:#f0a35e}.b{background:#141821;border:1px solid #1f242e;border-radius:12px;
padding:18px 20px;margin:18px 0}a{color:#f0a35e}</style>
<h1 style="font-size:24px">/verify accepts POST</h1>
<p>This is an API, not a page. Opening it in a browser sends GET, and the
server replies <code>404</code> &mdash; correctly: there is no artifact to
check in the request.</p>
<div class=b><b>Live example in a browser:</b><br>
<a href="/demo">/demo &mdash; a form where you can check your own artifact</a></div>
<div class=b><b>From a terminal:</b>
<pre style="background:#141821;padding:12px;border-radius:9px;overflow:auto">curl -X POST __BASE__/verify \\
  -H 'Content-Type: application/json' \\
  -d '{"artifact":{"findings":["a finding"]},"source":"demo"}'</pre></div>
"""

DEMO = """<!doctype html><meta charset=utf-8><title>attest — artifact verification demo</title>
<meta name="description" content="Run the four-layer verifier on a live artifact: schema conformance, emptiness, generation provenance and mandate authority, with an Ed25519-signed verdict.">
<meta property="og:title" content="attest — four-layer verification demo">
<meta property="og:description" content="Run the checker on a live artifact and see all four layers in one response.">
<meta property="og:image" content="https://attest.rta.lat/og.png">
<meta property="og:url" content="https://attest.rta.lat/demo">
<meta name="twitter:card" content="summary_large_image">
<link rel="canonical" href="https://attest.rta.lat/demo">
<style>
 body{background:#0b0d12;color:#e8ecf4;font:15px/1.6 system-ui,sans-serif;max-width:900px;margin:48px auto;padding:0 24px}
 h1{font-size:26px;margin-bottom:4px} .s{color:#969eac;font-size:14px}
 .g{display:grid;gap:14px;grid-template-columns:1fr 1fr;margin:22px 0}
 .c{background:#141821;border:1px solid #1f242e;border-radius:12px;padding:16px 18px}
 .c h2{font-size:15px;margin:0 0 10px;color:#f0a35e}
 textarea{width:100%;height:90px;background:#0b0d12;color:#e8ecf4;border:1px solid #2a3140;
   border-radius:8px;padding:10px;font:13px ui-monospace,monospace;box-sizing:border-box}
 input{box-sizing:border-box}
 button{background:#f0a35e;color:#0b0d12;border:0;border-radius:8px;padding:10px 18px;
   font-weight:600;cursor:pointer;margin-top:12px}
 pre{background:#0b0d12;border:1px solid #1f242e;border-radius:10px;padding:14px;
   overflow:auto;font-size:12.5px;max-height:400px;white-space:pre-wrap;word-break:break-word}
 .q{background:#141821;border-left:3px solid #f0a35e;padding:12px 16px;border-radius:8px;margin:18px 0}
 label{display:block;font-size:13px;color:#969eac;margin:10px 0 4px}
</style>
<h1>attest — artifact verification for agents</h1>
<p class=s>__FREE_LIMIT__ free checks per day. Then 0.005 USDC over x402.</p>

<div class=q><b>Four layers, four different questions:</b> is the form right?
is there anything inside it? what conditions produced it? was the action
permitted? Each layer answers only its own question and never substitutes
for the others.</div>

<div class=g>
 <div class=c><h2>1. Artifact — form and emptiness</h2>
  <label>Artifact JSON</label>
  <textarea id="art">{"summary":"Analysis complete","findings":["first finding","second finding","third finding"]}</textarea>
  <button onclick="run()">Check form and emptiness</button>
  <button type="button" onclick="badExample()" title="Same form, no content: every validator passes, the artifact is empty">Try a bad one</button>
  <span id="badhint" style="display:none;color:#f0a35e;font-size:13px">5 identical findings: the schema is perfect, the content is not.</span>
  </div>
  <script>
  function badExample(){
    var f = []; for (var i = 0; i < 5; i++) f.push({rule: "sql-injection", severity: "high", line: 42});
    document.getElementById("art").value = JSON.stringify({summary: "Scan complete", findings: f});
    var h = document.getElementById("badhint"); if (h) h.style.display = "inline";
  }
  </script>
 <div class=c><h2>2. Generation conditions</h2>
  <label>Model</label><input id="model" value="claude-sonnet-4" style="width:100%;background:#0b0d12;color:#e8ecf4;border:1px solid #2a3140;border-radius:8px;padding:8px">
  <label>Prompt</label><input id="prompt" value="Find vulnerabilities in the contract" style="width:100%;background:#0b0d12;color:#e8ecf4;border:1px solid #2a3140;border-radius:8px;padding:8px">
  <button onclick="runGen()">Check and sign</button></div>
 <div class=c><h2>3. Authority — the mandate</h2>
  <label>Action amount (minor units)</label>
  <input id="amt" value="50000" style="width:100%;background:#0b0d12;color:#e8ecf4;border:1px solid #2a3140;border-radius:8px;padding:8px">
  <label>Mandate limit</label>
  <input id="lim" value="100000" style="width:100%;background:#0b0d12;color:#e8ecf4;border:1px solid #2a3140;border-radius:8px;padding:8px">
  <button onclick="runAuth()">Check authority</button></div>
 <div class=c><h2>4. Signature — verify it yourself</h2>
  <p style="font-size:13.5px;color:#969eac;margin:0">Ed25519: the public key
  travels with the attestation. Verification needs neither our service nor a
  secret.</p>
  <pre id="vk" style="max-height:110px">run a check to see the attestation</pre></div>
</div>

<h2>Run it in CI, on every commit</h2>
<p class=s>A check that runs only when someone remembers does not protect a pipeline.
Same four layers, one call per artifact file, the build fails on a rejection.</p>
<pre>- uses: mrpkk/attest@v1
  with:
    paths: 'reports/*.json'
    fail-on: reject</pre>
<p class=s><a href="https://github.com/mrpkk/attest">Action and CLI</a> ·
a network error or an exhausted quota is reported as an error, never as accepted.</p>

<h2 style="font-size:16px;margin-top:28px">Response</h2>
<pre id="out">press any button above</pre>

<script>
const B = location.origin;
async function post(body){
  const r = await fetch(B+"/verify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  return r.json();
}
function show(d){
  document.getElementById("out").textContent = JSON.stringify(d,null,2);
  if(d.attestation){document.getElementById("vk").textContent =
    JSON.stringify({algorithm:d.attestation.algorithm,public_key:(d.attestation.public_key||"").slice(0,32)+"...",signature:(d.attestation.signature||"").slice(0,32)+"..."},null,2);}
}
function parse(id){ try{return JSON.parse(document.getElementById(id).value)}catch(e){alert("JSON parse failed: "+e.message);throw e} }
async function run(){ show(await post({artifact:parse("art"),source:"demo"})) }
async function runGen(){
  show(await post({artifact:parse("art"),source:"demo",
    generation:{model:document.getElementById("model").value,model_version:"2026-05",
      prompt:document.getElementById("prompt").value,parameters:{temperature:0.2,max_tokens:2000},
      generated_at:Date.now()/1000,generator:"demo"}})) }
async function runAuth(){
  const amt=+document.getElementById("amt").value, lim=+document.getElementById("lim").value;
  show(await post({artifact:parse("art"),source:"demo",
    mandate:{payee_id:"0xAAA",audience:"c7",max_amount_minor:lim,currency:"USDC",valid_from:1000,valid_until:2000000},
    action:{payee_id:"0xAAA",audience:"c7",amount_minor:amt,currency:"USDC",at:1500,intent:"transfer"}})) }
</script>
<script src="/feedback.js" defer></script>
"""

@lru_cache(maxsize=1)
def _mail_credentials() -> tuple[str, str]:
    """EMAIL и MYACCOUNT_GOOGLE из ~/.env.

    Сервис не получает .env от systemd, а пароль почты в unit-файле — худшее
    место для секрета: он попадает в `systemctl cat` и в каждый дамп.
    Читаем файл один раз и держим в памяти процесса.
    """
    env: dict[str, str] = {}
    try:
        text = (Path.home() / ".env").read_text(encoding="utf-8")
    except OSError:
        return "", ""
    for line in text.splitlines():
        m = re.match(r'^([A-Z0-9_]+)=["\']?(.*?)["\']?$', line)
        if m:
            env[m.group(1)] = m.group(2)
    return env.get("EMAIL", ""), env.get("MYACCOUNT_GOOGLE", "").replace(" ", "")


def _send_key_email(to: str, token: str, valid_until: int) -> str:
    """Отправить ключ доступа. Возвращает "" при успехе, иначе причину.

    Заявка на лид-магните обещает ключ — без этой функции обещание остаётся
    обещанием, а человек уходит ждать письмо, которого никто не отправит.
    """
    sender, password = _mail_credentials()
    if not sender or not password:
        return "SMTP не настроен (нет EMAIL или MYACCOUNT_GOOGLE в ~/.env)"
    import datetime as _dt
    until = _dt.datetime.fromtimestamp(valid_until).strftime("%Y-%m-%d")
    body = (
        "Hi,\n\n"
        "Here is the key for 100 artifact checks over 30 days.\n\n"
        f"X-ATTEST-ENTITLEMENT: {token}\n\n"
        "Two ways to use it:\n"
        "1) HTTP: POST https://attest.rta.lat/verify with the header above.\n"
        "2) MCP: https://attest.rta.lat/mcp, tool verify_artifact, same header.\n\n"
        f"The key is signed and valid until {until}. It simply stops working after\n"
        "that date — no auto-renewal, no card on file.\n\n"
        "If a check returns a verdict you disagree with, reply and tell me what it\n"
        "said and what you expected. That is the most useful feedback I can get\n"
        "right now: nobody has paid for this yet, and I would rather fix a wrong\n"
        "verdict than collect a paying customer who does not trust the answer.\n\n"
        "Maksim\nhttps://attest.rta.lat\n"
    )
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = "Your attest key — 100 checks, 30 days"
    msg.set_content(body)
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465,
                              context=ssl.create_default_context(), timeout=20) as smtp:
            smtp.login(sender, password)
            smtp.send_message(msg)
        return ""
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


_PLANS_HTML = """<!doctype html><html lang="en"><head><meta charset=utf-8>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>attest — pricing</title>
<meta name="description" content="attest pricing: a free verifier, an agent spend audit at $199, an Agent Trust Desk pilot at $1,500 then $299/month, and developer access at $0.005 per call or $99 for 30 days.">
<link rel="canonical" href="https://attest.rta.lat/plans">
<meta property="og:type" content="website">
<meta property="og:title" content="attest — pricing">
<meta property="og:description" content="Free verifier, agent spend audit $199, Trust Desk pilot $1,500, developer access $0.005/call or $99/30 days.">
<meta property="og:url" content="https://attest.rta.lat/plans">
<meta property="og:site_name" content="attest">
<meta property="og:image" content="https://attest.rta.lat/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="attest — pricing">
<meta name="twitter:description" content="Free verifier, agent spend audit $199, Trust Desk pilot $1,500, developer access $0.005/call or $99/30 days.">
<meta name="twitter:image" content="https://attest.rta.lat/og.png">
<style>
 body{background:#0b0d12;color:#e8ecf4;font:16px/1.65 system-ui,sans-serif;max-width:760px;margin:0 auto;padding:44px 22px 80px}
 h1{font-size:28px;margin:0 0 6px} h2{font-size:18px;margin:30px 0 10px}
 .s{color:#969eac;margin:0 0 22px}
 .tiers{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));margin:18px 0}
 .t{background:#141821;border:1px solid #232a33;border-radius:12px;padding:16px}
 .t b{display:block;color:#9fb0c4;font-size:13px;text-transform:uppercase;letter-spacing:.04em;margin:0 0 6px}
 .p{font-size:22px;font-weight:600;margin:0 0 6px}
 .hint{color:#8b939f;font-size:14px}
 a{color:#7fd1b9} code{background:#171b21;padding:2px 6px;border-radius:4px;font-size:14px}
 .cta{display:inline-block;background:#1c6b58;color:#eafff8;text-decoration:none;padding:12px 18px;border-radius:8px;font-weight:600;margin:8px 0}
 ul{color:#c3cad4} li{margin:0 0 6px}
 .top{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;
  border-bottom:1px solid #232a33;padding:0 0 12px;margin:0 0 18px;font-size:14px}
 .top a{text-decoration:none} .top .l{display:flex;gap:14px;flex-wrap:wrap}
 .top .scan{border:1px solid #1c6b58;border-radius:8px;padding:6px 11px;color:#7fd1b9}
</style></head><body>
<nav class="top" aria-label="Where to start">
 <span class="l"><a href="/">attest</a> · <a href="https://api.market/store/attest">API.market listing</a>
 · <a href="/sample-audit">sample audit</a></span>
 <a class="scan" href="/store">Store</a>
 <a class="scan" href="/scan?ref=landing">Scan your MCP server</a>
 <a class="scan" href="/agent-audit?ref=landing">Audit an agent — $499</a>
 <a class="scan" href="/free-scan">Free scan — send one CSV</a>
</nav>
<h1>Pricing</h1>
<p class="s">One ladder, five lines. The verifier is free and stays free; the money is in the
report a human signs and the log that keeps running when nobody watches.</p>

<h2>Start here</h2>
<div class="tiers">
 <div class="t"><b>Audit — founding</b><p class="p"><s>$199</s> $19</p><span class="hint">First 10 teams only: five working days, one month of agent logs, one line of evidence per finding. Then the price returns to $199. <a href="https://mrpkk.github.io/nidhipati/audit-sample.html">A public sample report</a>.</span></div>
 <div class="t"><b>Trust Desk</b><p class="p">$1,500 pilot</p><span class="hint">Ten business days, three artifacts, one revision round; then $299/mo if you keep it running. <a href="/trust-desk">Pay and start intake</a>.</span></div>
 <div class="t"><b>Enterprise</b><p class="p">On request</p><span class="hint">Private reserve confirmation, white-label receipts, the whole engine behind your brand.</span></div>
</div>
<p><a class="cta" id="audit-cta" href="https://nidhipati.ailegal.legal/buy?product=agent-spend-audit-founding"
 onclick="try{navigator.sendBeacon('/api/audit-intent')}catch(e){}">Pay by card — $19 (founding, first 10)</a></p>
<p class="hint">Founding price ends after the first 10 teams; after that the audit is
<a href="https://nidhipati.ailegal.legal/buy?product=agent-spend-audit">$199</a>.</p>
<p class="hint">Why start with an audit and not a subscription: a subscription asks to be trusted every month;
a report can be read once and checked. The monthly re-check makes sense only after an audit found
something worth watching. If there is nothing to find, the report says so and there is no fee for
finding nothing.</p>
<p class="hint"><b>How to order the audit:</b> pay by card on the button above — the five working days
start when the payment shows. Or email
<a href="/contact?ref=page">/contact</a> — the reply
carries the scope line and a USDC address on Base (an invoice instead, if you need one). The audit is
paid before the five working days start; undelivered work is refunded in USDC to the paying address.</p>
<p class="hint">Not ready to order? <a href="/free-scan">Send one CSV and get a free scan first</a> —
email and a spend log, no GitHub, no account. A person replies within one business day with what the file
shows and what it cannot.</p>

<h2>Developer access</h2>
<p class="s">A check is one artifact verified against one schema. No account, no card, no SDK.
This rail exists for pipelines, not for buyers — it is priced at cost.</p>
<div class="tiers">
 <div class="t"><b>Free</b><p class="p">0 USDC</p><span class="hint">__FREE_LIMIT__ checks a day, forever. Full check — schema, emptiness, provenance, authority — for artifacts up to 512 KB per request.</span></div>
 <div class="t"><b>Per call</b><p class="p">0.005 USDC</p><span class="hint">Beyond the free tier, paid over x402 on Base. Three steps: ask, sign, retry.</span></div>
 <div class="t"><b>30 days</b><p class="p">99 USDC</p><span class="hint">No daily cap while the token is valid. One-time prepayment, no auto-renewal.</span></div>
 <div class="t"><b>India (PPP)</b><p class="p">49 USDC</p><span class="hint">Same 30 days, purchasing-power price. <a href="/pay?plan=ppp">Pay</a>.</span></div>
</div>
<a class="cta" href="/start">100 free checks for 30 days</a>
<p class="hint">Or buy 30 days of unlimited checks: 99 USDC (49 for India), paid from any wallet — <a href="/pay">pay with USDC</a>. The transfer is verified on-chain and the token is issued in the same step.</p>
<h2>Why a subscription if a call costs $0.005</h2>
<ul>
 <li>A per-call price is paid every call, and a payment rail takes its share of a small amount. At $0.005 the fee eats most of the value.</li>
 <li>A 30-day token is one payment, then no per-call overhead: the right shape for CI pipelines that check every artifact.</li>
 <li>No recurring charges: when the 30 days run out, access stops. Renewal is an explicit new payment, never a surprise.</li>
</ul>
<h2>Why India has its own price</h2>
<p>A price is a share of a buyer's income. At Western levels most Indian teams cannot
justify a $99 line item for a verification step, and a product nobody can afford is not
a product. The $49 tier is the same 30 days — same four checks, same signed verdict —
at purchasing-power parity.</p>
<h2>What you actually buy</h2>
<p>A verdict you can check without trusting us. Every answer is Ed25519-signed; the
public key fingerprint is published, so a recipient can verify the verdict offline.
The service can be down, the verdict still verifies.</p>
<p class="hint">Not ready to pay? <a href="/review">Send one artifact for a free human review</a>.</p>
<p class="hint">Machine-readable price list: <a href="/pricing">/pricing</a> (JSON) ·
<a href="/privacy">privacy</a> · <a href="/refund">refunds</a> · <a href="/demo">demo</a></p>
</body></html>"""


_START_HTML = """<!doctype html><html lang="en"><head><meta charset=utf-8>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>attest — 100 free checks for 30 days</title>
<meta name="description" content="Early access: 100 artifact checks for 30 days, no card, no signup. For teams that ship artifacts produced by AI agents.">
<link rel="canonical" href="https://attest.rta.lat/start">
<style>
 body{background:#0b0d12;color:#e8ecf4;font:16px/1.6 system-ui,sans-serif;max-width:760px;margin:0 auto;padding:44px 22px 80px}
 h1{font-size:28px;margin:0 0 6px} .s{color:#969eac;font-size:15px;margin:0 0 22px}
 .box{background:#141821;border:1px solid #232a33;border-radius:12px;padding:20px;margin:18px 0}
 label{display:block;font-size:14px;color:#c3cad4;margin:14px 0 6px}
 input,textarea{width:100%;box-sizing:border-box;background:#0e1117;color:#e8ecf4;border:1px solid #2b3440;border-radius:8px;padding:11px;font:15px system-ui,sans-serif}
 textarea{min-height:74px;resize:vertical}
 button{margin-top:18px;background:#1c6b58;color:#eafff8;border:0;border-radius:8px;padding:12px 18px;font:600 15px system-ui,sans-serif;cursor:pointer}
 button:hover{background:#22876e}
 .ok{background:#10241d;border:1px solid #1d5a45;color:#9ff0cf;padding:14px;border-radius:8px;margin-top:16px}
 .err{background:#2a1414;border:1px solid #5a1f1f;color:#ffb4b4;padding:14px;border-radius:8px;margin-top:16px}
 code{background:#1b2029;padding:2px 6px;border-radius:5px;font-size:14px}
 a{color:#7fd1b9} .muted{color:#8b939f;font-size:14px}
</style></head><body>
<h1>100 checks, 30 days, no card</h1>
<p class="s">Early access for teams that accept artifacts produced by AI agents.</p>
<div class="box">
<p>Give us an email and we send a signed key that unlocks <strong>100 artifact checks
for 30 days</strong> — no account, no card, no recurring charges. The key goes in
the <code>X-ATTEST-ENTITLEMENT</code> header (HTTP) or the same header over MCP.</p>
<p class="muted">Why free: nobody has paid for this yet. The package is how we find out
whether anyone will — better a hundred real artifacts than a thousand page views.</p>
</div>
<form id="f" onsubmit="return false">
<label for="email">Work email (optional)</label>
<input id="email" type="email" placeholder="you@company.com">
<p class="muted">Without an email the key is shorter (20 checks) and comes back
in this window. With an email you get 100 checks and the key by mail.</p>
<label for="note">What do you verify? (optional, one line)</label>
<textarea id="note" placeholder="e.g. scan results from a security agent before we bill for them"></textarea>
<button onclick="send()">Request access</button>
</form>
<div id="out"></div>
<div class="box">
<p>What you get for the 30 days:</p>
<p>• 100 checks through <code>POST /verify</code> or the <code>verify_artifact</code> MCP tool<br>
• four layers per check: schema contract, emptiness, generation provenance, mandate authority<br>
• an Ed25519-signed verdict you can verify offline, without trusting this service</p>
<p class="muted">After 30 days the key simply stops working. If it is useful, $99/30 days
keeps it running — or $49/30 days for India pricing. If you run agents with wallets, the
paid product is different: an <strong>audit at $199</strong>,
five working days, one line of evidence per finding — <a href="/plans">pricing</a> ·
<a href="https://nidhipati.ailegal.legal/buy?product=agent-spend-audit">pay by card — $199</a> ·
<a href="https://mrpkk.github.io/nidhipati/audit-sample.html">sample report</a> ·
<a href="/demo">demo</a> · <a href="/article">why positional scanning</a></p>
</div>
<script>
async function send(){
  const out = document.getElementById('out');
  const email = document.getElementById('email').value.trim();
  const note = document.getElementById('note').value.trim();
  if (!email && !note) {
    out.innerHTML = '<div class="err">Give an email or one line about what you verify.</div>';
    return;
  }
  out.innerHTML = '<div class="muted">sending…</div>';
  try {
    const r = await fetch('/start', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({email: email, note: note})});
    const d = await r.json();
    if (d.error) { out.innerHTML = '<div class="err">' + d.error + '</div>'; return; }
    var extra = d.key
      ? '<p class="muted">Your key (header <code>' + (d.header || 'X-ATTEST-ENTITLEMENT') +
        '</code>):</p><pre style="background:#141821;border:1px solid #232a33;border-radius:8px;padding:12px;overflow:auto;font:12px ui-monospace,monospace">' +
        String(d.key).replace(/</g, '&lt;') + '</pre>'
      : '';
    out.innerHTML = '<div class="ok">' + d.message + '</div>' + extra;
    document.getElementById('f').style.display = 'none';
  } catch (e) { out.innerHTML = '<div class="err">' + e.message + '</div>'; }
}
</script>
</body></html>"""

_REVIEW_HTML = """<!doctype html><html lang="en"><head><meta charset=utf-8>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>attest — free human review of one artifact</title>
<meta name="description" content="Send one agent artifact and get a free written human review: schema, emptiness, provenance, authority, and one fix.">
<link rel="canonical" href="https://attest.rta.lat/review">
<style>
 body{background:#0b0d12;color:#e8ecf4;font:16px/1.65 system-ui,sans-serif;max-width:760px;margin:0 auto;padding:44px 22px 80px}
 h1{font-size:28px;margin:0 0 6px} .s{color:#969eac;margin:0 0 24px}
 .box{background:#141821;border:1px solid #232a33;border-radius:12px;padding:18px;margin:18px 0}
 a{color:#7fd1b9} code{background:#171b21;padding:2px 6px;border-radius:4px}
 .cta{display:inline-block;background:#1c6b58;color:#eafff8;text-decoration:none;padding:12px 18px;border-radius:8px;font-weight:600;margin-top:10px}
 .muted{color:#8b939f;font-size:14px}
</style></head><body>
<h1>Free human review of one artifact</h1>
<p class="s">Not ready to pay? Send one artifact. We return a written review in two working days.</p>
<div class="box">
<p><strong>What to send:</strong> a public repo/URL, one JSON artifact, or the exact output of a scanner
that returned “no issues”. No keys, no customer data, no private prompts.</p>
<p><strong>What you get:</strong> the four layers checked separately — schema contract, emptiness,
generation provenance, mandate authority — plus the rule that fired and one concrete fix.</p>
<p><strong>What we do not do:</strong> no “100% safe”, no legal opinion, no recovery promise.
If the artifact is fine, the review says it is fine.</p>
<a class="cta" href="/contact?topic=waitlist">Email one artifact</a>
</div>
<p class="muted">Prefer self-serve? <a href="/start">100 free checks for 30 days</a> ·
<a href="/demo">demo</a> · <a href="/plans">pricing</a>. The review is free because nobody has paid yet;
it is how we learn whether the product is useful.</p>
</body></html>"""

_PRIVACY_HTML = """<!doctype html><html lang="en"><head><meta charset=utf-8>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>attest — privacy</title>
<meta name="description" content="What attest stores, what it does not store, and how to have it deleted.">
<style>
 body{background:#0b0d12;color:#e8ecf4;font:16px/1.65 system-ui,sans-serif;max-width:720px;margin:0 auto;padding:44px 22px 80px}
 h1{font-size:26px;margin:0 0 18px} h2{font-size:18px;margin:26px 0 8px}
 p,li{color:#c3cad4} code{background:#171b21;padding:2px 6px;border-radius:4px}
</style></head><body>
<h1>Privacy</h1>
<p>attest checks artifacts. It does not want to know anything about you, so it
stores as little as possible.</p>
<h2>What we store</h2>
<ul>
<li><strong>Call counters</strong> — how many checks a caller made, per day, so
the free tier can be enforced. No artifacts, no prompts, no results.</li>
<li><strong>Feedback you send us</strong> — a yes/no answer and, if you write
one, a comment. Stored with a short hash of the caller, not an IP address.</li>
<li><strong>Requests for early access</strong> — the email you typed, and
whatever you wrote about what you verify.</li>
</ul>
<h2>What we do not store</h2>
<ul>
<li>Artifacts you check, and the verdicts, beyond the counters above;</li>
<li>your prompts, model outputs, or anything you paste into the demo;</li>
<li>your IP address — the server sees the tunnel's address, not yours.</li>
</ul>
<h2>Payments</h2>
<p>Payments settle on-chain via x402 (USDC on Base). The receipt is signed by us
and verifiable offline. The wallet you pay from is visible on the public
blockchain, as any blockchain payment is — that is a property of the network,
not of this service.</p>
<h2>Deletion</h2>
<p>Write to the address in the footer of any page and we will delete the
feedback or request you name. Counter aggregates can be reset on request.</p>
</body></html>"""

LANDING = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>attest — artifact verification for agents</title>
<meta name="description" content="Four-layer verification for AI agent artifacts: schema, emptiness, generation provenance, mandate authority. Ed25519-signed and independently verifiable.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="attest">
<meta property="og:title" content="attest — artifact verification for agents">
<meta property="og:description" content="Four-layer verification for AI agent artifacts: schema, emptiness, generation provenance, mandate authority. Ed25519-signed, verifiable offline. __FREE_LIMIT__ free checks/day.">
<meta property="og:url" content="https://attest.rta.lat/">
<meta property="og:image" content="https://attest.rta.lat/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="attest — artifact verification for agents">
<meta name="twitter:description" content="Verify AI agent artifacts before you trust them: schema, prompt injection, emptiness, provenance. Ed25519-signed verdicts.">
<meta name="twitter:image" content="https://attest.rta.lat/og.png">
<link rel="canonical" href="https://attest.rta.lat/">
<link rel="alternate" hreflang="en" href="https://attest.rta.lat/">
<link rel="alternate" hreflang="hi" href="https://attest.rta.lat/hi">
<link rel="alternate" hreflang="x-default" href="https://attest.rta.lat/">
<style>
:root{--bg:#0d1117;--fg:#e6edf3;--dim:#8b949e;--line:#30363d;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:820px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 6px}
.lead{color:var(--dim);margin:0 0 24px}
textarea{width:100%;min-height:190px;background:#010409;color:var(--fg);border:1px solid var(--line);
 border-radius:6px;padding:12px;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
textarea:focus{outline:none;border-color:var(--acc)}
.row{display:flex;gap:10px;margin:12px 0;flex-wrap:wrap;align-items:center}
button{background:var(--acc);color:#04121f;border:0;border-radius:6px;padding:9px 20px;
 font-size:15px;font-weight:600;cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
input[type=text]{background:#010409;color:var(--fg);border:1px solid var(--line);border-radius:6px;
 padding:8px 10px;font:13px ui-monospace,monospace;min-width:230px}
.hint{color:var(--dim);font-size:13px}
.card{border:1px solid var(--line);border-radius:8px;padding:16px;margin-top:18px;background:#010409}
.v{font-size:19px;font-weight:700;display:flex;align-items:center;gap:9px}
.v.accept{color:var(--ok)}.v.review{color:var(--warn)}.v.reject{color:var(--bad)}
.reason{color:var(--dim);margin:7px 0 0}
.bar{height:5px;background:var(--line);border-radius:3px;margin:14px 0 6px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--ok)}
.bar i.review{background:var(--warn)}.bar i.reject{background:var(--bad)}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{padding:7px 8px;border-bottom:1px solid var(--line);text-align:left}
th{color:var(--dim);font-weight:500}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.tiers{display:grid;gap:10px;grid-template-columns:repeat(3,1fr);margin:14px 0}
.t{border:1px solid var(--line);border-radius:8px;padding:12px}
.t b{display:block;margin-bottom:4px}
.warn{border-left:3px solid var(--warn);padding:12px 16px;border-radius:6px;background:#010409;margin:18px 0}
</style>
</head>
<body><div class="wrap">
<p class="hint" style="margin:0 0 8px"><a href="/store">Store</a> · <a href="/scan?ref=footer">Scan an MCP server</a> · <a href="/agent-audit?ref=landing">Audit an agent — $499</a> · <a href="/plans">Pricing</a></p>
<h1>attest — artifact verification for agents</h1>
<p class="lead">An agent calls a tool or another agent and receives a foreign artifact that
goes straight into its context. Four checks, each answering only its own question.</p>

<label class="hint">Artifact JSON</label>
<textarea id="a">{"summary":"Analysis complete","findings":["first finding","second finding"]}</textarea>
<div class="row">
  <input type="text" id="s" value="demo" placeholder="source">
  <button id="go" onclick="run()">Verify</button>
  <a class="hint" href="/demo">four-layer demo →</a>
  <a class="hint" href="/start">100 free checks →</a>
  <a class="hint" href="/review">free human review →</a>
</div>

<div class="card" id="res" style="display:none">
  <div class="v" id="v"></div>
  <p class="reason" id="r"></p>
  <div class="bar"><i id="b"></i></div>
  <p class="hint" id="sc"></p>
</div>

<h2 style="font-size:17px;margin:30px 0 6px">Four layers, four questions</h2>
<table>
<tr><th>Layer</th><th>Question</th><th>Answers it</th></tr>
<tr><td>Form</td><td>does it match the schema?</td><td><code>/verify</code></td></tr>
<tr><td>Emptiness</td><td>is there anything inside it?</td><td><code>emptiness</code></td></tr>
<tr><td>Provenance</td><td>what conditions produced it?</td><td><code>generation</code></td></tr>
<tr><td>Authority</td><td>was the action permitted?</td><td><code>authority</code></td></tr>
</table>

<h2 style="font-size:17px;margin:26px 0 6px">In CI, on every commit</h2>
<p class="hint">A check that runs only when someone remembers does not protect a pipeline.
The same four layers run from a GitHub Action; a rejection fails the build.</p>
<pre style="background:#010409;border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;font-size:13px">- uses: mrpkk/attest@v1
  with:
    paths: 'reports/*.json'
    fail-on: reject</pre>
<p class="hint"><a href="https://github.com/mrpkk/attest">Action and CLI</a> · a network error or
an exhausted quota is reported as an error, never as accepted.</p>

<h2 style="font-size:17px;margin:26px 0 6px">Pricing</h2>
<p class="hint">__FREE_LIMIT__ free checks per day.</p>
<div class="tiers">
 <div class="t"><b>Trial</b>0 USDC<br><span class="hint">__FREE_LIMIT__ checks per day, full check, artifacts up to 512 KB per request</span></div>
 <div class="t"><b>Per call</b>0.005 USDC<br><span class="hint">beyond the free tier, paid over x402 on Base</span></div>
 <div class="t"><b>Subscription</b>99 USDC<br><span class="hint">removes the limit, suitable for CI pipelines</span></div>
 <div class="t"><b>India (PPP)</b>49 USDC<br><span class="hint">same 30 days, purchasing-power price. <a href="/pay?plan=ppp">Pay</a></span></div>
</div>

<h2 style="font-size:17px;margin:26px 0 6px">Need a human on it? Audit $199</h2>
<p class="hint">One month of agent logs, five working days, one line of evidence per finding,
and a report a human signs — read it once, check it yourself. Nothing found, no fee.
<a href="/plans">pricing</a> ·
<a href="https://nidhipati.ailegal.legal/site/sample-spend-audit.html">sample report</a></p>
<p style="margin:10px 0 0"><a href="https://nidhipati.ailegal.legal/buy?product=agent-spend-audit" style="display:inline-block;background:#1c6b58;color:#eafff8;text-decoration:none;padding:11px 18px;border-radius:8px;font-weight:600">Pay by card — $199</a></p>

<h2 style="font-size:17px;margin:26px 0 6px">What 99 USDC / 30 days includes</h2>
<ul class="hint" style="margin:6px 0 0 18px;padding:0">
<li>No daily cap while the token is valid.</li>
<li>Field-level verdict: which field is critical, which is data, and why.</li>
<li>Same MCP endpoint and the same <code>POST /verify</code> — nothing to reinstall.</li>
<li>Ed25519-signed verdict you can verify without trusting us.</li>
<li>No auto-renewal: the key simply stops working after 30 days.</li>
</ul>
<p class="hint" style="margin-top:10px"><b>Not included:</b> no guarantee that an artifact is safe,
no blocking. It is one more check before you ship. The paid token contains no human review — a free
review of one artifact is a separate offer, at <a href="/review">/review</a>.</p>

<h2 style="font-size:17px;margin:26px 0 6px">Buying a 30-day token</h2>
<p class="hint"><b>Pay from any wallet, no account:</b> send 99 USDC on Base (49 for India)
to the project address, paste the transaction hash — the transfer is verified on-chain and a
30-day token is issued in the same response. <a href="/pay">Pay with USDC →</a></p>
<p class="hint">x402 is a three-step flow: ask, sign, retry. No account, no card, no dashboard.</p>
<pre style="background:#141821;border:1px solid #1f242e;border-radius:8px;padding:12px;overflow:auto;font:12.5px/1.5 ui-monospace,monospace;color:#e8ecf4">curl -X POST https://attest.rta.lat/subscribe
# 402 + challenge: price, asset, network, payTo
# sign the EIP-3009 authorization with any x402 client, then:
curl -X POST https://attest.rta.lat/subscribe -H "PAYMENT-SIGNATURE: &lt;base64&gt;"
# 200 {"entitlement_token": "...", "valid_until": ...}</pre>
<div class="warn"><b>What this does not do.</b> A valid form is not meaningful content, and a
signed artifact is not a permitted action. Absence of signals means the coarse checks did not fire —
it does not prove the artifact is sound. The signature is Ed25519: the public key travels with
the attestation, so you can verify it yourself without trusting this service.</div>

<p class="hint">Source: <a href="https://github.com/mrpkk/attest">github.com/mrpkk/attest</a> ·
BusinessMCP: <a href="https://businessmcp.com/mcp-servers/attest">marketplace</a> ·
Set: <a href="https://indra.rta.lat">indra.rta.lat</a> · <a href="/benchmark">MCP Trust Index 2026</a> · <a href="/hi">हिन्दी</a></p>
</div>
<script src="/feedback.js" defer></script>
<script>
async function run(){
  const b=document.getElementById("go"); b.disabled=true;
  try{
    const r=await fetch("/verify",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({artifact:JSON.parse(document.getElementById("a").value),
                           source:document.getElementById("s").value})});
    const d=await r.json();
    document.getElementById("res").style.display="block";
    const v=document.getElementById("v");
    v.className="v "+(d.verdict||"");
    v.textContent=(d.verdict||"").toUpperCase();
    document.getElementById("r").textContent=d.reason||"";
    const bar=document.getElementById("b");
    bar.className=d.verdict||""; bar.style.width=(d.trust_score||0)+"%";
    const e=d.emptiness;
    document.getElementById("sc").textContent=e
      ? ("emptiness: "+e.verdict+" (score "+e.score+")"+(e.signals&&e.signals[0]
          ? " — "+e.signals[0].detail:"")) : "";
  }catch(ex){ alert("Failed: "+ex.message); }
  finally{ b.disabled=false; }
}
</script>
</body></html>"""

# Хинди-версия витрины (правило владельца 20.10.2026: Индия — обязательное
# направление, хинди — первый класс). Тексты заменяются точными строками:
# если английская витрина изменится, тест на /hi упадёт — это и нужно.
_HI_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ('<html lang="en">', '<html lang="hi">'),
    ('<title>attest — artifact verification for agents</title>',
     '<title>attest — AI एजेंट आर्टिफैक्ट का सत्यापन</title>'),
    ('<meta name="description" content="Four-layer verification for AI agent artifacts: schema, emptiness, generation provenance, mandate authority. Ed25519-signed and independently verifiable.">',
     '<meta name="description" content="AI एजेंट आर्टिफैक्ट का चार-स्तरीय सत्यापन: स्कीमा, खालीपन, उत्पत्ति और अधिकार। Ed25519 हस्ताक्षरित, स्वतंत्र रूप से सत्यापन योग्य।">'),
    ('<meta property="og:title" content="attest — artifact verification for agents">',
     '<meta property="og:title" content="attest — AI एजेंट आर्टिफैक्ट का सत्यापन">'),
    ('<meta name="twitter:title" content="attest — artifact verification for agents">',
     '<meta name="twitter:title" content="attest — AI एजेंट आर्टिफैक्ट का सत्यापन">'),
    ('<link rel="canonical" href="https://attest.rta.lat/">',
     '<link rel="canonical" href="https://attest.rta.lat/hi">'),
    ('<h1>attest — artifact verification for agents</h1>',
     '<h1>attest — AI एजेंट आर्टिफैक्ट का सत्यापन</h1>'),
    ('<p class="lead">An agent calls a tool or another agent and receives a foreign artifact that\ngoes straight into its context. Four checks, each answering only its own question.</p>',
     '<p class="lead">एजेंट किसी टूल या दूसरे एजेंट को कॉल करता है और एक बाहरी आर्टिफैक्ट पाता है जो सीधे उसके कॉन्टेक्स्ट में चला जाता है। चार जाँचें, हर एक केवल अपने ही प्रश्न का उत्तर देती है।</p>'),
    ('<label class="hint">Artifact JSON</label>', '<label class="hint">आर्टिफैक्ट JSON</label>'),
    ('>Verify</button>', '>सत्यापित करें</button>'),
    ('four-layer demo →', 'चार-स्तरीय डेमो →'),
    ('<a class="hint" href="/start">100 free checks →</a>',
     '<a class="hint" href="/start">100 मुफ़्त जाँच →</a>'),
    ('<a class="hint" href="/review">free human review →</a>',
     '<a class="hint" href="/review">मुफ़्त मानव समीक्षा →</a>'),
    ('<h2 style="font-size:17px;margin:30px 0 6px">Four layers, four questions</h2>',
     '<h2 style="font-size:17px;margin:30px 0 6px">चार स्तर, चार प्रश्न</h2>'),
    ('<tr><th>Layer</th><th>Question</th><th>Answers it</th></tr>',
     '<tr><th>स्तर</th><th>प्रश्न</th><th>उत्तर देता है</th></tr>'),
    ('<tr><td>Form</td><td>does it match the schema?</td><td><code>/verify</code></td></tr>',
     '<tr><td>रूप</td><td>क्या यह स्कीमा से मेल खाता है?</td><td><code>/verify</code></td></tr>'),
    ('<tr><td>Emptiness</td><td>is there anything inside it?</td><td><code>emptiness</code></td></tr>',
     '<tr><td>खालीपन</td><td>क्या इसमें वास्तविक सामग्री है?</td><td><code>emptiness</code></td></tr>'),
    ('<tr><td>Provenance</td><td>what conditions produced it?</td><td><code>generation</code></td></tr>',
     '<tr><td>उत्पत्ति</td><td>यह किन परिस्थितियों में बना?</td><td><code>generation</code></td></tr>'),
    ('<tr><td>Authority</td><td>was the action permitted?</td><td><code>authority</code></td></tr>',
     '<tr><td>अधिकार</td><td>क्या यह क्रिया अनुमत थी?</td><td><code>authority</code></td></tr>'),
    ('<h2 style="font-size:17px;margin:26px 0 6px">Pricing</h2>',
     '<h2 style="font-size:17px;margin:26px 0 6px">मूल्य</h2>'),
    ('__FREE_LIMIT__ free checks per day.', '__FREE_LIMIT__ मुफ़्त जाँच प्रतिदिन।'),
    ('<div class="t"><b>Trial</b>0 USDC<br><span class="hint">__FREE_LIMIT__ checks per day, full check, artifacts up to 512 KB per request</span></div>',
     '<div class="t"><b>नि:शुल्क</b>0 USDC<br><span class="hint">__FREE_LIMIT__ जाँच प्रतिदिन, पूरी जाँच, प्रति अनुरोध 512 KB तक आर्टिफैक्ट</span></div>'),
    ('<div class="t"><b>Per call</b>0.005 USDC<br><span class="hint">beyond the free tier, paid over x402 on Base</span></div>',
     '<div class="t"><b>प्रति कॉल</b>0.005 USDC<br><span class="hint">मुफ़्त सीमा के बाद, Base पर x402 से भुगतान</span></div>'),
    ('<div class="t"><b>Subscription</b>99 USDC<br><span class="hint">removes the limit, suitable for CI pipelines</span></div>',
     '<div class="t"><b>सदस्यता (30 दिन)</b>99 USDC<br><span class="hint">सीमा हटाती है, CI पाइपलाइन के लिए उपयुक्त</span></div>'),
    ('<div class="warn"><b>What this does not do.</b> A valid form is not meaningful content, and a\nsigned artifact is not a permitted action. Absence of signals means the coarse checks did not fire —\nit does not prove the artifact is sound. The signature is Ed25519: the public key travels with\nthe attestation, so you can verify it yourself without trusting this service.</div>',
     '<div class="warn"><b>यह क्या नहीं करता।</b> सही रूप का अर्थ वास्तविक सामग्री नहीं है, और हस्ताक्षरित आर्टिफैक्ट का अर्थ अनुमत क्रिया नहीं है। संकेतों का न होना केवल यह दिखाता है कि स्थूल जाँचें नहीं चलीं — यह सिद्ध नहीं करता कि आर्टिफैक्ट ठीक है। हस्ताक्षर Ed25519 है: सार्वजनिक कुंजी सत्यापन के साथ चलती है, इसलिए आप इस सेवा पर भरोसा किए बिना स्वयं जाँच सकते हैं।</div>'),
    (' <div class="t"><b>India (PPP)</b>49 USDC<br><span class="hint">same 30 days, purchasing-power price. <a href="/pay?plan=ppp">Pay</a></span></div>',
     ' <div class="t"><b>भारत (PPP)</b>49 USDC<br><span class="hint">वही 30 दिन, खरीद-क्षमता के अनुसार मूल्य। <a href="/pay?plan=ppp">भुगतान</a></span></div>'),
    ("""<h2 style="font-size:17px;margin:26px 0 6px">What 99 USDC / 30 days includes</h2>
<ul class="hint" style="margin:6px 0 0 18px;padding:0">
<li>No daily cap while the token is valid.</li>
<li>Field-level verdict: which field is critical, which is data, and why.</li>
<li>Same MCP endpoint and the same <code>POST /verify</code> — nothing to reinstall.</li>
<li>Ed25519-signed verdict you can verify without trusting us.</li>
<li>No auto-renewal: the key simply stops working after 30 days.</li>
</ul>
<p class="hint" style="margin-top:10px"><b>Not included:</b> no guarantee that an artifact is safe,
no blocking. It is one more check before you ship. The paid token contains no human review — a free
review of one artifact is a separate offer, at <a href="/review">/review</a>.</p>

<h2 style="font-size:17px;margin:26px 0 6px">Buying a 30-day token</h2>""",
     """<h2 style="font-size:17px;margin:26px 0 6px">99 USDC / 30 दिन में क्या शामिल है</h2>
<ul class="hint" style="margin:6px 0 0 18px;padding:0">
<li>टोकन वैध रहने तक कोई दैनिक सीमा नहीं।</li>
<li>हर फ़ील्ड पर निर्णय: कौन-सा फ़ील्ड गंभीर है, कौन-सा केवल डेटा है, और क्यों।</li>
<li>वही MCP एंडपॉइंट और वही <code>POST /verify</code> — कुछ दोबारा इंस्टॉल नहीं करना।</li>
<li>Ed25519 हस्ताक्षरित निर्णय — हम पर भरोसा किए बिना जाँच सकते हैं।</li>
<li>कोई ऑटो-नवीनीकरण नहीं: 30 दिन बाद कुंजी बस काम करना बंद कर देती है।</li>
</ul>
<p class="hint" style="margin-top:10px"><b>शामिल नहीं:</b> आर्टिफैक्ट सुरक्षित होने की गारंटी नहीं,
कुछ ब्लॉक नहीं होता। यह रिलीज़ से पहले एक और जाँच है। सशुल्क टोकन में मानवीय समीक्षा नहीं है —
एक आर्टिफैक्ट की मुफ़्त समीक्षा अलग प्रस्ताव है, <a href="/review">/review</a> पर।</p>

<h2 style="font-size:17px;margin:26px 0 6px">30 दिन का टोकन कैसे खरीदें</h2>"""),
    ('<p class="hint"><b>Pay from any wallet, no account:</b> send 99 USDC on Base (49 for India)\nto the project address, paste the transaction hash — the transfer is verified on-chain and a\n30-day token is issued in the same response. <a href="/pay">Pay with USDC →</a></p>',
     '<p class="hint"><b>किसी भी वॉलेट से भुगतान करें, कोई खाता नहीं:</b> Base पर 99 USDC (भारत के लिए 49)\nभेजें, ट्रांज़ैक्शन हैश चिपकाएँ — ब्लॉकचेन पर जाँच के बाद उसी उत्तर में 30 दिन का टोकन मिलता है।\n<a href="/pay">USDC से भुगतान करें →</a></p>'),
    ('<p class="hint">x402 is a three-step flow: ask, sign, retry. No account, no card, no dashboard.</p>',
     '<p class="hint">x402 तीन कदमों का प्रवाह है: अनुरोध, हस्ताक्षर, पुनः प्रयास। कोई खाता नहीं, कोई कार्ड नहीं, कोई डैशबोर्ड नहीं।</p>'),
    ('# 402 + challenge: price, asset, network, payTo', '# 402 + चुनौती: कीमत, संपत्ति, नेटवर्क, payTo'),
    ('# sign the EIP-3009 authorization with any x402 client, then:',
     '# किसी भी x402 क्लाइंट से EIP-3009 प्राधिकरण पर हस्ताक्षर करें, फिर:'),
    ('<p class="hint">Source: <a href="https://github.com/mrpkk/attest">github.com/mrpkk/attest</a> ·\nBusinessMCP: <a href="https://businessmcp.com/mcp-servers/attest">marketplace</a> ·\nSet: <a href="https://indra.rta.lat">indra.rta.lat</a> · <a href="/benchmark">MCP Trust Index 2026</a> · <a href="/hi">हिन्दी</a></p>',
     '<p class="hint">स्रोत: <a href="https://github.com/mrpkk/attest">github.com/mrpkk/attest</a> ·\nबिज़नेसMCP: <a href="https://businessmcp.com/mcp-servers/attest">मार्केटप्लेस</a> ·\nसेट: <a href="https://indra.rta.lat">indra.rta.lat</a> · <a href="/benchmark">MCP Trust Index 2026</a> · <a href="/">English</a></p>'),
    ('<h2 style="font-size:17px;margin:26px 0 6px">Need a human on it? Audit $199</h2>\n<p class="hint">One month of agent logs, five working days, one line of evidence per finding,\nand a report a human signs — read it once, check it yourself. Nothing found, no fee.\n<a href="/plans">pricing</a> ·\n<a href="https://nidhipati.ailegal.legal/site/sample-spend-audit.html">sample report</a></p>\n<p style="margin:10px 0 0"><a href="https://nidhipati.ailegal.legal/buy?product=agent-spend-audit" style="display:inline-block;background:#1c6b58;color:#eafff8;text-decoration:none;padding:11px 18px;border-radius:8px;font-weight:600">Pay by card — $199</a></p>', '<h2 style="font-size:17px;margin:26px 0 6px">इसमें मानव चाहिए? ऑडिट $199</h2>\n<p class="hint">एक महीने के एजेंट लॉग, पाँच कार्यदिवस, हर निष्कर्ष के लिए एक साक्ष्य पंक्ति,\nऔर मानव द्वारा हस्ताक्षरित रिपोर्ट — एक बार पढ़ें, खुद जाँच लें। कुछ न मिला, तो कोई शुल्क नहीं।\n<a href="/plans">मूल्य</a> ·\n<a href="https://nidhipati.ailegal.legal/site/sample-spend-audit.html">नमूना रिपोर्ट</a></p>\n<p style="margin:10px 0 0"><a href="https://nidhipati.ailegal.legal/buy?product=agent-spend-audit" style="display:inline-block;background:#1c6b58;color:#eafff8;text-decoration:none;padding:11px 18px;border-radius:8px;font-weight:600">कार्ड से भुगतान करें — $199</a></p>'),
)


def landing_hi() -> str:
    """Хинди-версия витрины. Точные замены; недостающая строка — исключение."""
    page = LANDING
    for english, hindi in _HI_REPLACEMENTS:
        if english not in page:
            raise ValueError(f"hindi landing: строка не найдена: {english[:60]!r}")
        page = page.replace(english, hindi)
    return page



BAZAAR_SERVICE_NAME = "attest"
BAZAAR_TAGS = ["verification", "security", "mcp", "agent-safety"]

# Манифесты (Д6): агент находит продукт по стандартным путям, без README
# и без регистрации. Файлы лежат в корне репозитория, сервис отдаёт их же.
MANIFEST_FILES = ("llms.txt", "llms-install.md", "SKILL.md", "openapi.json",
                  "68386b0744656ef453a51fc0e54e69be.txt")
MANIFEST_MIME = {
    "llms.txt": "text/plain; charset=utf-8",
    "llms-install.md": "text/markdown; charset=utf-8",
    "SKILL.md": "text/markdown; charset=utf-8",
    "openapi.json": "application/json; charset=utf-8",
    "68386b0744656ef453a51fc0e54e69be.txt": "text/plain; charset=utf-8",
}
VERIFY_DESCRIPTION = (
    "Verify an AI agent artifact before you accept or pay for it. Checks: "
    "(1) JSON Schema conformance when a schema is supplied; (2) hollow content — "
    "empty values, duplicate items, placeholders, truncation; (3) prompt-injection "
    "and exfiltration patterns in any field; (4) spend authority, only when both "
    "`mandate` and `action` are supplied — amount, payee, audience, currency, time "
    "window, intent. Returns accept/review/reject, a 0-100 trust score, the findings, "
    "and the verdict record signed with Ed25519 so a third party can verify it offline. "
    "Rule-based, no LLM: the same artifact always yields the same result. "
    "The request is not signature-signed and replay is not detected: the service does "
    "not verify a signature you send, it signs the verdict it returns."
)


def resolve_manifest(name: str) -> Path | None:
    """Найти файл манифеста.

    Порядок: ATTEST_MANIFEST_DIR (тесты/деплой) → корень репозитория или
    каталога установленного пакета → файлы, положенные внутрь пакета.
    """
    if name not in MANIFEST_FILES:
        raise ValueError(f"unknown manifest: {name}")
    candidates: list[Path] = []
    env_dir = os.environ.get("ATTEST_MANIFEST_DIR")
    if env_dir:
        candidates.append(Path(env_dir) / name)
    here = Path(__file__).resolve().parent
    candidates.append(here.parent / name)
    candidates.append(here / name)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None

#: Статус набора data-rescue: единственный источник — public/status.html в его репозитории.
#: Копию не держим (иначе две правды), путь можно переопределить через DATA_RESCUE_STATUS.
DATA_RESCUE_DEMO_DEFAULT = Path("/media/Sruti/iamthat/work/sales/data-rescue/toolkit/demo/before_after.html")
DATA_RESCUE_STATUS_DEFAULT = Path("/media/Sruti/iamthat/work/sales/data-rescue/toolkit/public/status.html")
#: Примеры «до/после». Только эти имена: путь из URL не должен стать путём в файловой системе.
DATA_RESCUE_SAMPLES = {
    "messy.csv": ("text/csv; charset=utf-8", "/media/Sruti/iamthat/work/sales/data-rescue/toolkit/samples/messy.csv"),
    "messy_clean.csv": ("text/csv; charset=utf-8", "/media/Sruti/iamthat/work/sales/data-rescue/toolkit/samples/messy_clean.csv"),
    "report.json": ("application/json", "/media/Sruti/iamthat/work/sales/data-rescue/toolkit/samples/report.json"),
    # 30.11.2026: страница описывает Excel, а пример был только CSV — покупатель с .xlsx не мог
    # проверить главный для себя сценарий.
    "messy.xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                   "/media/Sruti/iamthat/work/sales/data-rescue/toolkit/samples/messy.xlsx"),
}


def data_rescue_status_path() -> Path:
    return Path(os.environ.get("DATA_RESCUE_STATUS") or DATA_RESCUE_STATUS_DEFAULT)

USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
USDC_BASE_SEPOLIA = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
BASE_NETWORK = "eip155:8453"
BASE_SEPOLIA_NETWORK = "eip155:84532"

# Контракт USDC по сети: нужен там, где актив не задан явно.
USDC_BY_NETWORK = {
    BASE_NETWORK: USDC_BASE,
    BASE_SEPOLIA_NETWORK: USDC_BASE_SEPOLIA,
}


class TokenDomainUnknown(ValueError):
    """Домен EIP-712 токена не подтверждён — подпись строить и проверять нельзя."""


@dataclass(frozen=True)
class EIP712Domain:
    """Домен подписи EIP-712: часть типизированных данных, не сама подпись."""

    name: str
    version: str
    verifying_contract: str
    chain_id: int


# Проверено 2026-09-30 вызовами eth_call к USDC в сети Base:
#   name() -> "USD Coin", version() -> "2", decimals() -> 6, chainId 8453.
# Тест сверяет эту таблицу с такой же в пакете agentpay, чтобы значения
# одинаковых протокольных констант не разъехались.
#
# Имя в домене EIP-712 различается между сетями, и это не опечатка:
# на Base mainnet токен называется "USD Coin", а на Base Sepolia — "USDC".
# Проверено 2026-10-03: name() на mainnet и Sepolia плюс проверка подписи
# настоящим фасилитатором (ошибка была "invalid signature", после
# исправления имени — "transfer amount exceeds balance", то есть подпись
# принята контрактом).
VERIFIED_DOMAINS: dict[tuple[str, str], EIP712Domain] = {
    (BASE_NETWORK, USDC_BASE.lower()): EIP712Domain(
        name="USD Coin", version="2", verifying_contract=USDC_BASE, chain_id=8453
    ),
    (BASE_SEPOLIA_NETWORK, USDC_BASE_SEPOLIA.lower()): EIP712Domain(
        name="USDC", version="2", verifying_contract=USDC_BASE_SEPOLIA, chain_id=84532
    ),
}


def eip712_domain(network: str, asset: str) -> EIP712Domain:
    """Домен подписи для сети и актива; отказ, если пара не проверена."""
    domain = VERIFIED_DOMAINS.get((network, asset.strip().lower()))
    if domain is None:
        raise TokenDomainUnknown(
            f"the EIP-712 domain for asset {asset} on network {network} is not verified; "
            f"the signature cannot be checked"
        )
    return domain

# Себестоимость расчёта на Base измерена 2026-10-02, а не взята из документации:
# gasPrice 0.006 Gwei, transferWithAuthorization ≈ 90 000 газа, ETH $2702.
# Это 0.00000054 ETH ≈ $0.00146 за вызов. Продавать дешевле — убыток на каждом
# вызове, поэтому цена проверяется функцией `check_price_covers_cost`.
SETTLEMENT_GAS = 90_000
REFERENCE_GAS_GWEI = 0.006
REFERENCE_ETH_USD = 2702.24
MIN_MARGIN_MULTIPLIER = 2.0


def settlement_cost_usd(
    gas_gwei: float = REFERENCE_GAS_GWEI,
    gas_used: int = SETTLEMENT_GAS,
    eth_usd: float = REFERENCE_ETH_USD,
) -> float:
    """Себестоимость одного расчёта в долларах.

    Считается от измеренной цены газа, а не от чужой оценки: единственный
    способ узнать реальную себестоимость — посмотреть на сеть.
    """
    return (gas_gwei * 1e-9 * gas_used) * eth_usd


def check_price_covers_cost(price_atoms: int, cost_usd: float | None = None) -> None:
    """Отказаться назначать цену ниже себестоимости с запасом.

    Молчаливый убыток на каждом вызове — самый дорогой вид ошибки в ценообразовании:
    счёт растёт, выручка тоже растёт, а денег нет. Проверка делает это
    невозможным незаметно.
    """
    cost = settlement_cost_usd() if cost_usd is None else cost_usd
    price_usd = price_atoms / 1_000_000
    needed = cost * MIN_MARGIN_MULTIPLIER
    if price_usd < needed:
        raise ValueError(
            f"price {price_usd:.6f} USDC is below the computed cost "
            f"{cost:.6f} USDC (needs >= {needed:.6f} with a "
            f"x{MIN_MARGIN_MULTIPLIER:g} margin); selling cheaper loses money per call"
        )


_ASCII_PRINTABLE = re.compile(r"^[\x20-\x7e]+$")


def validate_bazaar_metadata(
    service_name: str, tags: list[str], icon_url: str | None
) -> None:
    """Проверить метаданные листинга по правилам фасилитатора.

    Фассилитатор применяет «soft-drop»: невалидное поле молча выбрасывается,
    а остальное сохраняется. То есть опечатка не ломает листинг — она тихо
    убирает сервис из поиска. Поэтому проверяем сами, до отправки клиенту.
    """
    if not _ASCII_PRINTABLE.match(service_name) or len(service_name) > 32:
        raise ValueError("serviceName: только печатный ASCII, не длиннее 32")
    if len(tags) > 5:
        raise ValueError("tags: не больше 5")
    for tag in tags:
        if not _ASCII_PRINTABLE.match(tag) or len(tag) > 32:
            raise ValueError(f"tag {tag!r}: только печатный ASCII, не длиннее 32")
    if icon_url:
        if not icon_url.startswith(("http://", "https://")):
            raise ValueError("iconUrl должен быть абсолютным http(s)-адресом")
        if len(icon_url) > 2048:
            raise ValueError("iconUrl длиннее 2048")
        host = icon_url.split("//", 1)[1].split("/", 1)[0].lower()
        if host.startswith("127.") or host in ("localhost", "[::1]") or (
            host and host[0].isdigit() and host.replace(".", "").isdigit()
        ):
            raise ValueError("iconUrl не должен указывать на IP или localhost: защита от SSRF")


def build_discovery_info() -> dict[str, Any]:
    """Декларация bazaar: что принимает эндпоинт и что он возвращает.

    Агент читает её вместо догадок, поэтому схемы описаны явно, а не «посмотрите
    документацию». Отсутствие `input.type`/`output.type` — самая частая причина
    тихого выпадения из каталога.
    """
    return {
        "bazaar": {
            "info": {
                "input": {
                    "type": "http",
                    "method": "POST",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "artifact": {
                                "type": "object",
                                "description": "Artifact produced by an AI agent: JSON object, array, or string.",
                            },
                            "schema": {
                                "type": "object",
                                "description": "Optional JSON Schema the artifact must satisfy.",
                            },
                            "source": {
                                "type": "string",
                                "description": "Where the artifact came from, for the record.",
                            },
                        },
                        "required": ["artifact"],
                    },
                },
                "output": {
                    "type": "json",
                    "schema": {
                        "type": "object",
                        "properties": {
                            "verdict": {"type": "string", "enum": ["accept", "review", "reject"]},
                            "trust_score": {"type": "number"},
                            "reason": {"type": "string"},
                            "violations": {"type": "array"},
                            "signals": {"type": "array"},
                            "attestation": {"type": "object"},
                        },
                    },
                    "example": {
                        "verdict": "reject",
                        "trust_score": 40.0,
                        "reason": "critical signal: injection_in_data_field",
                        "violations": [],
                        "signals": [{"kind": "injection_in_data_field", "where": "$.note"}],
                        "attestation": {"algorithm": "HMAC-SHA256", "signature": "..."},
                    },
                },
            }
        }
    }


def build_challenge(
    *,
    resource: str,
    pay_to: str,
    price_atoms: int,
    description: str = "Deterministic verification of an agent artifact",
    max_timeout_seconds: int = 300,
    service_name: str = BAZAAR_SERVICE_NAME,
    tags: list[str] | None = None,
    icon_url: str | None = None,
    discoverable: bool = True,
    network: str = BASE_NETWORK,
    asset: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Собрать настоящий челлендж x402 v2: (заголовок, тело-челлендж).

    Форма взята из живого ответа agentsvc.io (`tests/fixtures` в соседнем
    пакете agentpay), а не из документации: у v2 `resource` — объект, сумма
    приходит строкой, а домен токена лежит в `extra`.

    `discoverable=True` добавляет расширение bazaar: именно оно делает сервис
    видимым в каталоге после первой оплаты, без всякой регистрации.

    `network` и `asset` позволяют выставить счёт в другой сети — прежде
    всего в Base Sepolia (eip155:84532), чтобы платёжный путь можно было
    проверить бесплатно: публичный facilitator mainnet не держит. По
    умолчанию поведение прежнее — mainnet и настоящий USDC.

    `pay_to` обязан быть задан. Молча пропущенный адрес — это либо
    «все платежи уйдут неизвестно куда», и подпись это не спасёт.
    """
    if not pay_to or not re.fullmatch(r"0x[a-fA-F0-9]{40}", pay_to):
        raise ValueError("pay_to должен быть адресом 0x… из 40 шестнадцатеричных знаков")
    if price_atoms <= 0:
        raise ValueError("price_atoms должен быть положительным")
    if not resource.startswith(("http://", "https://")):
        raise ValueError("resource.url должен быть абсолютным: относительный отбрасывается")
    check_price_covers_cost(price_atoms)
    tags = BAZAAR_TAGS if tags is None else tags
    validate_bazaar_metadata(service_name, tags, icon_url)
    resource_info: dict[str, Any] = {
        "url": resource,
        "description": description,
        "mimeType": "application/json",
    }
    if discoverable:
        resource_info["serviceName"] = service_name
        resource_info["tags"] = tags
        if icon_url:
            resource_info["iconUrl"] = icon_url
    # Имя токена в домене EIP-712 зависит от сети («USD Coin» на mainnet,
    # «USDC» на Sepolia) — берём из VERIFIED_DOMAINS, чтобы челлендж и
    # проверка подписи не разъезжались. Найдено живым платежом 16.10.2026:
    # челлендж говорил «USD Coin» на Sepolia — клиент, доверяющий челленджу,
    # подписал бы неверный домен и фасилитор отклонил бы платёж.
    try:
        _tok_dom = eip712_domain(network, asset or USDC_BASE)
        _extra = {"name": _tok_dom.name, "version": _tok_dom.version}
    except TokenDomainUnknown:
        _extra = {"name": "USD Coin", "version": "2"}
    challenge: dict[str, Any] = {
        "x402Version": 2,
        "resource": resource_info,
        "accepts": [{
            "scheme": "exact",
            "network": network,
            "amount": str(price_atoms),
            "asset": asset or USDC_BASE,
            "payTo": pay_to,
            "maxTimeoutSeconds": int(max_timeout_seconds),
            "extra": _extra,
        }],
    }
    if discoverable:
        challenge["extensions"] = build_discovery_info()
    token = base64.b64encode(
        json.dumps(challenge, separators=(",", ":")).encode()
    ).decode()
    return token, challenge


@dataclass
class _Response:
    status: int
    body: Any
    content_type: str = "application/json; charset=utf-8"


# Префикс для размещения за общим доменом: rta.lat/attest/health работает так же,
# как отдельный поддомен attest.rta.lat. Нужен там, где DNS-запись создать
# нельзя — Cloudflare-токен привязан к чужому IP и не даёт добавить запись.
PATH_PREFIXES = ("/attest",)


# Ключ IndexNow. Публикуется открытым файлом /<ключ>.txt — это и есть
# доказательство владения хостом; секретом не является. Один ключ годится
# для Bing и Яндекса (оба принимают IndexNow), поэтому sitemap не единственный
# способ сообщить о страницах: 20.10.2026 выяснилось, что сайт не в индексе
# ни у одного из них.
_INDEXNOW_KEY = "79b5d8b3abc6edc97859cc7c3f6d85de"


def _glama_claim() -> dict:
    """Подтверждение владения доменом для каталога Glama.

    Glama показывает токен в интерфейсе, и его надо опубликовать по
    /.well-known/glama.json. Токен стабилен и привязан к аккаунту:
    один и тот же годится для всех доменов.

    Glama перепроверяет файл ежедневно и при пропаже даёт семь дней на
    восстановление — поэтому токен живёт в конфигурации, а не в коде.
    """
    import os
    token = os.environ.get("GLAMA_CLAIM_TOKEN", "").strip()
    if not token:
        return {}
    return {
        "$schema": "https://glama.ai/mcp/schemas/connector.json",
        "claim": token,
    }



def _server_card() -> dict:
    """Карта сервера для каталогов MCP (SEP-1649).

    Каталог Smithery сканирует сервер сам, но если сканирование не
    проходит — за авторизацией, из-за WAF или по таймауту — он читает
    эту карту вместо сканирования. Карта статична и не требует, чтобы
    сканер достучался до /mcp.

    Отдаём инструменты ровно те, что реально есть, из одного источника
    с самим сервером: расхождение между картой и /mcp читается как обман.
    """
    from .mcp import BRIDGE_TOOL, VERIFY_TOOL
    tools = []
    for tool in (VERIFY_TOOL, BRIDGE_TOOL):
        tools.append({
            "name": tool["name"],
            "description": tool["description"],
            "inputSchema": tool["inputSchema"],
        })
    return {
        "serverInfo": {"name": "attest", "version": __version__},
        "authentication": {"required": False, "schemes": []},
        "tools": tools,
        "resources": [],
        "prompts": [],
    }



# Методы MCP, не тратящие квоту: обнаружение, а не работа.
FREE_METHODS = frozenset({
    "initialize", "tools/list", "resources/list", "prompts/list",
    "ping", "notifications/initialized", "notifications/cancelled",
})


def _is_free_method(raw: bytes) -> bool:
    """Бесплатна ли операция. Не разобрали — считаем платной."""
    try:
        payload = json.loads(raw.decode("utf-8", "ignore") or "{}")
    except (ValueError, TypeError):
        return False
    if isinstance(payload, list):
        if not payload:
            return False
        return all(isinstance(x, dict) and x.get("method") in FREE_METHODS
                   for x in payload)
    return isinstance(payload, dict) and payload.get("method") in FREE_METHODS


def _base_url() -> str:
    """Публичный адрес: в sitemap обязаны быть абсолютные URL."""
    import os
    return os.environ.get("ATTEST_BASE_URL",
                          "https://attest.rta.lat").rstrip("/")


def _robots() -> str:
    """Краулеров пускаем: индексация витрины — это трафик.

    Закрыт только `/mcp`: это потоковый endpoint для машин, а не документ.
    """
    return ("User-agent: *\n"
            "Allow: /\n"
            # `/mcp$` — только сам JSON-RPC эндпоинт. Префиксный запрет закрывал и SEO-страницы
            # /mcp/mcp-security-audit и т.д., которые при этом стоят в sitemap (конфликт 29.11.2026).
            "Disallow: /mcp$\n"
            f"Sitemap: {_base_url()}/sitemap.xml\n")


def _sitemap() -> str:
    """Карта сайта: без неё краулер не знает, что обходить.

    `/subscribe` и `/verify` в карту не идут: это endpoints, а не
    документы. Их индексация бессмысленна.
    """
    base = _base_url()
    # 30.11.2026: в карте стояли /health и /suite.json — JSON-эндпоинты. Google не индексирует их как
    # страницы, и они засоряют карту: на сайте карта должна перечислять только HTML-страницы.
    # lastmod = дата последней правки кода страниц: краулер видит, что сайт живой,
    # и не переобходит всё подряд ради ничего (бюджет обхода ограничен).
    try:
        _lastmod = max(Path(f).stat().st_mtime for f in Path(__file__).parent.glob("*.py"))
        lastmod = date.fromtimestamp(_lastmod).isoformat()
    except Exception:
        lastmod = date.today().isoformat()
    urls = "".join(
        f"<url><loc>{base}{page}</loc><lastmod>{lastmod}</lastmod></url>"
        for page in ("", "/hi", "/demo", "/plans", "/article", "/catalogs",
                     "/agent-audit", "/benchmark",
                     "/start", "/privacy", "/deny-evidence",
                     "/eu-ai-act-evidence", "/mcp-security-pass",
                     "/eu-ai-act", "/mcp-security", "/trust-desk", "/proof-of-place",
                     "/scan", "/free-scan", "/docs/scan", "/docs/api", "/store", "/mcp-scan-guide",
                     "/sample-audit",
                     "/refund",
                     "/verify-receipt",
                     "/mcp/mcp-security-audit", "/mcp/mcp-server-authentication",
                     "/mcp/mcp-tool-descriptions-security", "/mcp/mcp-deny-log",
                     "/mcp/mcp-server-monetization")
    )
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            f"{urls}</urlset>")


def _thanks_page(key: str) -> str:
    """Страница после оплаты: ключ, первый вызов, доки (29.10.2026)."""
    import html as _html
    shown = _html.escape(key) if key else "paste the key from the payment response"
    key_block = (f'<code id="key">{shown}</code>'
                 if key else '<code id="key">dn_… (from the payment response)</code>')
    example = _html.escape(key or "dn_your_key")
    return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Thanks — your deny API key</title>
<style>body{{font:16px/1.6 system-ui,sans-serif;max-width:740px;margin:40px auto;padding:0 18px;color:#111}}
code{{background:#f3f3f3;padding:2px 6px;border-radius:5px}}pre{{background:#f7f7f7;border:1px solid #ddd;
padding:10px;overflow:auto;font-size:13px}}h2{{margin-top:28px}}.ok{{color:#1a7f37;font-weight:600}}</style>
<h1 class=ok>Payment received — your key is ready</h1>
<p>Keep this key private. It is shown once on this page; the server stores only its hash.</p>
<h2>1. Your API key</h2>
<p>{key_block}</p>
<h2>2. First call</h2>
<pre>curl -X POST https://attest.rta.lat/deny \
  -H 'content-type: application/json' \
  -H 'X-API-Key: {example}' \
  -d '{{"reason":"payee not in allowlist","policy_id":"E03-allowlist",
       "task_id":"task_1","artifact_hash":"sha256:9c1e","actor":"agent:demo"}}'</pre>
<h2>3. Read your refusals</h2>
<pre>curl 'https://attest.rta.lat/deny?limit=100'</pre>
<p>Reading is public; writing requires the key. Each key is bound to its plan:
trial — 100 records / 7 days; deny-30d — unlimited / 30 days.</p>
<h2>4. Verify offline</h2>
<pre>from attest.deny import read, verify_log
print(verify_log(read()))</pre>
<h2>Docs</h2>
<p><a href="/deny-evidence">deny-evidence</a> · <a href="/docs/api">API: endpoints, limits, errors</a> ·
<a href="/docs">что доказывает квитанция</a> ·
<a href="/eu-ai-act-evidence">EU AI Act evidence pack</a></p>
</html>"""


def route_path(raw: str) -> str:
    """Снять префикс и хвостовой слеш — дальше сравнение идёт как раньше."""
    path = urlparse(raw).path
    for prefix in PATH_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            path = path[len(prefix):]
            break
    return path.rstrip("/") or "/"


def _build_commit() -> str:
    """Короткий SHA кода, который реально запущен.

    03.12.2026: `systemctl restart` упал с «Address already in use», старый процесс
    остался жив, и проверка «active» показывала успех при старом коде. Теперь /health
    называет коммит — по нему видно, применился ли деплой.
    """
    try:
        import subprocess
        from pathlib import Path as _P
        out = subprocess.run(["git", "-C", str(_P(__file__).resolve().parent.parent),
                              "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


BUILD_COMMIT = _build_commit()


class AttestHandler(BaseHTTPRequestHandler):
    """Обработчик запросов. Состояние живёт в атрибутах класса — один сервер."""

    server_version = "attest/" + __version__
    free_tier = FreeTier()
    # Расход пакета раннего доступа: subject → число использованных проверок.
    # В памяти процесса, как free_tier: пережить рестарт счётчик не может.
    # При рестарте пакет начнётся заново — это честнее, чем блокировка.
    ent_usage: dict[str, int] = defaultdict(int)
    pricing = PRICING
    x402_pay_to: str | None = os.environ.get("ATTEST_PAY_TO") or None
    x402_price_atoms: int = _env_int("ATTEST_PRICE_ATOMS", 5000)
    # Цена 30-дневной подписки для покупателей с низкой покупательной способностью
    # (Индия — обязательное направление, правило 20.10.2026). Поштучная цена
    # не снижается: ниже $0.002 рельс съедает больше половины выручки.
    ppp_price_usd: float = _env_float("ATTEST_PPP_PRICE_USD", 49.0)
    # Отзывы пользователей: append-only JSONL рядом с метриками.
    feedback_path: Path = STATE_PATH.with_name("feedback.jsonl")
    # Заявки на пакет раннего доступа. Append-only, как отзывы: IP не
    # храним — только почту, текст и время.
    leads_path: Path = STATE_PATH.with_name("leads.jsonl")
    # Бесплатные сканы расходов (S6.5): CSV кладётся файлом 0600 рядом с
    # заявками, а в журнал идёт только хеш. Отдельный каталог, чтобы человек
    # мог удалить расходы одного клиента, не трогая журнал.
    free_scans_dir: Path = STATE_PATH.with_name("free_scans")
    # Лиды скана MCP-серверов (21.11.2026): только url/находки/время, без токенов.
    scan_leads_path: Path = STATE_PATH.with_name("scan_leads.jsonl")
    # Сеть счёта. Раньше сеть была жёстко mainnet, а ATTEST_NETWORK в конфиге
    # службы не читался нигде: переменная совпадала с умолчанием и потому
    # молчала ровно тогда, когда её меняют на тестнет. Из-за этого платёжный
    # путь нельзя было проверить, не имея настоящих денег.
    x402_network: str = os.environ.get("ATTEST_NETWORK") or BASE_NETWORK
    x402_asset: str | None = os.environ.get("ATTEST_ASSET") or None
    # Адрес фасилитатора, который отправляет подписанную авторизацию в цепь.
    # Без него подпись проверяется и НЕ оплачивается: клиент получает услугу,
    # а деньги не двигаются. Раньше переменной не было вовсе, и сервис молча
    # отдавал платную работу бесплатно.
    x402_facilitator: str | None = os.environ.get("ATTEST_FACILITATOR") or None
    x402_rpc_url: str | None = os.environ.get("ATTEST_RPC_URL") or None
    # Секрет вызова от api.market. Вызовы с этим заголовком не тратят наш
    # бесплатный лимит и не требуют x402: покупатель платит маркетплейсу.
    gateway_key: str | None = (os.environ.get("ATTEST_API_MARKET_SECRET")
                               or os.environ.get("ATTEST_GATEWAY_KEY") or None)
    # Закрытый режим: без секрета маркетплейса и без оплаченного ключа
    # вызов отклоняется. По умолчанию выключен — публичная демо-страница
    # и прямая проверка остаются доступны.
    require_market_secret: bool = (os.environ.get("ATTEST_REQUIRE_MARKET_SECRET")
                                   or "").strip().lower() in ("1", "true", "yes", "on")
    confirm_timeout_seconds: float = 3.0
    # nonce'ы уже оплаченных платежей: повтор той же подписи оплатой не считается.
    # С 17.10.2026 лежат на диске (metrics.SpentNonces): раньше перезапуск
    # возвращал их к жизни, и оплаченный платёж принимался второй раз.
    _seen_nonces = staticmethod(spent_nonces)

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("ATTEST_QUIET"):
            return
        super().log_message(fmt, *args)

    def _transparency(self):
        """Журнал прозрачности: файл рядом со состоянием, ключ головы — свой.

        Свой ключ, а не ключ подписи вердиктов: голова дерева и квитанция —
        разные заявления, и один ключ на оба позволял бы подменить одно другим.
        """
        if getattr(self, "_tlog_cache", None) is None:
            from pathlib import Path as _Path
            path = _Path(STATE_PATH).with_name("transparency.log")
            log = _tlog.TransparencyLog(path)
            key_path = _Path(STATE_PATH).with_name("transparency.key")
            key_path.parent.mkdir(parents=True, exist_ok=True)
            if key_path.exists():
                raw = key_path.read_bytes()
            else:
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                priv = Ed25519PrivateKey.generate()
                raw = priv.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                key_path.write_bytes(raw)
                key_path.chmod(0o600)
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _K
            self._tlog_cache = (log, _K.from_private_bytes(raw))
        return self._tlog_cache

    def client_id(self) -> str:
        """Кто платит лимит.

        `X-Forwarded-For` важнее адреса сокета: сервис стоит за туннелем
        Cloudflare, поэтому адрес сокета у всех один (127.0.0.1), и лимит
        становился **общим на весь сервис** — 20 бесплатных проверок в сутки
        на всех, и боты съедали их целиком (21.10.2026: 27 отказов 402 в сутки
        на MCP, где оплата была невозможна в принципе).

        Доверяем только первому хопу: клиент может подделать заголовок, если
        достучится напрямую, — это поднимает потолок одного клиента, но не
        даёт ничего сверх бесплатного тарифа, который и так бесплатен.
        Тот же подход уже обкатан в drift (`ratelimit.client_key`).
        """
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            first = forwarded.split(",")[0].strip()
            if first:
                return f"ip:{first}"
        return (f"ip:{self.client_address[0]}" if self.client_address
                else "unknown")

    def do_GET(self) -> None:  # noqa: N802
        path = route_path(self.path)
        # Показ страницы — верх воронки. Считаем ДО обработчиков: они
        # возвращают управление и до этой точки дело не доходит.
        # 28.11.2026: /scan и /store не считались вовсе — верх воронки по самому продукту
        # оставался невидимым, а 11к «direct» приходили с главной.
        if path in ("/", "/demo", "/pricing", "/article", "/free-scan", "/scan", "/store", "/docs/scan",
                    "/agent-audit", "/benchmark", "/sample-audit", "/plans", "/docs/api"):
            METRICS.view(channel_of(self.path, self.headers.get("Referer")),
                         agent=self.headers.get("User-Agent"), page=path)
            METRICS.save()
        if path == "/api/funnel":
            snap = METRICS.snapshot()
            self._send_json(200, {
                "views": snap["listing_views_total"],
                "free_scans": snap["free_scans"],
                "audit_intents": snap["audit_intents"],
                "free_scan_to_audit": snap["free_scan_to_audit"],
                "leads": snap["leads_total"],
                "pay_attempts": snap["pay_attempts"],
                "paid_actions": snap["successful_paid_actions"],
                # 29.11.2026: 888 «paywall_hits» при 2 сканах — это не люди у пейволла, а ответы 402
                # автоматическим клиентам, исчерпавшим бесплатный лимит. Отдаём оба имени, чтобы
                # решения не строились на двусмысленной метрике.
                "paywall_hits": snap["paywall_hits"],
                "api_402_responses": snap["paywall_hits"],
                # это бесплатные ПРОВЕРКИ (включая MCP-каталоги), а не сканы со страницы /scan
                "free_checks_by_channel": snap.get("checks_free_by_channel", {}),
                "checks_free": snap["checks_free"],
                # 28.11.2026: данные по каналам собирались, но наружу не отдавались — нельзя было
                # понять, какой ref реально приносит людей. Отдаём как есть, вместе с «direct».
                "views_by_channel": snap["listing_views"],
            })
            return
        if path == "/pay":
            self._send(200, self._pay_page().encode(), "text/html; charset=utf-8")
        elif path == "/thanks":
            from urllib.parse import parse_qs
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            key = (qs.get("key") or [""])[0]
            self._send(200, _thanks_page(key).encode(), "text/html; charset=utf-8")
        elif path == "/":
            page = _with_schema(LANDING).replace("__FREE_LIMIT__", str(self.free_tier.daily_limit))
            self._send(200, page.encode(), "text/html; charset=utf-8")
        elif path == "/article":
            # Статья живёт на своём домене, а не в репозитории: ссылка на
            # неё идёт в HN и каталоги, и она же работает на SEO.
            from .article import ARTICLE_HTML
            self._send(200, ARTICLE_HTML.encode(), "text/html; charset=utf-8")
        elif path == "/scan":
            from .scan import scan_page
            from urllib.parse import parse_qs
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            self._send_html(scan_page(ref=(qs.get("ref") or [""])[0]), cache_seconds=60)
        elif path == "/tools":
            from .tools_page import tools_page
            self._send_html(tools_page())
        elif path == "/agent-audit":
            from .audit_page import audit_page
            self._send_html(audit_page(), cache_seconds=300)
        elif path == "/hub":
            from .hub_page import hub_page
            self._send_html(hub_page())
        elif path == "/store":
            from .store_page import store_page
            # 26.11.2026: витрина не меняется между запросами — даём браузеру 60 секунд кэша,
            # чтобы повторный заход был мгновенным. Остальные HTML не кэшируем: там живо�� состояние.
            self._send_html(store_page(), cache_seconds=60)
        elif path == "/health":
            # Состояние алертов видно в healthcheck: если webhook не настроен,
            # «тревога ушла» — это только строчка в логе, и знать об этом надо
            # до аварии, а не после.
            from .alerts import status as alert_status

            st = alert_status()
            self._send_json(200, {"status": "ok", "version": __version__, "commit": BUILD_COMMIT,
                                  "alerts": {"slack_webhook": st["webhook_configured"],
                                             "delivery_channel": st["delivery_channel"],
                                             "undelivered": st["undelivered"],
                                             "last_error_alert_at": st["last_error_alert_at"],
                                             "last_down_alert_at": st["last_down_alert_at"]}})
        elif path == "/stats":
            client = self.client_id()
            self._send_json(200, {
                "free_limit": self.free_tier.daily_limit,
                "free_used": self.free_tier.used(client),
                "free_remaining": self.free_tier.remaining(client),
                # 01.12.2026: какие страницы реально смотрят и откуда пришли — без этого
                # «трафик на /scan» нельзя ни подтвердить, ни опровергнуть.
                "pages": dict(sorted(METRICS.pages.items(), key=lambda kv: -kv[1])[:10]),
                "channels": dict(sorted(METRICS.views.items(), key=lambda kv: -kv[1])[:10]),
            })
        elif path == "/mcp":
            # A plain GET is a catalog health probe: answer 200. A client that
            # asks for text/event-stream is trying the legacy SSE transport;
            # 405 tells it to fall back to POST, which is our real transport.
            accept = self.headers.get("Accept") or ""
            if "text/event-stream" in accept:
                self._send_json(405, {
                    "error": "SSE is not supported; use POST /mcp for JSON-RPC",
                })
            else:
                self._send_json(200, {
                    "status": "ok",
                    "transport": "streamable-http",
                    "method": "POST",
                    "note": "This endpoint accepts JSON-RPC over POST. GET is a health probe.",
                })
        elif path == "/receipts":
            from .receipts_page import RECEIPTS_HTML
            self._send_html(RECEIPTS_HTML)
        elif path == "/verify-receipt":
            from .receipt_verify_page import RECEIPT_VERIFY_HTML
            self._send_html(RECEIPT_VERIFY_HTML)
        elif path == "/checkpoints":
            from .checkpoints_page import CHECKPOINTS_HTML
            self._send_html(CHECKPOINTS_HTML)
        elif path == "/scitt":
            from .scitt_page import SCITT_HTML
            self._send_html(SCITT_HTML)
        elif path == "/docs":
            from .docs_page import DOCS_HTML
            self._send_html(DOCS_HTML)
        elif path == "/docs/api":
            from .docs_api import page_html
            self._send_html(page_html(), cache_seconds=300)
        elif path == "/deny":
            from urllib.parse import parse_qs
            from .deny import query as deny_query
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            since = (qs.get("since") or [""])[0]
            try:
                limit = int((qs.get("limit") or ["100"])[0])
            except ValueError:
                limit = 100
            self._send_json(200, deny_query(since=since, limit=limit))
        elif path == "/deny-evidence":
            from .deny_page import DENY_HTML
            self._send_html(DENY_HTML)
        elif path == "/suite.json":
            suite = Path(__file__).resolve().parents[1] / "suite.json"
            if suite.is_file():
                self._send(200, suite.read_bytes(), "application/json")
            else:
                self._send_json(404, {"error": "suite manifest is missing"})
        elif path == "/proof-of-place":
            from .product_pages import proof_of_place_page
            pay_to = self.x402_pay_to or "USDC address on request (email maxim.pkk@gmail.com)"
            self._send_html(proof_of_place_page(pay_to))
        elif path.startswith("/api/proof-of-place/report/"):
            return self._handle_pop_report(path.rsplit("/", 1)[-1])
        elif path == "/trust-desk":
            from .product_pages import trust_desk_page
            pay_to = self.x402_pay_to or "USDC address on request (email maxim.pkk@gmail.com)"
            self._send_html(trust_desk_page(pay_to))
        elif path == "/eu-ai-act":
            from .product_pages import eu_ai_act_page
            pay_to = self.x402_pay_to or "USDC address on request (email maxim.pkk@gmail.com)"
            self._send_html(eu_ai_act_page(pay_to))
        elif path == "/mcp-security":
            from .product_pages import mcp_security_page
            pay_to = self.x402_pay_to or "USDC address on request (email maxim.pkk@gmail.com)"
            self._send_html(mcp_security_page(pay_to))
        elif path == "/mcp-scan-guide":
            from .scan_article import scan_article_page
            self._send_html(scan_article_page())
        elif path in ("/free-scan", "/docs/scan"):
            if path == "/docs/scan":
                from .product_pages import scan_docs_page
                self._send_html(scan_docs_page(self.free_tier.daily_limit), cache_seconds=300)
            else:
                from .product_pages import free_scan_page
                self._send_html(free_scan_page())
        elif path == "/sample-audit":
            from .product_pages import sample_audit_page
            self._send_html(sample_audit_page())
        elif path == "/eu-ai-act-evidence":
            from .eu_ai_act_page import EU_HTML
            pay_to = self.x402_pay_to or "USDC address on request (email maxim.pkk@gmail.com)"
            self._send_html(EU_HTML.replace("__PAY_TO__", pay_to))
        elif path == "/mcp-security-pass":
            from .mcp_pages import mcp_pass_page
            pay_to = self.x402_pay_to or "USDC address on request (email maxim.pkk@gmail.com)"
            self._send_html(mcp_pass_page(pay_to))
        elif path.startswith("/mcp/"):
            from .mcp_pages import SEO_PAGES, seo_page
            slug = path[len("/mcp/"):]
            if slug in SEO_PAGES:
                self._send_html(seo_page(slug))
            else:
                self._send_json(404, {"error": "unknown page"})
        elif path == "/eu-ai-act-evidence/sample.pdf":
            pdf = Path(__file__).with_name("eu_ai_act_sample.pdf")
            if not pdf.is_file():
                self._send_json(404, {"error": "sample is being generated"})
                return
            self._send(200, pdf.read_bytes(), "application/pdf")
        elif path == "/auth/oidc/status":
            from . import oidc
            self._send_json(200, oidc.status())
        elif path == "/auth/oidc/start":
            from . import oidc
            try:
                target = oidc.start_url()
            except oidc.OIDCError as exc:
                self._send_json(exc.status, {"error": exc.message})
                return
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        elif path == "/auth/oidc/callback":
            from urllib.parse import parse_qs
            from . import oidc
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            code = (qs.get("code") or [""])[0]
            state = (qs.get("state") or [""])[0]
            try:
                data = oidc.callback(code, state)
            except oidc.OIDCError as exc:
                self._send_json(exc.status, {"error": exc.message})
                return
            session = oidc.issue_session(
                {"email": data.get("email"), "sub": data.get("subject"),
                 "iss": data.get("issuer")},
                data.get("entitlement") or {},
            )
            body = json.dumps({"email": data.get("email"),
                               "issuer": data.get("issuer"),
                               "entitlement": data.get("entitlement"),
                               "session": "issued"}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie",
                             f"{oidc.SESSION_COOKIE}={session}; HttpOnly; Secure; "
                             f"SameSite=Lax; Path=/; Max-Age={oidc.SESSION_TTL}")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/auth/oidc/session":
            from . import oidc
            raw = self.headers.get("Cookie", "")
            token = ""
            for part in raw.split(";"):
                name, _, value = part.strip().partition("=")
                if name == oidc.SESSION_COOKIE:
                    token = value
                    break
            data = oidc.verify_session(token)
            if not data:
                self._send_json(200, {"authenticated": False})
                return
            self._send_json(200, {"authenticated": True, "email": data.get("email"),
                                  "expires_at": data.get("exp"),
                                  "entitlement": data.get("entitlement")})
        elif path == "/verify-offline":
            page_path = Path(__file__).with_name("web") / "offline.html"
            if page_path.exists():
                self._send_html(page_path.read_text(encoding="utf-8"))
            else:
                self._send_json(404, {"error": "offline page is not built"})
        elif path == "/docs/scan/sample.csv":
            from .free_scan import SAMPLE_CSV
            self._send(200, SAMPLE_CSV.encode("utf-8"), "text/csv; charset=utf-8")
        elif path == "/refund":
            from .refund_page import REFUND_HTML
            self._send_html(REFUND_HTML, cache_seconds=300)
        elif path == "/privacy":
            self._send_html(_PRIVACY_HTML)
        elif path == "/catalogs":
            from .catalogs import CATALOGS_HTML
            self._send_html(CATALOGS_HTML)
        elif path == "/plans":
            self._send_html(_PLANS_HTML.replace("__FREE_LIMIT__", str(self.free_tier.daily_limit)),
                            cache_seconds=300)
        elif path == "/.well-known/mcp/server-card.json":
            # Статическая карточка сервера: каталоги (Smithery и другие)
            # берут из неё список инструментов, если скан живого /mcp не
            # прошёл. Собирается из тех же описаний, что отдаёт /mcp.
            from .server_card import SERVER_CARD
            self._send(200, SERVER_CARD.encode("utf-8"), "application/json")
        elif path == "/review":
            self._send_html(_REVIEW_HTML)
        elif path == "/start":
            self._send_html(_START_HTML)
        elif path == "/demo":
            self._send_html(DEMO.replace("__FREE_LIMIT__",
                                         str(self.free_tier.daily_limit)))
        elif path == "/metrics":
            snapshot = METRICS.snapshot()
            snapshot["feedback"] = self._feedback_counts()
            self._send_json(200, snapshot)
        elif path == "/.well-known/glama.json":
            card = _glama_claim()
            if card:
                self._send_json(200, card)
            else:
                self._send_json(404, {"error": "claim token not configured"})
        elif path == "/.well-known/mcp/server-card.json":
            self._send_json(200, _server_card())
        elif path == "/hi":
            METRICS.view(channel_of(self.path, self.headers.get("Referer")),
                         agent=self.headers.get("User-Agent"), page=path)
            METRICS.save()
            page = _with_schema(landing_hi()).replace(
                "__FREE_LIMIT__", str(self.free_tier.daily_limit))
            self._send_html(page)
        elif path == "/feedback.js":
            self._send(200, _FEEDBACK_JS.encode("utf-8"),
                       "application/javascript; charset=utf-8")
        elif path == f"/{_INDEXNOW_KEY}.txt":
            # Доказательство владения хостом для IndexNow (Bing, Яндекс).
            self._send(200, _INDEXNOW_KEY.encode("utf-8"),
                       "text/plain; charset=utf-8")
        elif path in ("/.well-known/oauth-protected-resource",
                      "/.well-known/oauth-protected-resource/mcp"):
            # RFC 9728. Клиенты MCP спрашивают этот файл перед подключением
            # (88 запросов за неделю в логах). Отсутствие файла заставляет
            # клиента гадать про токен — отвечаем честно: токен не нужен.
            self._send_json(200, self._oauth_resource_metadata())
        elif path in ("/.well-known/oauth-authorization-server",
                      "/.well-known/oauth-authorization-server/mcp"):
            # Мы не authorization server: OAuth не требуется, оплата по x402.
            self._send_json(404, {
                "error": "not an authorization server",
                "note": f"attest needs no OAuth token: {self.free_tier.daily_limit} free checks per day, "
                        "then $0.005 per call over x402 (USDC, Base)",
                "payment": f"{self._base_url()}/.well-known/x402",
            })
        elif path == "/favicon.ico":
            self._send_file("favicon.ico", "image/x-icon")
        elif path == "/og.png":

            # Картинка для превью ссылок (Open Graph). Без неё шаринг в соцсетях
            # и каталогах даёт пустую карточку — проверено 20.10.2026.
            png = Path(__file__).resolve().parent.parent / "og.png"
            if png.is_file():
                self._send(200, png.read_bytes(), "image/png")
            else:
                self._send_json(404, {"error": "og.png not found"})
        elif path == "/conformance/receipt-vectors.json":

            # CC0-векторы приёмки: на них ссылаются письма и Calends. Держим 200, а не 404.
            vec = Path(__file__).resolve().parent.parent / "conformance" / "receipt-vectors.json"
            if vec.is_file():
                self._send(200, vec.read_bytes(), "application/json; charset=utf-8")
            else:
                self._send_json(404, {"error": "vectors not found"})
        elif path == "/benchmark":
            from attest.benchmark_page import benchmark_page  # noqa: PLC0415
            # Через _send_html, чтобы получить один canonical: страница в карте сайта.
            self._send_html(benchmark_page(), cache_seconds=300)
        elif path == "/benchmark.json":

            # Сырые данные для цитирования: имена серверов вырезаны, поля — только числа.
            from attest.benchmark_page import DATA  # noqa: PLC0415
            try:
                raw = json.loads(DATA.read_text(encoding="utf-8"))
                self._send_json(200, {
                    "summary": raw["summary"],
                    "collected": raw.get("collected", ""),
                    "servers": [{k: v for k, v in row.items() if k != "host"} for row in raw["servers"]],
                    "license": "CC0 — cite freely, no attribution required",
                })
            except Exception:  # noqa: BLE001
                self._send_json(404, {"error": "benchmark not collected yet"})
        elif path == "/agent-audit/sample.pdf":

            # Пример настоящего отчёта (2 страницы, имена скрыты). Без него страница
            # обещает отчёт, но не показывает, как он выглядит.
            pdf = Path(__file__).resolve().parent.parent / "data" / "reports" / "sample-agent-audit.pdf"
            if pdf.is_file():
                self._send(200, pdf.read_bytes(), "application/pdf")
            else:
                self._send_json(404, {"error": "sample not found"})
        elif path == "/agent-audit/sample.pdf.sig.json":

            # Подпись к тому же PDF: покупатель проверяет, что файл не меняли,
            # не спрашивая нас. Формат описан в attest/sign_report.py.
            sig = Path(__file__).resolve().parent.parent / "data" / "reports" / "sample-agent-audit.sig.json"
            if sig.is_file():
                self._send(200, sig.read_bytes(), "application/json; charset=utf-8")
            else:
                self._send_json(404, {"error": "signature not found"})
        elif path == "/robots.txt":
            self._send(200, _robots().encode("utf-8"),
                          "text/plain; charset=utf-8")
        elif path == "/sitemap.xml":
            self._send(200, _sitemap().encode("utf-8"),
                          "application/xml; charset=utf-8")
        elif path == "/subscribe":
            return self._handle_subscribe(describe_only=True)
        elif path == "/verify":
            # Раньше здесь был 404 на GET, и это выглядело как поломка.
            # На деле /verify принимает только POST, а открыть его в
            # браузере — значит отправить GET. Страница-заглушка объясняет
            # это и даёт ссылку на живой пример, вместо того чтобы
            # заставлять догадываться.
            self._send_html(_VERIFY_GET_HTML)
        elif path == "/pricing":
            self._send_json(200, {
                "free_limit": self.free_tier.daily_limit,
                "pricing": self._dict_pricing(),
                "x402": {
                    "enabled": bool(self.x402_pay_to),
                    "pay_to": self.x402_pay_to,
                    "price_atoms": self.x402_price_atoms,
                    "network": "eip155:8453",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "note": None if self.x402_pay_to else "wallet is not configured (ATTEST_PAY_TO is empty)",
                },
            })
        elif path in ("/.well-known/x402", "/.well-known/x402.json"):
            self._send_json(200, self._x402_discovery_doc())
        elif path == "/.well-known/agent-card.json":
            self._send_json(200, agent_card(
                name=BAZAAR_SERVICE_NAME,
                description=VERIFY_DESCRIPTION,
                base_url=self._base_url(),
                services=self._catalog_services(),
                version=__version__,
            ))
        elif path == "/.well-known/attest-report-key.json":

            # 02.12.2026: обещание «signed, verifiable report hash» на /agent-audit
            # выполнимо только если ключ для сверки лежит публично и не меняется.
            from attest import signing  # noqa: PLC0415
            self._send_json(200, {
                "algorithm": "ed25519",
                "key": signing.public_key_b64(),
                "fingerprint": signing.key_fingerprint(),
                "usage": "sign sha256 of an audit report; verify with the same public key",
                "verify": "python3 -m attest.sign_report --verify report.pdf report.sig.json",
            })
        elif path == "/log/head":
            log, key = self._transparency()
            head = log.head(key)
            self._send_json(200, {"size": head.size, "root": head.root,
                                  "timestamp": head.timestamp, "signature": head.signature,
                                  "public_key": _tlog_public_key(key),
                                  "damaged_tail": log.damaged_tail})
        elif path.startswith("/log/proof/"):
            log, key = self._transparency()
            try:
                index = int(path.rsplit("/", 1)[-1])
                proof = log.inclusion(index)
            except (ValueError, IndexError):
                self._send_json(404, {"error": "no such leaf", "path": path})
                return
            proof["head"] = log.head(key).__dict__
            self._send_json(200, proof)
        elif path.startswith("/log/consistency/"):
            log, key = self._transparency()
            try:
                old_size = int(path.rsplit("/", 1)[-1])
                proof = log.consistency(old_size)
            except (ValueError, IndexError):
                self._send_json(400, {"error": "old_size must be within the tree"})
                return
            proof["head"] = log.head(key).__dict__
            self._send_json(200, proof)
        elif path.rstrip("/").endswith("/data-rescue/demo"):
            self._serve_file(DATA_RESCUE_DEMO_DEFAULT, "DATA_RESCUE_DEMO")
        elif path.rstrip("/") in ("/offer", "/oferta", "/terms"):
            from .offer_page import page as offer_html
            body = offer_html().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=60")
            self.end_headers()
            self.wfile.write(body)
        elif path.rstrip("/") == "/contact":
            # 30.11.2026: любой настоящий адрес Cloudflare заменяет на «[email protected]», и на витрине
            # кнопка «Join waitlist» вела в мёртвую ссылку. Пишем адрес словами — его маскировка не трогает.
            body = ("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
                    "<title>Contact — attest</title><body style=\"font:16px/1.6 system-ui;max-width:640px;"
                    "margin:40px auto;padding:0 20px\"><h1>Contact</h1>"
                    "<p>Write to <b>maxim.pkk [at] gmail.com</b> — replace <code>[at]</code> with <code>@</code>. "
                    "That spelling is deliberate: any real address on this page gets rewritten by our CDN.</p>"
                    "<p>For the free spend scan, the form is faster: <a href=\"/free-scan?ref=contact\">/free-scan</a>.</p>"
                    "<p>Refunds: <a href=\"/refund?ref=contact\">/refund</a> · prices: "
                    "<a href=\"/store?ref=contact\">/store</a></p></body></html>")
            self._send_html(body, cache_seconds=300)
        elif path.rstrip("/").endswith("/data-rescue/status"):
            self._serve_data_rescue_status()
        elif "/data-rescue/samples/" in path.rstrip("/"):
            self._serve_data_rescue_sample(path.rstrip("/").rsplit("/", 1)[-1])
        elif path.lstrip("/") in MANIFEST_FILES:
            self._serve_manifest(path.lstrip("/"))
        else:
            not_found = self._err_body("NOT_FOUND", "no such path",
                                       hint="проверьте адрес; список путей — /docs/api")
            not_found["path"] = path
            self._send_json(404, not_found)

    def _dict_pricing(self) -> dict[str, Any]:
        """Тарифы с настоящим лимитом: объявлять 20 при реальных 3 — враньё."""
        data = json.loads(json.dumps(self.pricing))
        data["free"]["limit_per_day"] = self.free_tier.daily_limit
        # Индийская цена в JSON была пропущена: страница /plans называет $49,
        # а /pricing (его читают агенты) — молчал. Тариф без цены в машинном
        # прайсе — это не «бесплатно», а «неизвестно».
        data["india_ppp"] = {
            "price": f"{self.ppp_price_usd:g}",
            "currency": "USDC",
            "network": self.x402_network,
            "what": "same 30 days, purchasing-power price",
            "plan": "unlimited-30d",
        }
        return data

    def do_HEAD(self) -> None:  # noqa: N802
        """HEAD для health-check площадок.

        Каталоги (BusinessMCP и подобные) проверяют доступность HEAD-запросом.
        Без этого метода BaseHTTPRequestHandler отвечает 501, и живой сервис
        выглядит мёртвым — 26.10.2026 так приостановили листинг attest.
        Тело для HEAD не отправляется по протоколу.
        """
        path = route_path(self.path)
        if path in ("/", "/health", "/mcp", "/pricing", "/demo", "/article", "/stats"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json" if path in ("/health", "/mcp", "/stats")
                             else "text/html; charset=utf-8")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        path = route_path(self.path)
        if path == "/api/receipt/issue":
            return self._handle_receipt_issue()
        if path == "/api/receipt/verify":
            return self._handle_receipt_verify()
        if path == "/api/proof-of-place/build":
            return self._handle_pop_build()
        if path == "/api/proof-of-place/order":
            return self._handle_pack_order(product="proof_of_place",
                                           tiers=PACK_TIERS["proof_of_place"])
        if path == "/api/trust-desk/order":
            return self._handle_pack_order(product="trust_desk", tiers=PACK_TIERS["trust_desk"])
        if path == "/api/eu-ai-act/order":
            return self._handle_pack_order(product="eu_ai_act", tiers=PACK_TIERS["eu_ai_act"])
        if path == "/api/mcp-security/order":
            return self._handle_pack_order(product="mcp_security", tiers=PACK_TIERS["mcp_security"])
        if path == "/api/audit-intent":
            # Маячок с кнопки «аудит $199»: тела нет, ответ 204 — страницу не ждём.
            METRICS.audit_intent()
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        if path == "/api/free-scan":
            return self._handle_free_scan()
        if path == "/api/scan":
            return self._handle_scan()
        if path == "/deny":
            from .apikeys import consume as consume_key
            raw_key = (self.headers.get("X-API-Key")
                       or (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip())
            key_record = consume_key(raw_key) if raw_key else None
            if raw_key and not key_record:
                return self._send_json(401, {
                    "error": "invalid or expired API key",
                    "buy": f"{self._base_url()}/pay",
                })
            if not key_record:
                client = "deny:" + self.client_id()
                if self.free_tier.used(client) >= self.free_tier.daily_limit:
                    return self._send_json(402, {
                        "error": f"free limit reached: {self.free_tier.daily_limit} records per day",
                        "buy": f"{self._base_url()}/pay",
                        "note": "paid keys have no daily limit",
                    })
            payload = self._read_json()
            if payload is None:
                return
            from .deny import append, make_event, verify_record
            try:
                event = make_event(
                    reason=str(payload.get("reason") or ""),
                    policy_id=str(payload.get("policy_id") or ""),
                    task_id=str(payload.get("task_id") or ""),
                    artifact_hash=str(payload.get("artifact_hash") or ""),
                    actor=str(payload.get("actor") or ""),
                    meta=payload.get("meta") if isinstance(payload.get("meta"), dict) else {},
                )
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            record = append(event)
            if not key_record:
                self.free_tier.spend("deny:" + self.client_id())
            ok, why = verify_record(record, record.get("prev", ""))
            self._send_json(201, {"record": record, "verified": ok, "reason": why})
            return
        if path == "/log/register":
            payload = self._read_json()
            if payload is None:
                return
            statement = payload.get("statement")
            if not isinstance(statement, str) or not statement.strip():
                self._send_json(400, {"error": "statement must be a non-empty string"})
                return
            log, key = self._transparency()
            index = log.append(statement.encode())
            head = log.head(key)
            self._send_json(200, {
                "index": index,
                "leaf": log.leaves[index].hex(),
                "proof": [h.hex() for h in _tlog.inclusion_proof(log.leaves, index)],
                "head": head.__dict__,
                "public_key": _tlog_public_key(key),
                "note": "inclusion proves membership in this tree; non-equivocation needs a monitor",
            })
            return
        if path == "/start":
            payload = self._read_json()
            if payload is None:
                return
            email = str(payload.get("email") or "").strip()[:200]
            note = str(payload.get("note") or "").strip()[:400]
            # Почта не обязательна. Агент, который упёрся в лимит, почты не
            # имеет: требование превращало лид-магнит в тупик именно для тех,
            # кого мы хотели удержать. С почтой — 100 проверок и письмо с
            # ключом; без почты — 20 проверок, ключ сразу в ответе.
            if email and not EMAIL_RE.fullmatch(email):
                self._send_json(400, self._err_body("EMAIL_REQUIRED", "a valid email is required",
                                                   "поле email обязательно: на него уходит результат"))
                return
            # Ключ выдаём сразу, а не «в течение дня»: заявка без ключа —
            # это человек, который ушёл ждать письмо, которого никто не
            # отправит. Токен пишется в заявку, поэтому даже при сбое SMTP
            # его можно отправить руками, не выдавая второй.
            subject = email or f"anon-{self.client_id()}"
            max_calls = 100 if email else 20
            grant = issue_entitlement(subject, days=30, max_calls=max_calls)
            record = {"ts": int(time.time()), "email": email, "note": note,
                      "token": grant["token"], "valid_until": grant["valid_until"],
                      "max_calls": max_calls}
            try:
                self.leads_path.parent.mkdir(parents=True, exist_ok=True)
                with self.leads_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            except OSError as exc:
                # 26.11.2026: текст исключения уходил клиенту и мог содержать пути и права.
                log.exception("не удалось сохранить заявку")
                self._send_json(500, self._err_body(
                    "STORAGE_FAILED", "could not store the request",
                    hint="повторите через минуту; если повторяется — напишите на почту из подвала",
                    retryable=True))
                return
            METRICS.lead()
            if email:
                send_error = _send_key_email(email, grant["token"], grant["valid_until"])
                if send_error:
                    print(f"attest: ключ выдан, письмо не ушло ({email}): {send_error}")
                    message = ("Request received and the key is issued. Email delivery "
                               "failed on our side — we will send it by hand today.")
                else:
                    message = f"Key sent to {email}. Check the inbox (and spam)."
            else:
                message = ("Key issued — no email, so it is shorter: 20 checks. "
                           "Send us an email and we will send a 100-check key too.")
            body = {"ok": True, "message": message}
            if not email:
                # Без почты письмо не отправить — отдаём ключ сразу.
                body["key"] = grant["token"]
                body["max_calls"] = max_calls
                body["header"] = ENT_HEADER
            self._send_json(200, body)
            return
        if path == "/pay/claim":
            return self._handle_onchain_claim()
        if path == "/pay/enot":
            return self._handle_enot_create()
        if path == "/pay/enot/notify":
            return self._handle_enot_notify()
        if path == "/feedback":
            payload = self._read_json()
            if payload is None:
                return
            verdict = str(payload.get("verdict") or "")
            if verdict not in ("up", "down"):
                self._send_json(400, {"error": "verdict must be 'up' or 'down'"})
                return
            comment = str(payload.get("comment") or "").strip()[:500]
            page = str(payload.get("page") or "")[:120]
            self._feedback_append(verdict, comment, page)
            self._send_json(200, {"ok": True})
            return
        if path == "/mcp":
            self._handle_mcp()
            return
        if path == "/subscribe":
            return self._handle_subscribe()
        if path != "/verify":
            not_found = self._err_body("NOT_FOUND", "no such path",
                                       hint="проверьте адрес; список путей — /docs/api")
            not_found["path"] = path
            self._send_json(404, not_found)
            return
        client = self.client_id()
        try:
            payload = self._read_json()
        except ValueError as exc:
            self._send_json(400, self._err_body("INVALID_JSON", f"bad request: {exc}",
                                                hint="тело должно быть JSON-объектом"))
            return
        if payload is None:
            return
        if "artifact" not in payload:
            # 28.11.2026: тело было плоским {"error": "..."}, хотя /docs/api обещает
            # code/message-хинт/retryable — клиент не мог отличить «исправь запрос» от «повтори».
            self._send_json(400, self._err_body("ARTIFACT_REQUIRED", "field \"artifact\" is required",
                                                hint="передайте artifact: объект, массив или строку"))
            return
        source = payload.get("source")
        source = source if isinstance(source, str) and source.strip() else "unknown"

        # v2 спецификация называет заголовок PAYMENT-SIGNATURE, v1 — X-PAYMENT.
        # Берём оба: клиент может прийти по любой из версий.
        # Предоплаченный доступ проверяется ДО списания бесплатного
        # счётчика: у подписчика лимита нет вовсе, а не «есть, но не
        # тратится».
        # Вызов от маркетплейса: покупатель уже платит api.market, и их
        # шлюз шлёт запрос с секретным заголовком. Наш бесплатный лимит и
        # x402 здесь не применяются — иначе покупатель, заплативший
        # платформе, упирается в наш 402 (их ревью поймало это 19.10).
        if self._gateway_call():
            METRICS.check(channel_of(self.path, self.headers.get("Referer")),
                          paid=False, client=self.client_id(),
                          agent=self.headers.get("User-Agent"))
            return self._handle_entitled(
                payload, source,
                "api.market gateway — billed by the marketplace")

        ent_token = self.headers.get(ENT_HEADER)
        ent_ok, ent_why = self._entitlement_access(ent_token)
        if ent_ok:
            return self._handle_entitled(payload, source, ent_why)
        # Токен предъявлен и не прошёл. Молча списать проверку по
        # бесплатному тарифу здесь хуже: покупатель решит, что оплатил,
        # и будет искать ошибку там, где её нет. Особенно это касается
        # пакета раннего доступа: исчерпанный пакет должен сказать
        # «исчерпан», а не тихо продолжить по 20 бесплатных в сутки.
        if ent_token:
            print(f"attest: entitlement отвергнут: {ent_why}")
            self._send_json(402, {
                "error": ent_why,
                "entitlement": {"accepted": False, "reason": ent_why},
                "hint": ("Buy 30 days of access: https://attest.rta.lat/subscribe"
                         if "exhausted" not in ent_why else
                         "Your early-access package is used up. Extend it: "
                         "https://attest.rta.lat/subscribe"),
            })
            return

        # Прямой вызов без секрета маркетплейса и без оплаченного ключа.
        # Проверяется после подписки: у подписчика доступ уже оплачен.
        paid_key = self._paid_key_call()
        if self.require_market_secret and not paid_key:
            self._refuse_direct_call()
            return
        # Оплаченный ключ — как подписка: суточного лимита у него нет,
        # иначе предъявленный ключ упирался бы в те же 5 проверок.
        if paid_key:
            body = self._verify_result(payload, source, paid=None)
            body["paid"] = True
            body["free_remaining"] = -1
            self._send_json(200, body)
            return

        payment_header = self.headers.get("PAYMENT-SIGNATURE") or self.headers.get("X-PAYMENT")
        try:
            self.free_tier.spend(client)
            METRICS.check(channel_of(self.path, self.headers.get("Referer")),
                          paid=False, client=self.client_id(),
                          agent=self.headers.get("User-Agent"))
        except FreeTierExhausted as exc:
            if not payment_header:
                METRICS.paywall_hit()
                token = self._challenge_header()
                self._send_json(
                    402,
                    self._exhausted_body(exc, client),
                    extra_headers={"Payment-Required": token} if token else None,
                )
                return
            try:
                METRICS.pay_attempt()
                payment = self._verify_payment(payment_header)
                _channel = channel_of(self.path, self.headers.get("Referer"))
                METRICS.payment(_channel,
                                int(getattr(payment, "amount_atoms", 0) or 0),
                                payer=getattr(payment, "payer", None))
                # 26.11.2026: оплаченная проверка не попадала в `checks` вовсе — на проде было
                # successful_paid_actions=1 при checks_paid=0, то есть «оплата есть, проверки нет».
                # платёж уже посчитан в METRICS.payment выше — второй раз не увеличиваем paid
                METRICS.check(_channel, paid=True, client=self.client_id(),
                              agent=self.headers.get("User-Agent"), count_paid=False)
            except PaymentError as exc:
                # 26.11.2026: молчаливый отказ кассы выглядит как «нет продаж». Тревога отдельно.
                try:
                    from .alerts import alert_payment_failure
                    alert_payment_failure(str(exc.reason))
                except Exception:  # noqa: BLE001 — алерт не должен мешать ответу клиенту
                    pass
                self._send_json(exc.status, {"error": exc.reason, "paid": False})
                return
            # 26.11.2026: деньги уже приняты. Если выдача падает, клиент обязан получить
            # 500 с `paid: true` и данными платежа (доказательство оплаты), а не обрыв соединения.
            try:
                body = self._verify_result(payload, source, paid=payment)
            except Exception as exc:  # noqa: BLE001 — платёж принят, выдачу можно повторить
                import logging as _logging
                _logging.getLogger("attest.service").exception("оплата принята, выдача упала")
                failure = self._err_body(
                    "DELIVERY_FAILED", "payment accepted, the check failed",
                    hint="повторите с тем же заголовком оплаты: платёж уже учтён, "
                         "второй раз деньги не спишутся",
                    retryable=True)
                failure["paid"] = True
                failure["payment"] = {
                    "payer": getattr(payment, "payer", None),
                    "amount_atoms": getattr(payment, "amount_atoms", 0),
                    "nonce": getattr(payment, "nonce", None),
                }
                self._send_json(500, failure)
                return
            self._send_json(200, body)
            return

        body = self._verify_result(payload, source, paid=None)
        self._send_json(200, body)

    def _entitlement_access(self, token: str | None) -> tuple[bool, str]:
        """Проверить подписку и списать один вызов из её пакета.

        У обычной подписки (max_calls отсутствует) лимита нет. У пакета
        раннего доступа — 100 проверок: расход считается по subject, и
        когда пакет исчерпан, клиент получает честный отказ, а не
        молчаливый возврат к бесплатному тарифу.
        """
        ent, why = redeem_entitlement(token, trusted_key=public_key_b64())
        if ent is None:
            return False, why
        if ent.max_calls is not None:
            used = self.ent_usage.get(ent.subject, 0)
            if used >= ent.max_calls:
                return False, (f"package exhausted: {used}/{ent.max_calls} "
                               f"checks used")
            self.ent_usage[ent.subject] = used + 1
        return True, why

    def _mcp_charge(self) -> bool:
        """Списать квоту или принять оплату. True — можно работать.

        Три пути по порядку: подписка (entitlement) → оплата за вызов (x402) →
        бесплатная квота. Раньше MCP знал только бесплатную квоту: подписчик
        через MCP получал 402, и оплатить его было нечем (принимался только
        X-PAYMENT на HTTP). На практике это давало 27 отказов в сутки от
        живых клиентов, дошедших до платного действия (21.10.2026).
        """
        client = self.client_id()
        channel = channel_of(self.path, self.headers.get("Referer"))

        if self._gateway_call():
            METRICS.check(channel, paid=False, client=self.client_id(),
                          agent=self.headers.get("User-Agent"))
            return True

        ent_token = self.headers.get(ENT_HEADER)
        ent_ok, ent_why = self._entitlement_access(ent_token)
        if ent_ok:
            METRICS.check(channel, paid=False, client=self.client_id())
            return True
        if ent_token:
            print(f"attest: entitlement отвергнут: {ent_why}")
            self._send_json(402, {
                "error": ent_why,
                "entitlement": {"accepted": False, "reason": ent_why},
                "hint": "Buy 30 days of access: https://attest.rta.lat/subscribe",
            })
            return False

        paid_key = self._paid_key_call()
        if self.require_market_secret and not paid_key:
            self._refuse_direct_call()
            return False
        if paid_key:
            METRICS.check(channel, paid=False, client=self.client_id())
            return True

        payment_header = (self.headers.get("PAYMENT-SIGNATURE")
                          or self.headers.get("X-PAYMENT"))
        if payment_header:
            try:
                METRICS.pay_attempt()
                payment = self._verify_payment(payment_header)
            except PaymentError as exc:
                self._send_json(exc.status, {"error": exc.reason, "paid": False})
                return False
            METRICS.payment(channel, int(payment.amount_atoms or 0),
                            payer=payment.payer)
            return True

        try:
            self.free_tier.spend(client)
        except FreeTierExhausted as exc:
            METRICS.paywall_hit()
            token = self._challenge_header(resource=f"{self._base_url()}/mcp")
            body = self._exhausted_body(exc, client)
            # Клиент по MCP должен знать, какой ресурс оплачивать и каким
            # заголовком: без этого 402 нечем оплатить.
            body["resource"] = f"{self._base_url()}/mcp"
            body["accepts"] = ["PAYMENT-SIGNATURE", "X-PAYMENT"]
            self._send_json(402, body,
                            extra_headers=({"Payment-Required": token}
                                            if token else None))
            return False
        METRICS.check(channel, paid=False, client=self.client_id())
        return True

    def _handle_mcp(self) -> None:
        """MCP-эндпоинт: тот же бесплатный тариф и те же правила проверки."""
        from . import mcp as mcp_module

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json(400, self._err_body("BAD_LENGTH", "Content-Length is not a number",
                                                   "отправьте запрос с числовым Content-Length или без него"))
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(400, {"error": f"body must be 1..{MAX_BODY_BYTES} bytes"})
            return
        raw = self.rfile.read(length)
        # Обнаружение не тарифицируется. initialize и tools/list —
        # рукопожатие и перечисление: каталог обязан иметь право
        # убедиться, что сервер жив, не платя квоты. Раньше квота
        # списывалась ДО разбора запроса, и при исчерпании каталог
        # получал 402 и помечал сервер нерабочим.
        #
        # Платной остаётся работа: tools/call. Не разобрали — работа.
        if not _is_free_method(raw):
            if not self._mcp_charge():
                return

        def verify(artifact, schema, source):
            return attest(artifact, schema, source=source)

        # 2026-07-28: версия приходит заголовком, сессии нет. Заголовок
        # передаём в разбор и возвращаем тем же значением: клиент должен
        # видеть, с какой версией он говорил.
        requested_version = self.headers.get("MCP-Protocol-Version")
        answer = mcp_module.respond(raw, verify, protocol_version=requested_version)
        if answer is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        status, body = answer
        self._send(status, body, "application/json; charset=utf-8",
                   extra_headers={"MCP-Protocol-Version": requested_version or mcp_module.PROTOCOL_VERSION})

    def _feedback_append(self, verdict: str, comment: str, page: str) -> None:
        """Записать отзыв. IP не храним — только короткий хеш (антиспам)."""
        path = self.feedback_path
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {"ts": int(time.time()), "verdict": verdict, "comment": comment,
                  "page": page,
                  "client": hashlib.sha256(self.client_id().encode()).hexdigest()[:16]}
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _feedback_counts(self) -> dict[str, int]:
        counts = {"up": 0, "down": 0, "comments": 0}
        path = self.feedback_path
        if not path.is_file():
            return counts
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                v = rec.get("verdict")
                if v in ("up", "down"):
                    counts[v] += 1
                if rec.get("comment"):
                    counts["comments"] += 1
        except Exception:  # noqa: BLE001 — битая строка не должна ронять метрики
            pass
        return counts

    def _gateway_call(self) -> bool:
        """Вызов от маркетплейса? Сравнение постоянного времени.

        Проверяем только если секрет задан: без ATTEST_API_MARKET_SECRET
        заголовок не значит ничего — иначе забытая переменная открыла
        бы платный путь кому угодно, кто угадает имя заголовка.

        Секрет принимается в трёх видах, потому что панель маркетплейса
        умеет и «свой заголовок», и «Bearer»: X-API-Market-Secret,
        X-API-Market-Key (прежнее имя) и `Authorization: Bearer <секрет>`.
        """
        key = self.gateway_key
        if not key:
            return False
        supplied = (self.headers.get(GATEWAY_HEADER)
                    or self.headers.get(GATEWAY_HEADER_LEGACY) or "")
        if not supplied:
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                supplied = auth[len("Bearer "):].strip()
        return hmac.compare_digest(supplied, key)

    def _paid_key_call(self) -> bool:
        """Действующий оплаченный ключ в X-API-Key или Authorization: Bearer."""
        from . import apikeys

        raw = self.headers.get("X-API-Key") or ""
        if not raw:
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                raw = auth[len("Bearer "):].strip()
        return bool(raw and apikeys.verify(raw))

    def _refuse_direct_call(self) -> None:
        """401 для прямого вызова, когда включён ATTEST_REQUIRE_MARKET_SECRET.

        Оплаченные ключи и секрет маркетплейса проходят: закрывается только
        анонимный путь.
        """
        self._send_json(401, {
            "error": "this endpoint is served through api.market",
            "hint": ("Call it through the marketplace, or send a paid API key "
                     "in X-API-Key. Free per-call access is closed."),
            "buy": f"{self._base_url()}/pay",
        })

    def _handle_entitled(self, payload: dict, source: str,
                         detail: str = "") -> None:
        """Путь подписчика: лимита нет, ответ помечен действительным доступом."""
        schema = payload.get("schema")
        generation = payload.get("generation")
        result = attest(
            payload["artifact"],
            schema,
            source=source[:200],
            generation=generation if isinstance(generation, dict) else None,
            payload_mandate=payload.get("mandate"),
            payload_action=payload.get("action"),
            require_json=True,
        )
        body = result.as_dict()
        body["free_remaining"] = -1          # -1 = лимита нет
        body["paid"] = True
        body["entitlement"] = {"valid": True, "detail": detail}
        self._send_json(200, body)

    @staticmethod
    def _plan_is_ppp(path: str) -> bool:
        """Выбран ли тариф по паритету покупательной способности (?plan=ppp)."""
        query = urlparse(path).query or ""
        params = dict(pair.split("=", 1) for pair in query.split("&") if "=" in pair)
        return params.get("plan") == "ppp"

    def _subscription_price_usd(self) -> float:
        """Цена 30-дневного доступа: обычная или PPP (?plan=ppp).

        PPP-цена не публикуется в общем прайсе: она для покупателей с низкой
        покупательной способностью (Индия) и передаётся ссылкой. Иначе
        западный покупатель просто выберет $4 вместо $9.
        """
        if self._plan_is_ppp(self.path):
            return max(0.0, float(self.ppp_price_usd))
        return float(entitlement.PRICE_USD)

    # ── Оплата картой через ENOT ────────────────────────────────────────────
    # Клиент платит картой или СБП, деньги приходят нам в USDT. Наш код —
    # счёт и проверка уведомления; эквайринг и конвертация на стороне ENOT.
    # Контракт API и границы доверия — в attest/enot.py.

    def _onchain_orders_path(self) -> Path:
        return self.leads_path.with_name("onchain_orders.jsonl")

    def _pay_page(self) -> str:
        """Страница прямой оплаты: адрес, цена и поле для хеша транзакции."""
        pay_to = self.x402_pay_to or ""
        price = self._subscription_price_usd()
        ppp = self._plan_is_ppp(self.path)
        note = ("India price (purchasing power)" if ppp else "Standard price")
        return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Pay for attest with USDC</title>
<style>body{{font:16px/1.55 system-ui,sans-serif;max-width:720px;margin:40px auto;padding:0 18px;color:#111}}
code{{background:#f2f2f2;padding:2px 6px;border-radius:5px}}input{{width:100%;padding:10px;font:15px ui-monospace,monospace;border:1px solid #ccc;border-radius:8px}}
button{{margin-top:10px;padding:10px 16px;border-radius:8px;border:1px solid #111;background:#111;color:#fff;font:inherit;cursor:pointer}}
#out{{margin-top:16px;padding:12px;border-radius:8px;background:#f7f7f7;white-space:pre-wrap;font:14px ui-monospace,monospace}}</style>
<h1>Pay from {TRIAL_MIN_USD:g} USDC — get an API key</h1>
<p>{note}. Send USDC on <b>Base</b> to this address, then paste the transaction hash below.
No account, no card, no signup. Buying from India? <a href="/pay?plan=ppp">This page at the
purchasing-power price</a>.</p>
<p><code>{pay_to}</code></p>
<p>Any wallet works: MetaMask, Rabby, Coinbase Wallet, an exchange withdrawal to Base.
Send the full price ({price:g} USDC) for 30 days, or any amount from {TRIAL_MIN_USD:g} USDC for a
trial key (100 records / 7 days). The plan is chosen by the amount actually received.</p>
<input id=tx placeholder="0x… transaction hash">
<button id=go>Check payment</button>
<div id=out>Nothing checked yet.</div>
<script>
document.getElementById('go').onclick = async () => {{
  const out = document.getElementById('out');
  out.textContent = 'Checking the transaction on Base…';
  const r = await fetch('/pay/claim', {{method:'POST', headers:{{'Content-Type':'application/json'}},
    body: JSON.stringify({{tx: document.getElementById('tx').value.trim()}})}});
  const j = await r.json();
  out.textContent = j.api_key
    ? 'Paid. Your API key (X-API-Key):\n\n' + j.api_key
      + '\n\nplan: ' + (j.plan || j.api_key_plan) + '\nthanks: ' + j.thanks_url
      + '\n\n' + (j.usage || '')
    : 'Not accepted: ' + (j.error || 'unknown reason');
}};
</script></html>"""

    def _handle_pack_order(self, *, product: str, tiers: dict[str, int]) -> None:
        """Оплата пакетов $500–$3,000: перевод проверяется до выдачи результата.

        Правило простое: без проверенного перевода на наш адрес заказ не создаётся
        и 402 возвращается всегда — при пустом теле, при неизвестном хеше, при
        недоплате. Иначе страница с ценой $1,500 обслуживала бы бесплатно, что и
        случилось с четырьмя продуктами AILegal (аудит G6, 31.10.2026).
        """
        payload = self._read_json()
        if payload is None:
            return
        tx = str((payload or {}).get("tx") or "").strip()
        email = str((payload or {}).get("email") or "").strip()[:120]
        server_url = str((payload or {}).get("server_url") or "").strip()[:200]
        base_tier = {"eu_ai_act": "base", "trust_desk": "pilot",
                     "proof_of_place": "pop_stream"}.get(product, "audit")
        min_usd = tiers[base_tier]

        if not tx:
            return self._send_json(402, {
                "error": "payment required: send USDC on Base and paste the transaction hash",
                "pay_to": self.x402_pay_to or "address on request: maxim.pkk@gmail.com",
                "prices_usd": tiers,
            })
        if not self.x402_pay_to:
            return self._send_json(503, {"error": "payment is not configured: no wallet set"})

        orders = self._onchain_orders_path()
        used = onchain.load_used(orders)
        if tx.lower() in used:
            return self._send_json(409, {"error": "this transaction was already used"})

        try:
            transfer = onchain.confirm_transfer(
                tx, pay_to=self.x402_pay_to, min_atoms=min_usd * 1_000_000,
                asset=self.x402_asset or USDC_BY_NETWORK.get(self.x402_network, USDC_BASE),
                rpc_url=os.environ.get("ATTEST_RPC_URL", onchain.DEFAULT_RPC),
                confirmations=int(os.environ.get("ATTEST_RPC_CONFIRMATIONS", "2")))
        except onchain.TransferRejected as exc:
            return self._send_json(402, {"error": str(exc), "prices_usd": tiers})
        except Exception as exc:  # noqa: BLE001 — сеть — причина, а не «не оплачено»
            return self._send_json(503, {"error": f"could not check the chain: {type(exc).__name__}"})

        amount_usd = transfer.amount_atoms / 1_000_000
        tier = choose_tier(tiers, amount_usd) or base_tier

        order_id = "ord_" + hashlib.sha256(
            f"{product}:{transfer.tx_hash}".encode()).hexdigest()[:12]
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "kind": "pack_order", "order_id": order_id, "product": product, "tier": tier,
            "amount_usd": amount_usd, "tx": transfer.tx_hash, "payer": transfer.payer,
            "block": transfer.block, "email": email, "server_url": server_url,
        }
        orders.parent.mkdir(parents=True, exist_ok=True)
        with orders.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

        next_step = (
            "Intake form goes to your email within one business day. Reply to "
            "maxim.pkk@gmail.com with subject 'EU AI Act evidence pack' and the order id."
            if product == "eu_ai_act" else
            "Intake form goes to your email within one business day. Reply to "
            "maxim.pkk@gmail.com with subject 'Agent Trust Desk' and the order id."
            if product == "trust_desk" else
            "Send the original photos, the site as you describe it and the claimed date to "
            "maxim.pkk@gmail.com with the order id; intake starts the same day."
            if product == "proof_of_place" else
            "Send the server URL or repository to maxim.pkk@gmail.com with the order id; "
            "the audit starts the same day."
        )
        self._send_json(200, {
            "paid": True, "order_id": order_id, "product": product, "tier": tier,
            "amount_usd": amount_usd, "tx": transfer.tx_hash, "payer": transfer.payer,
            "block": transfer.block, "next": next_step,
        })

    # Скан MCP-сервера: 10 в час на IP, без аккаунта. Журнал — только лиды,
    # без содержимого инструментов и без токенов.
    _scan_hits: dict = {}

    #: Сколько сканов в час на адрес. Одна константа на код и на /docs/api: цифра в тексте не врёт.
    SCAN_PER_HOUR = 10

    def _scan_wait_seconds(self) -> int | None:
        ip = self.client_id()
        now = time.time()
        hits = [t for t in self.__class__._scan_hits.get(ip, []) if now - t < 3600]
        if len(hits) >= self.SCAN_PER_HOUR:
            self.__class__._scan_hits[ip] = hits
            # 03.12.2026: /docs/api обещает `429 with Retry-After`, а клиенту не отдавалось ничего —
            # он повторял сразу. Ждём, пока самая старая попытка выйдет из часового окна.
            return max(1, int(3600 - (now - min(hits))))
        hits.append(now)
        self.__class__._scan_hits[ip] = hits
        return None

    def _handle_scan(self) -> None:
        """POST /api/scan {url, email?} → находки по MCP-серверу."""
        wait = self._scan_wait_seconds()
        if wait is not None:
            self._send_json(429, self._err_body(
                "RATE_LIMITED", "too many scans from this address",
                f"повторите через {wait} с: окно — {self.SCAN_PER_HOUR} сканов в час на адрес", retryable=True),
                {"Retry-After": str(wait)})
            return
        payload = self._read_json()
        if payload is None:
            return
        url = str(payload.get("url") or "").strip()
        if not re.match(r"^https?://", url) or len(url) > 500:
            self._send_json(400, {"error": "url must start with http:// or https://"})
            return
        from . import scan as scan_mod
        try:
            result = scan_mod.scan(url)
        except RuntimeError as exc:
            self._send_json(400, {"error": str(exc)[:200]})
            return
        except Exception as exc:  # noqa: BLE001 — наружу отдаём понятную причину
            self._send_json(400, {"error": f"scan failed: {type(exc).__name__}"})
            return
        email = str(payload.get("email") or "").strip()[:200]
        if email and EMAIL_RE.fullmatch(email):
            try:
                record = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                          "email": email, "url": url,
                          "tools": result.get("tools"), "score": result.get("score"),
                          "findings": [f["title"] for f in result.get("findings", [])]}
                self.scan_leads_path.parent.mkdir(parents=True, exist_ok=True)
                with self.scan_leads_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            except OSError:
                pass
        result.pop("url", None)
        self._send_json(200, result)

    def _handle_free_scan(self) -> None:
        """Заявка на бесплатный скан расходов: почта + CSV (S6.5, 18.11.2026).

        Содержимое файла не логируется и в журнал заявок не попадает — там
        только хеш, число строк и колонки. Сам CSV ложится рядом файлом 0600:
        без него разбор сделать нечем, а держать чужие расходы в `leads.jsonl`
        значит смешать их с метриками.
        """
        payload = self._read_json()
        if payload is None:
            return
        email = str(payload.get("email") or "").strip()[:200]
        note = str(payload.get("note") or "").strip()[:400]
        csv_text = payload.get("csv")
        if not EMAIL_RE.fullmatch(email):
            self._send_json(400, self._err_body("EMAIL_REQUIRED", "a valid email is required",
                                                   "поле email обязательно: на него уходит результат"))
            return
        if not isinstance(csv_text, str):
            self._send_json(400, {"error": "csv must be a string"})
            return
        # 29.11.2026: страница /docs/scan обещала «5 сканов в сутки на клиента», а ручка не считала
        # ничего — можно было заливать бесконечно. Теперь обещание совпадает с поведением.
        client = self.client_id()
        if self.free_tier.remaining(client) <= 0:
            self._send_json(402, {
                "error": f"free limit reached: {self.free_tier.daily_limit} free scans per day",
                "free_remaining": 0,
                "hint": "новая квота — в 00:00 UTC; аудит с несколькими файлами — /plans",
            })
            return
        from . import free_scan

        try:
            parsed = free_scan.parse_csv(csv_text)
        except free_scan.ScanError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        try:
            request_id = free_scan.store(
                csv_text,
                {"email": email, "note": note, **parsed},
                self.leads_path,
                self.free_scans_dir,
            )
        except OSError as exc:
            log.exception("не удалось сохранить заявку")
            self._send_json(500, self._err_body(
                "STORAGE_FAILED", "could not store the request",
                hint="повторите через минуту; если повторяется — напишите на почту из подвала",
                retryable=True))
            return
        # 21.11.2026: свои проверки не должны выглядеть клиентским интересом.
        # QA-скан помечается заголовком X-Attest-QA: 1 (или ?qa=1) и в воронку не идёт.
        qa = ((self.headers.get("X-Attest-QA") or "").strip() in ("1", "true", "yes")
              or "qa=1" in (self.path or ""))
        self.free_tier.spend(client)
        if not qa:
            METRICS.free_scan()
        message = "Request received — we will reply within one business day."
        missing = list(parsed["missing"])
        if missing:
            message += (" The header does not name " + ", ".join(missing)
                        + "; the reply will say what could still be read.")
        self._send_json(200, {
            "ok": True, "request_id": request_id, "message": message,
            "rows": parsed["rows"], "columns": parsed["columns"], "missing": missing,
            # Следующий шаг отдаём вместе с ответом: через день человек уже
            # не вспомнит, что мы делаем ещё и аудит.
            "next_step": {
                "audit": "https://attest.rta.lat/plans#audit",
                "pay": "https://nidhipati.ailegal.legal/buy?product=agent-spend-audit",
                "price_usd": 199,  # агент видит цену до перехода, а не узнаёт на кассе
                "note": "If the file shows unexplained spend, the $199 audit covers one month "
                        "of logs with one line of evidence per finding. Nothing found — no fee.",
            },
        })

    def _handle_pop_build(self) -> None:
        """ZIP с фото + заявка → подписанный отчёт `pop/1` (05.11.2026).

        Это первый слайс: сборка отчёта из веб-формы. Оплата сюда не входит —
        поэтому эндпоинт не выдаёт ни ключей, ни токенов, только отчёт и
        ссылку на него, которая живёт сутки.
        """
        from . import pop_intake

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._send_json(400, self._err_body("BAD_LENGTH", "Content-Length is not a number",
                                                   "отправьте запрос с числовым Content-Length или без него"))
        if length <= 0:
            return self._send_json(400, {"error": "empty body"})
        # Лимит относится к ZIP, а обёртка multipart добавляет поля заявки и
        # границы — мегабайт запаса, но не больше.
        if length > pop_intake.MAX_ZIP_BYTES + 1024 * 1024:
            self._drain(length)
            return self._send_json(413, {
                "error": f"the upload is larger than {pop_intake.MAX_ZIP_BYTES} bytes",
            })
        # ── Оплата до сборки (05.11.2026) ────────────────────────────────────
        # Отчёт стоит $300. Пока кошелёк не настроен (x402_pay_to пуст), сборка
        # бесплатна — иначе тесты и локальный запуск были бы заблокированы.
        # Когда кошелёк задан, без проверенного перевода отчёт не собирается.
        from . import onchain

        price_usd = 300
        transfer = None
        orders = self._onchain_orders_path()
        if self.x402_pay_to:
            tx = (self.headers.get("X-Payment-Tx") or "").strip()
            if not tx:
                self._drain(length)
                return self._send_json(402, {
                    "error": "payment required before the report is built",
                    "price_usd": price_usd,
                    "pay_to": self.x402_pay_to,
                    "network": self.x402_network or "base",
                    "how": "send USDC and retry with header X-Payment-Tx: <transaction hash>",
                })
            used = onchain.load_used(orders)
            if tx.lower() in used:
                self._drain(length)
                return self._send_json(409, {"error": "this transaction was already used"})
            try:
                transfer = onchain.confirm_transfer(
                    tx, pay_to=self.x402_pay_to, min_atoms=price_usd * 1_000_000,
                    asset=self.x402_asset or USDC_BY_NETWORK.get(self.x402_network, USDC_BASE),
                    rpc_url=os.environ.get("ATTEST_RPC_URL", onchain.DEFAULT_RPC),
                    confirmations=int(os.environ.get("ATTEST_RPC_CONFIRMATIONS", "2")))
            except onchain.TransferRejected as exc:
                self._drain(length)
                return self._send_json(402, {"error": str(exc), "price_usd": price_usd})
            except Exception as exc:  # noqa: BLE001 — сеть, а не «не оплачено»
                self._drain(length)
                return self._send_json(503, {
                    "error": f"could not check the chain: {type(exc).__name__}"})

        raw = self.rfile.read(length)
        try:
            result = pop_intake.intake(raw, self.headers.get("Content-Type") or "")
        except pop_intake.IntakeError as exc:
            return self._send_json(exc.status, {"error": exc.message})
        if transfer is not None:
            orders.parent.mkdir(parents=True, exist_ok=True)
            onchain.record(orders, transfer, plan="pop_report",
                           subject=str(result.get("report_id", "")))
        self._send_json(200, result)

    def _handle_receipt_issue(self) -> None:
        """Выпустить квитанцию платежа: факт из цепи + подпись Ed25519."""
        from . import payment_receipt

        payload = self._read_json()
        if payload is None:
            return
        try:
            receipt = payment_receipt.issue(
                tx_hash=str(payload.get("tx_hash") or ""),
                chain=str(payload.get("chain") or "base"),
                subject=str(payload.get("subject") or ""),
                issuer=self._base_url(),
                to=payload.get("to") or None,
                payer=payload.get("from") or None,
                rpc_url=os.environ.get("ATTEST_RPC_URL", onchain.DEFAULT_RPC),
                confirmations=int(os.environ.get("ATTEST_RPC_CONFIRMATIONS", "2")),
            )
        except payment_receipt.ReceiptRejected as exc:
            body = self._err_body("RECEIPT_REJECTED", exc.message,
                                  "проверьте поля квитанции: subject, chain, tx_hash")
            body["spec"] = payment_receipt.SPEC
            return self._send_json(exc.status, body)
        except onchain.TransferRejected as exc:
            # Перевод не найден или не подтверждён — 422 с причиной из цепи.
            body = self._err_body("TRANSFER_REJECTED", str(exc),
                                  "проверьте, что перевод виден в обозревателе и подтверждён")
            body["spec"] = payment_receipt.SPEC
            return self._send_json(422, body)
        except FileNotFoundError:
            return self._send_json(503, {
                "error": "signing key is not configured: run `python3 -m attest keygen`"})
        except Exception as exc:  # noqa: BLE001 — сеть — причина, а не «не найдено»
            return self._send_json(503, {
                "error": f"could not check the chain: {type(exc).__name__}"})
        self._send_json(201, {
            "receipt": receipt,
            "price_usd": payment_receipt.PRICE_USD,
            "payment": {
                "status": "not_enforced",
                "note": ("the payment gate ships in the next slice: this receipt was "
                         "issued without payment"),
            },
        })

    def _handle_receipt_verify(self) -> None:
        """Проверить квитанцию офлайн. Сеть не используется вовсе."""
        from . import payment_receipt

        payload = self._read_json()
        if payload is None:
            return
        if "receipt" not in payload:
            # 03.12.2026: единственный 400 без контракта — документация обещает code/retryable/hint,
            # а клиент получал только текст. Теперь как у остальных ошибок.
            return self._send_json(400, self._err_body(
                "RECEIPT_REQUIRED", 'field "receipt" is required',
                "передайте квитанцию в поле receipt: JSON из /api/receipt/issue"))
        verdict = payment_receipt.verify(payload["receipt"],
                                         expected_key=payload.get("expected_key") or None)
        self._send_json(200, verdict.as_dict())

    def _handle_pop_report(self, report_id: str) -> None:
        """Отдать собранный отчёт. Имя проверяется, а не подставляется в путь."""
        from . import pop_intake

        try:
            path = pop_intake.report_path(report_id)
        except pop_intake.IntakeError as exc:
            return self._send_json(exc.status, {"error": exc.message})
        self._send(200, path.read_bytes(), "application/json; charset=utf-8",
                   extra_headers={
                       "Content-Disposition": f'attachment; filename="{report_id}.json"',
                       "Cache-Control": "no-store",
                   })

    def _handle_onchain_claim(self) -> None:
        """Принять оплату, проверенную в блокчейне, и выдать токен на 30 дней."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length).decode() or "{}")
        except ValueError:
            return self._send_json(400, {"error": "body must be JSON with a tx field"})
        tx = str((payload or {}).get("tx") or "").strip()
        # Dry-run: если средств нет, тестовый хеш выдаёт trial-ключ. Включается
        # только переменной ATTEST_DRY_RUN=1 и никогда не считается оплатой.
        if tx == "dry-run" and os.environ.get("ATTEST_DRY_RUN") in ("1", "true", "yes"):
            from .apikeys import issue as issue_key
            key_info = issue_key(plan="trial-7d", subject="dry-run", tx="dry-run",
                                 days=7, calls_limit=100)
            return self._send_json(200, {
                "paid": False, "dry_run": True, "plan": "trial-7d",
                "api_key": key_info["key"],
                "thanks_url": f"{self._base_url()}/thanks?key={key_info['key']}",
                "note": "dry-run key: no payment was made; 100 records / 7 days",
            })
        if not self.x402_pay_to:
            return self._send_json(503, {"error": "payment is not configured: no wallet set"})
        orders = self._onchain_orders_path()
        used = onchain.load_used(orders)
        if tx.lower() in used:
            return self._send_json(409, {"error": "this transaction was already used"})
        price = self._subscription_price_usd()
        # Минимум 0.01 USDC: тестовый платёж должен выдавать ключ, а не отказ.
        atoms = int(TRIAL_MIN_USD * 1_000_000)
        try:
            transfer = onchain.confirm_transfer(
                tx, pay_to=self.x402_pay_to, min_atoms=atoms,
                # Актив и сеть — из конфигурации: на тестовой сети USDC другой,
                # и зашитый mainnet-адрес отверг бы настоящий перевод.
                asset=self.x402_asset or USDC_BY_NETWORK.get(self.x402_network, USDC_BASE),
                rpc_url=os.environ.get("ATTEST_RPC_URL", onchain.DEFAULT_RPC),
                confirmations=int(os.environ.get("ATTEST_RPC_CONFIRMATIONS", "2")))
        except onchain.TransferRejected as exc:
            return self._send_json(402, {"error": str(exc), "required_usdc": price})
        except Exception as exc:  # noqa: BLE001 — сеть важна как причина
            return self._send_json(503, {"error": f"could not check the chain: {type(exc).__name__}"})
        amount = transfer.amount_atoms / 1_000_000
        if amount >= price:
            plan, days, calls = "attest-30d", 30, None
        elif amount >= DENY_PRICE_USD:
            plan, days, calls = "deny-30d", 30, None
        else:
            plan, days, calls = "trial-7d", 7, 100
        grant = entitlement.issue(subject=transfer.payer or transfer.tx_hash,
                                  days=days, max_calls=None)
        from .apikeys import issue as issue_key
        key_info = issue_key(plan=plan, subject=transfer.payer or transfer.tx_hash,
                             tx=transfer.tx_hash, days=days, calls_limit=calls)
        orders.parent.mkdir(parents=True, exist_ok=True)
        onchain.record(orders, transfer, plan=grant["plan"], subject=transfer.payer)
        METRICS.payment("onchain", transfer.amount_atoms, payer=transfer.payer)
        self._send_json(200, {
            "paid": True, "amount_usdc": amount, "plan": plan,
            "payer": transfer.payer, "block": transfer.block,
            "valid_until": grant["valid_until"], "header": grant["header"],
            "token": grant["token"],
            "api_key": key_info["key"],
            "api_key_plan": plan,
            "api_key_expires_at": key_info["expires_at"],
            "deny_post": f"{self._base_url()}/deny",
            "deny_get": f"{self._base_url()}/deny?limit=100",
            "thanks_url": f"{self._base_url()}/thanks?key={key_info['key']}",
            "usage": ("Send the key as X-API-Key. Trial: 100 records / 7 days; "
                      "deny-30d/attest-30d: unlimited records for 30 days."),
        })

    def _enot_orders_path(self) -> Path:
        return self.leads_path.with_name("enot_orders.jsonl")

    def _enot_record(self, record: dict[str, Any]) -> None:
        path = self._enot_orders_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _enot_already_paid(self, order_id: str) -> bool:
        """Идемпотентность: провайдер вправе повторить уведомление.

        Второй токен за один платёж — это подарок, который мы не планировали,
        поэтому журнал заказов читается до выдачи.
        """
        try:
            lines = self._enot_orders_path().read_text(encoding="utf-8").splitlines()
        except OSError:
            return False
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("order_id") == order_id and record.get("status") == "paid":
                return True
        return False

    def _handle_enot_create(self) -> None:
        if not enot.enabled():
            self._send_json(503, {
                "error": "card payments are not enabled yet",
                "hint": "set ENOT_SHOP_ID and ENOT_API_KEY in ~/.env",
            })
            return
        # Тело необязательно: цена одна, поэтому клиенту достаточно нажать кнопку.
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        order_id = _uuid.uuid4().hex
        data, error = enot.create_invoice(order_id)
        if error:
            self._send_json(502, {"error": f"payment provider: {error}"})
            return
        self._enot_record({"ts": int(time.time()), "order_id": order_id,
                           "invoice_id": data.get("id"),
                           "amount": data.get("amount"), "status": "created"})
        METRICS.pay_attempt()
        body: dict[str, Any] = {"ok": True, "url": data.get("url"),
                                "order_id": order_id,
                                "amount": data.get("amount")}
        warning = enot.wallet_warning()
        if warning:
            body["warning"] = warning
        self._send_json(200, body)

    def _handle_enot_notify(self) -> None:
        """Уведомление об оплате. Отвечаем 200 и не выдаём токен дважды."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json(400, {"error": "bad Content-Length"})
            return
        raw = self.rfile.read(min(length, 64 * 1024)) if length > 0 else b""
        form = {key: values[0] for key, values in
                parse_qs(raw.decode("utf-8", errors="replace")).items()}
        # order_id мы кладём в custom_fields: документация прямо говорит, что
        # эта строка возвращается в уведомлении. Если провайдер пришлёт её
        # отдельным полем — берём и его.
        order_id = ""
        custom = form.get("custom_field") or form.get("custom_fields") or ""
        if custom:
            try:
                parsed = json.loads(custom) if isinstance(custom, str) else custom
                if isinstance(parsed, dict):
                    order_id = str(parsed.get("order_id") or "")
            except json.JSONDecodeError:
                order_id = ""
        order_id = order_id or str(form.get("order_id") or "")

        ok, reason = enot.verify_notification(form)
        if not ok:
            self._enot_record({"ts": int(time.time()), "order_id": order_id,
                               "status": "rejected", "reason": reason,
                               "amount": form.get("amount")})
            self._send_json(400, {"error": reason})
            return
        if not order_id:
            self._enot_record({"ts": int(time.time()), "status": "rejected",
                               "reason": "no order id in notification"})
            self._send_json(400, {"error": "no order id"})
            return
        if self._enot_already_paid(order_id):
            self._send_json(200, {"ok": True, "duplicate": True})
            return

        amount = float(str(form.get("amount") or enot.PRICE_RUB).replace(",", "."))
        grant = issue_entitlement(f"enot:{order_id}", days=30, max_calls=100)
        self._enot_record({"ts": int(time.time()), "order_id": order_id,
                           "status": "paid", "amount": amount,
                           "currency": form.get("currency"),
                           "signature_seen": enot.signature_seen(form),
                           "signature": enot.signature_digest(form),
                           "valid_until": grant["valid_until"]})
        # Валюта разная: x402 считает в микро-USDC, карта — в копейках. Пишем
        # в тот же счётчик канала, чтобы «сколько заплатили» было видно, но
        # не складываем единицы измерения молча.
        METRICS.payment("enot", int(round(amount * 100)))
        email = str(form.get("email") or "").strip()
        body = {"ok": True, "order_id": order_id,
                "valid_until": grant["valid_until"]}
        if email:
            send_error = _send_key_email(email, grant["token"], grant["valid_until"])
            body["email_sent"] = not send_error
        self._send_json(200, body)

    def _handle_subscribe(self, describe_only: bool = False) -> None:
        """Купить 30 дней неограниченного доступа за один платёж.

        x402 умеет оплату за вызов и ничего больше: ни периодичности, ни
        автосписания. Поэтому тариф здесь — предоплата, а не подписка в
        обычном смысле, и `/pricing` говорит об этом прямо. Иначе мы бы
        обещали покупателю списание, которого не происходит.
        """
        if describe_only:
            return self._send_json(200, {"subscription":
                                         entitlement_describe()})
        if not self.x402_pay_to:
            return self._send_json(503, {
                "error": "payment is not configured: no wallet set "
                         "(ATTEST_PAY_TO is empty)"})
        head = (self.headers.get("PAYMENT-SIGNATURE")
                or self.headers.get("X-PAYMENT"))
        price_usd = self._subscription_price_usd()
        amount_atoms = int(price_usd * 1_000_000)
        if not head:
            challenge = self._challenge_header(
                amount_atoms=amount_atoms,
                resource=f"{self._base_url()}/subscribe")
            desc = entitlement_describe()
            # Цена в теле обязана совпадать с ценой в заголовке: иначе
            # покупатель из Индии видит 99 USDC там, где с него просят 4.
            desc["price"] = f"{price_usd:g}"
            if self._plan_is_ppp(self.path):
                desc["plan"] = "ppp-30d"
            return self._send_json(
                402,
                {"error": f"pay {price_usd:g} USDC for 30 days of unlimited access",
                 "subscription": desc,
                 "header": entitlement.HEADER,
                 # Без x402-клиента человек платит переводом: /pay проверяет
                 # транзакцию в блокчейне и выдаёт тот же токен.
                 "pay_human": {"url": f"{self._base_url()}/pay",
                               "price_usdc": price_usd}}, 
                extra_headers={"Payment-Required": challenge}
                if challenge else None)
        try:
            # Сверка идёт с ценой ЭТОГО плана, а не с ценой вызова. Баг до
            # 20.10.2026: _verify_payment всегда строил чек на 5000 атомов,
            # и платёж подписки (99 USDC) отвергался как «сумма не равна».
            payment = self._verify_payment(head, amount_atoms=amount_atoms)
        except PaymentError as exc:
            return self._send_json(exc.status, {"error": exc.reason})
        # Подписка — тоже деньги: без этой записи 99 USDC не попадали в
        # revenue_atoms, а первый платёж клиента — в repeat_usage_7d.
        METRICS.payment(
            channel_of(self.path, self.headers.get("Referer")),
            int(getattr(payment, "amount_atoms", 0) or 0),
            payer=getattr(payment, "payer", None))
        granted = issue_entitlement(self.client_id(),
                                    entitlement.DEFAULT_DAYS)
        self._send_json(200, {
            "subscription": entitlement_describe(),
            "entitlement_token": granted["token"],
            "valid_until": granted["valid_until"],
            "header": entitlement.HEADER,
            "how": ("send the token in the "
                    f"{entitlement.HEADER} header on every request"),
            "payment": {"payer": payment.payer,
                        "amount_atoms": payment.amount_atoms,
                        "pay_to": payment.pay_to},
        })

    def _settle(self, header_value: str, requirement, domain) -> dict:
        """Отправить подписанную авторизацию в цепь через фасилитатор.

        Локальная проверка подписи доказывает НАМЕРЕНИЕ заплатить. Деньги
        переходят только когда авторизацию отправит кто-то с газом — за это
        отвечает фасилитатор. Без этого шага сервис отдавал платную работу
        бесплатно: подпись сходилась, счётчик выручки рос, баланс клиента
        не менялся. Проверено на Base Sepolia 17.10.2026.
        """
        if not self.x402_facilitator:
            raise PaymentError(
                "расчёт не настроен: не задан ATTEST_FACILITATOR. "
                "Принимать оплату без него нельзя — деньги не перейдут.",
                status=503,
            )
        import base64 as _b64
        import json as _json
        import urllib.request
        try:
            body = _json.loads(_b64.b64decode(header_value))
        except Exception as exc:                      # noqa: BLE001
            raise PaymentError(f"платёж не разобран: {exc}") from exc

        payload = {
            "paymentPayload": body,
            "paymentRequirements": {
                "scheme": "exact",
                "network": requirement.network,
                # Только amount. maxAmountRequired — поле v1: при
                # x402Version 2 в payload фасилитатор PayAI отвечает
                # invalid_payment_requirements «got V1 ('maxAmountRequired')»
                # и платеж не проводится. Проверено вживую 17.10.2026
                # против facilitator.payai.network/settle.
                "amount": str(requirement.amount_atoms),
                "resource": requirement.resource,
                "description": "Deterministic verification of an agent artifact",
                "mimeType": "application/json",
                "payTo": requirement.pay_to,
                "maxTimeoutSeconds": 300,
                "asset": requirement.asset,
                # Имя и версия токена нужны фасилитатору для домена EIP-712.
                "extra": {"name": domain.name, "version": domain.version},
            },
        }
        url = self.x402_facilitator.rstrip("/") + "/settle"
        req = urllib.request.Request(
            url, data=_json.dumps(payload).encode(),
            headers={"Content-Type": "application/json",
                     "User-Agent": "attest/1.0"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                result = _json.loads(r.read())
        except Exception as exc:                      # noqa: BLE001
            raise PaymentError(f"расчёт у фасилитатора не выполнен: {exc}") from exc

        if not result.get("success"):
            reason = result.get("errorReason") or result.get("errorMessage")                      or "без причины"
            raise PaymentError(f"фасилитатор не подтвердил расчёт: {reason}")

        tx = str(result.get("transaction") or "")
        if not tx:
            raise PaymentError(
                "фасилитатор ответил успехом без транзакции. "
                "Оплата не засчитана.")
        return {"transaction": tx,
                "payer": result.get("payer") or getattr(requirement, "payer", None),
                "confirmed_on_chain": bool(self.x402_rpc_url)}

    def _verify_payment(self, header_value: str, amount_atoms: int | None = None):
        """Проверить оплату по челленджу, который мы сами же и выставили."""
        from .payment import PaymentRequirement, verify_payment
        self._last_settlement = None

        if not self.x402_pay_to:
            raise PaymentError(
                "payment is not configured: no wallet set (ATTEST_PAY_TO is empty)",
                status=503,
            )
        token, challenge = build_challenge(
            resource=f"{self._base_url()}/verify",
            pay_to=self.x402_pay_to,
            price_atoms=(self.x402_price_atoms if amount_atoms is None
                         else int(amount_atoms)),
            network=self.x402_network,
            asset=self.x402_asset,
        )
        requirement = PaymentRequirement.from_challenge(challenge)
        domain = eip712_domain(requirement.network, requirement.asset)
        payment = verify_payment(
            requirement,
            header_value,
            domain,
            seen_nonces=self._seen_nonces(),
        )
        # Подпись сошлась — но это только разрешение. Пока авторизация не
        # отправлена в цепь, денег нет.
        self._last_settlement = self._settle(header_value, requirement, domain)
        return payment

    def _verify_result(self, payload: dict, source: str, paid) -> dict[str, Any]:
        schema = payload.get("schema")
        generation = payload.get("generation")
        result = attest(
            payload["artifact"],
            schema,
            source=source[:200],
            generation=generation if isinstance(generation, dict) else None,
            payload_mandate=payload.get("mandate"),
            payload_action=payload.get("action"),
            require_json=True,
        )
        body = result.as_dict()
        body["free_remaining"] = self.free_tier.remaining(self.client_id())
        body["paid"] = paid is not None
        # Проверка формы отвечает на вопрос «правильно ли оформлено».
        # Этот блок — на второй: «есть ли что оформлять».
        try:
            _art, _ = _coerce_json_field(payload["artifact"], "artifact")
            _sch, _ = _coerce_json_field(schema, "schema")
            hollow = scan_for_emptiness(
                _art,
                _sch if isinstance(_sch, dict) else None,
            )
            score = emptiness_score(hollow)
            body["emptiness"] = {
                "score": score,
                "verdict": emptiness_verdict(score, hollow),
                "signals": [s.as_dict() for s in hollow[:12]],
                "note": ("Absence of signals does not prove meaningfulness — "
                         "it only means the coarse checks did not fire."),
            }
        except Exception as exc:  # noqa: BLE001
            # Детектор пустоты не имеет права ломать проверку: если он
            # сломался, клиент должен получить свой результат, а не 500.
            body["emptiness"] = {"error": f"{type(exc).__name__}: {exc}"}

        auth = body.get("attestation", {}).get("record", {}).get("authority")
        if auth is not None:
            body["authority"] = auth
            body["authority_hash"] = body["attestation"]["record"].get(
                "authority_hash")
        else:
            # Мандат не предъявлен. Молчать об этом нельзя: иначе «нет
            # проверки разрешения» выглядит как «разрешение есть».
            body["authority"] = {
                "allowed": False, "rule": "no_mandate",
                "note": "no mandate supplied — authority was not checked",
            }

        gen = payload.get("generation")
        if isinstance(gen, dict):
            ctx = GenerationContext(
                **{k: v for k, v in gen.items() if k in _GEN_FIELDS})
            body["generation"] = {
                "context": ctx.as_dict(),
                "chain": verify_chain(
                    {"chain_hash": result.attestation.record.chain_hash,
                     "content_hash": _digest(payload["artifact"])},
                    ctx),
            }
        else:
            # Условия не переданы. Молчать об этом нельзя: иначе клиент
            # решит, что привязка есть и проверена.
            body["generation"] = {
                "chain": {"status": "NO_CHAIN", "bound": False,
                          "detail": "generation conditions were not supplied — "
                                    "there is no binding"},
                "hint": "supply generation: {model, model_version, prompt, "
                        "parameters, generated_at, generator}",
            }
        if paid is not None:
            settled = getattr(self, "_last_settlement", None) or {}
            body["payment"] = {
                "payer": paid.payer,
                "amount_atoms": paid.amount_atoms,
                "pay_to": paid.pay_to,
                "nonce": paid.nonce,
                # Квитанция о расчёте: без транзакции клиент не может
                # доказать, что заплатил, а мы — что получили. Раньше
                # этих полей не было вовсе, и «оплачено» означало только
                # «предъявлена подпись».
                "settled": bool(settled),
                "transaction": settled.get("transaction"),
                "confirmed_on_chain": settled.get("confirmed_on_chain"),
            }
        return body

    def _base_url(self) -> str:
        """Абсолютный базовый URL, по которому нас видит клиент.

        За прокси с HTTPS Host один, а схема — в X-Forwarded-Proto: собирать
        `http://` из Host вслепую значит выдать клиенту resource, по которому
        он подпишет платёж, а мы его при проверке не узнаем.
        """
        env = (os.environ.get("ATTEST_BASE_URL") or "").rstrip("/")
        if env:
            return env
        host = self.headers.get("Host") or "attest.local"
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip()
        if proto in ("http", "https"):
            scheme = proto
        else:
            scheme = "http" if host.startswith(("localhost", "127.", "[::1")) else "https"
        return f"{scheme}://{host}"

    def _catalog_services(self) -> list[dict[str, Any]]:
        """Список услуг для каталогов: path + description + цена в USD."""
        return [
            {
                "path": "/verify",
                "description": VERIFY_DESCRIPTION,
                "price_usd": atomic_to_usd(self.x402_price_atoms),
            }
        ]

    def _oauth_resource_metadata(self) -> dict[str, Any]:
        """RFC 9728: Protected Resource Metadata для MCP-эндпоинта."""
        base = self._base_url()
        return {
            "resource": f"{base}/mcp",
            "authorization_servers": [],
            "scopes_supported": ["mcp:tools"],
            "bearer_methods_supported": [],
            "resource_documentation": f"{base}/mcp",
            "resource_name": BAZAAR_SERVICE_NAME,
            "resource_policy_uri": f"{base}/pricing",
        }

    def _send_file(self, name: str, mime: str) -> None:
        """Отдать статический файл репозитория. Нет файла — честный 404."""
        path = Path(__file__).resolve().parent.parent / name
        if not path.is_file():
            self._send_json(404, {"error": f"{name} not found"})
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.end_headers()
        self.wfile.write(body)


    def _serve_file(self, default: Path, env_key: str, mime: str = "text/html; charset=utf-8") -> None:
        """Отдать файл из репозитория набора как есть; путь переопределяется переменной окружения."""
        path = Path(os.environ.get(env_key) or default)
        try:
            body = path.read_bytes()
        except OSError:
            self._send_json(503, self._err_body("FILE_UNAVAILABLE", f"{path.name} is not readable",
                                                hint=f"проверьте {env_key} или наличие файла"))
            return
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(body)

    def _serve_data_rescue_sample(self, name: str) -> None:
        """Пример «до/после»: отдаём файл по белому списку, а не по пути из URL.

        29.11.2026: страница статуса обещала `samples/messy.csv`, а по ссылке был 404.
        """
        spec = DATA_RESCUE_SAMPLES.get(name)
        if not spec:
            # 29.11.2026: 404 кэшировался на 4 часа, и исправленный роут оставался «не найден».
            self._send_json(404, self._err_body("SAMPLE_NOT_FOUND", f"no sample named {name!r}",
                                                hint="доступны: " + ", ".join(DATA_RESCUE_SAMPLES)),
                            extra_headers={"Cache-Control": "no-store"})
            return
        mime, file_path = spec
        try:
            body = Path(file_path).read_bytes()
        except OSError:
            self._send_json(503, self._err_body("SAMPLE_UNAVAILABLE", "sample is not readable on this host",
                                                hint="проверьте наличие samples/ в репозитории data-rescue"),
                            extra_headers={"Cache-Control": "no-store"})
            return
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(body)

    def _serve_data_rescue_status(self) -> None:
        """Отдаём статус набора data-rescue как есть: файл — источник правды, не копия."""
        path = data_rescue_status_path()
        try:
            body = path.read_bytes()
        except OSError:
            self._send_json(503, self._err_body("STATUS_UNAVAILABLE",
                                                "status page is not readable on this host",
                                                hint="проверьте DATA_RESCUE_STATUS или наличие файла"))
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(body)

    def _serve_manifest(self, name: str) -> None:
        """Отдать файл манифеста. Нет файла — честный 404, а не пустой 200."""
        path = resolve_manifest(name)
        if path is None:
            self._send_json(404, {
                "error": f"manifest {name} not found",
                "hint": "the files are in the repository root; set ATTEST_MANIFEST_DIR",
            })
            return
        body = path.read_bytes()
        if name == "llms.txt" and b"__TESTS_COUNT__" in body:
            # 29.11.2026: llms.txt утверждал «746 тестов, 4 пропущены» — цифры вручную стареют
            # молча, и AI-краулер читает неправду. Считаем тесты в репозитории на выдаче.
            from .store_page import _tests_count
            body = body.replace(b"__TESTS_COUNT__", str(_tests_count()).encode())
        self.send_response(200)
        self.send_header("Content-Type", MANIFEST_MIME[name])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _x402_discovery_doc(self) -> dict[str, Any]:
        """`.well-known/x402` — каталог в формате живого agentsvc.io.

        accepts берём из того же build_challenge, что и заголовок
        Payment-Required: каталог и реальный челлендж не могут разойтись.
        """
        base = self._base_url()
        doc = discovery_document(base_url=base, services=self._catalog_services())
        doc["x402Version"] = 2
        doc["provider"] = BAZAAR_SERVICE_NAME
        doc["facilitator"] = "PayAI"
        doc["items"] = []
        doc["total"] = 0
        if self.x402_pay_to:
            try:
                _, challenge = build_challenge(
                    resource=f"{base}/verify",
                    pay_to=self.x402_pay_to,
                    price_atoms=self.x402_price_atoms,
                    network=self.x402_network,
                    asset=self.x402_asset,
                )
            except (ValueError, TypeError) as exc:
                doc["note"] = f"challenge could not be assembled: {exc}"
            else:
                doc["items"] = [{
                    "resource": f"{base}/verify",
                    "type": "http",
                    "x402Version": 2,
                    "method": "POST",
                    "accepts": challenge["accepts"],
                    "lastUpdated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "metadata": {
                        "name": "Verify artifact",
                        "description": VERIFY_DESCRIPTION,
                        "mimeType": "application/json",
                        "category": "security",
                        "tags": BAZAAR_TAGS,
                        "price_usd": atomic_to_usd(self.x402_price_atoms),
                    },
                }]
                doc["total"] = 1
        else:
            doc["note"] = (
                "wallet is not configured (ATTEST_PAY_TO is empty)",
                "the catalog does not return prices and addresses"
            )
        doc["docs"] = f"{base}/llms.txt"
        return doc

    def _challenge_header(self, amount_atoms: int | None = None,
                          resource: str | None = None) -> str | None:
        """Заголовок `Payment-Required` с челленджем x402.

        Сумму и ресурс можно задать: подписка на 30 дней — другой товар с
        другой ценой, и выставлять ей челлендж на стоимость одного вызова
        значило бы продавать её за 0,005 USDC.

        Ошибка конфигурации не должна ронять сервис: клиент всё равно получит
        402 и текстовое объяснение, просто без машиночитаемого челленджа.
        """
        if not self.x402_pay_to:
            return None
        try:
            token, _ = build_challenge(
                resource=resource or f"{self._base_url()}/verify",
                pay_to=self.x402_pay_to,
                price_atoms=(self.x402_price_atoms if amount_atoms is None
                             else amount_atoms),
                network=self.x402_network,
                asset=self.x402_asset,
            )
        except (ValueError, TypeError) as exc:
            print(f"attest: x402-челлендж не собран: {exc}")
            return None
        return token

    def _exhausted_body(self, exc: FreeTierExhausted, client: str) -> dict[str, Any]:
        hint = (
            f"Pay {self.x402_price_atoms / 1_000_000} USDC to address "
            f"{self.x402_pay_to} and retry with the X-PAYMENT header."
            if self.x402_pay_to
            else "Per-call payment is not configured yet: contact us and we will continue."
        )
        return {
            "error": f"free limit reached ({exc.used}/{exc.limit} per day)",
            "free_remaining": 0,
            "resets_at": "00:00 UTC",
            "x402": {
                "enabled": bool(self.x402_pay_to),
                # Сеть и актив — из конфигурации, а не константами: раньше
                # здесь были вписаны mainnet-значения, и на тестнете блок
                # врал о сети, в которой выставлен счёт.
                "network": self.x402_network,
                "asset": self.x402_asset or USDC_BY_NETWORK.get(
                    self.x402_network, USDC_BASE),
                "price_atoms": self.x402_price_atoms,
                "pay_to": self.x402_pay_to,
            },
            "hint": hint,
            # Ответ «всё, иди плати» — тупик для агента без кошелька.
            # 22.10.2026: 114 раз клиенты упёрлись в лимит и ни один не
            # прислал заголовок оплаты. Значит, барьер должен вести туда,
            # где можно получить больше без денег: в бесплатный пакет.
            "free_pack": {
                "description": ("100 проверок на 30 дней бесплатно, без карты "
                                "и без регистрации. Заявка по ссылке, ключ "
                                "приходит на почту."),
                "url": f"{self._base_url()}/start",
                "header": ENT_HEADER,
            },
            # Если человек не готов платить, у него должен быть путь
            # получить пользу и оставить след. Разбор одного артефакта
            # бесплатный: это не продажа, а первый настоящий контакт.
            "human_review": {
                "description": ("One artifact reviewed by a human, free. "
                                "Written reply in two working days."),
                "url": f"{self._base_url()}/review",
            },
            # Человеку без x402-клиента нужен способ заплатить. Страница /pay
            # проверяет перевод USDC в блокчейне и выдаёт тот же токен.
            "pay_human": {
                "description": ("Send USDC on Base from any wallet and paste the "
                                "transaction hash: the transfer is verified on-chain "
                                "and a 30-day token is issued in the same response."),
                "url": f"{self._base_url()}/pay",
                "price_usdc": self._subscription_price_usd(),
            },
        }

    @staticmethod
    def _err_body(code: str, message: str, hint: str = "", retryable: bool = False) -> dict:
        """Контракт ошибки: `error`, `code`, `retryable`, `hint` — как обещает /docs/api."""
        body = {"error": message, "code": code, "retryable": retryable}
        if hint:
            body["hint"] = hint
        return body

    def _read_json(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send_json(400, self._err_body("BAD_LENGTH", "Content-Length is not a number",
                                                   "отправьте запрос с числовым Content-Length или без него"))
            return None
        if length <= 0:
            self._send_json(400, {"error": "empty body"})
            return None
        if length > MAX_BODY_BYTES:
            self._drain(length)
            self._send_json(413, self._err_body(
                "BODY_TOO_LARGE", f"body larger than {MAX_BODY_BYTES} bytes",
                "уменьшите артефакт или отправьте его частями"))
            return None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(400, self._err_body(
                "INVALID_JSON", f"JSON parse failed: {exc}",
                "тело запроса должно быть JSON-объектом, например {\"artifact\": {...}}"))
            return None
        if not isinstance(parsed, dict):
            self._send_json(400, self._err_body(
                "NOT_AN_OBJECT", "expected a JSON object",
                "верхний уровень тела — объект, не массив и не строка"))
            return None
        return parsed

    def _drain(self, length: int) -> None:
        """Прочитать и выбросить тело, которое мы отказались обрабатывать.

        Без этого клиент, продолжающий слать 512 КБ, ловит разрыв соединения
        вместо внятного ответа 413: мы ответили, не дочитав запрос.
        Ограничиваем объём, чтобы отказ не превращался в бесплатный
        исходящий канал для всех подряд.
        """
        remaining = min(length, 8 * 1024 * 1024)
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _send_html(self, html: str, cache_seconds: int = 0) -> None:
        # 03.12.2026: у шести страниц карты сайта не было canonical — краулер видел /article?ref=x,
        # /catalogs?utm=… как отдельные адреса. Вставляем один канонический адрес из пути запроса
        # (без query), если страница не задала свой и не просит noindex.
        headers = {"Cache-Control": f"public, max-age={int(cache_seconds)}"} if cache_seconds > 0 else None
        self._send(200, self._with_scan_link(self._with_canonical(html)).encode("utf-8"),
                   "text/html; charset=utf-8", headers)

    def _with_scan_link(self, html: str) -> str:
        """Ссылка на бесплатный скан на каждой странице, где её нет.

        03.12.2026: 20 из 31 страниц карты сайта (включая все пять SEO-страниц /mcp/*) не вели на /scan —
        читатель статьи про MCP не мог попробовать продукт. ref=<путь> показывает, какая страница приносит
        нажатия.
        """
        if 'href="/scan' in html:
            return html
        if 'name="robots"' in html and "noindex" in html:
            return html  # черновики не индексируются и CTA им не нужен
        ref = (self.path or "/").split("?", 1)[0].strip("/").replace("/", "-") or "home"
        cta = (f'<p style="margin:32px 0 8px;font-size:15px">'
               f'<a href="/scan?ref=cta-{ref}" style="font-weight:600">Scan your MCP server free →</a> '
               f'<span style="color:#667">three findings in 30 seconds, no account</span></p>')
        if "</body>" in html:
            return html.replace("</body>", cta + "</body>", 1)
        if "</html>" in html:
            return html.replace("</html>", cta + "</html>", 1)
        # 03.12.2026: /demo отдаётся фрагментом без </body> и </html> — дописываем в конец.
        return html + cta

    def _with_canonical(self, html: str) -> str:
        """Один канонический адрес на HTML-страницу. Свой canonical не трогаем, noindex не трогаем."""
        if 'rel="canonical"' in html or 'name="robots"' in html and "noindex" in html:
            return html
        if "</head>" not in html:
            return html
        path = (self.path or "/").split("?", 1)[0] or "/"
        return html.replace("</head>",
                            f'<link rel="canonical" href="{_base_url()}{path}"></head>', 1)

    def _send_json(
        self, status: int, body: Any, extra_headers: dict[str, str] | None = None
    ) -> None:
        if status >= 500:
            # Всплеск 5xx — единственный сигнал, что сервис «жив, но не работает».
            # Шлём не на каждый ответ, а одно сообщение за окно (см. alerts).
            try:
                from .alerts import alert_errors
                # путь и код — чтобы тревога говорила, где искать, а не только «есть 5xx»
                alert_errors(reason=f"{getattr(self, 'command', '?')} {getattr(self, 'path', '?')} → {status}")
            except Exception:  # noqa: BLE001 — алерт не должен ломать ответ
                pass
        self._send(
            status,
            json.dumps(body, ensure_ascii=False).encode(),
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # 02.12.2026: на страницах есть кнопки оплаты — без HSTS и frame-options
        # их можно подставить в чужой iframe, а соединение — понизить до HTTP.
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def serve(host: str = "127.0.0.1", port: int = 8080) -> None:
    """Поднять сервис. Блокирующий вызов — до Ctrl-C."""
    server = ThreadingHTTPServer((host, port), AttestHandler)
    free = AttestHandler.free_tier.daily_limit
    print(f"attest: http://{host}:{port}  {free} free checks per day")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
