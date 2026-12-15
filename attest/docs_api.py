"""`/docs/api` — API одной страницей: эндпоинты, лимиты, ошибки, curl.

Зачем. `/docs` объясняет, что доказывает квитанция, но не даёт ни одной команды
`curl`, ни лимитов, ни формата ошибок. Агент (и человек, который его настраивает)
упирается в догадки — а догадки стоят вызовов из бесплатной квоты.

Источник истины по адресам — `openapi.json`; тест сверяет, что каждый путь из
схемы есть на этой странице.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: Что не попадает в openapi.json, но обязано быть в документации: JSON-RPC и
#: человеческие страницы оплаты.
EXTRA_ENDPOINTS = {
    "POST /api/scan": "scan a public MCP server: JSON {\"url\": \"https://…\"} → tools/list flags "
                      "(400 with error text when the server does not answer tools/list)",
    "GET /health": "service status + whether the alert webhook is configured",
    "GET /stats": "free-tier usage for your client: limit, used, remaining",
    "POST /mcp": "MCP 2026-07-28 (JSON-RPC): tools/list, tools/call — verify_artifact, verify_artifact_batch",
    "POST /api/free-scan": "free spend scan: email + CSV (≤200 KB), written reply in one business day",
    "GET /verify-receipt": "human page: paste a receipt, see whether it verifies",
    "GET /refund": "human page: refund policy — when, how to ask, how the money comes back",
    "GET /docs/scan/sample.csv": "synthetic spend log for testing /api/free-scan (six rows, one duplicate)",
    "GET /pay": "human page: pay 99 USDC from any wallet, token issued in the same response",
    "POST /verify": "verify one artifact: JSON {artifact, schema?, source?} → verdict, trust score and "
                    "Ed25519 signature; 5 checks a day free per client, then 402 with the ways forward",
    "POST /verify-offline": "same check with no network round-trip on our side: the page at /verify-offline "
                            "runs the public-key check in your browser",
    "POST /api/receipt/issue": "issue a signed payment receipt: chain facts in, Ed25519-signed receipt out",
    "POST /api/receipt/verify": "verify a payment receipt without trusting this service — no network is used",
    "GET /api/funnel": ("the numbers we watch ourselves: views by channel, free scans, "
                        "and api_402_responses (402s to any client that hit its free limit — "
                        "not a count of humans who saw a paywall)"),
    "GET /metrics": "counters as JSON (requests, verdicts, feedback) — the same numbers /api/funnel shows",
    "POST /log/register": "append a statement to the transparency log (inclusion proof returned)",
    "GET /log/head": "current log head: size, root, timestamp and signature — one object to compare against",
    # 29.11.2026: эти ручки работали, но в справочнике их не было — интегратор шёл читать исходник.
    "POST /api/audit-intent": "заявка на аудит из формы: пишет лид, отвечает 200 без списания",
    "POST /api/eu-ai-act/order": "заказ пакета EU AI Act: лид + ссылка на страницу товара",
    "POST /api/mcp-security/order": "заказ MCP security pass: лид, без оплаты на этом шаге",
    "POST /api/proof-of-place/build": "собрать proof-of-place по публичному артефакту",
    "POST /api/proof-of-place/order": "заказ proof-of-place: лид и параметры, оплата отдельно",
    "POST /api/trust-desk/order": "заказ Agent Trust Desk: лид, дальше переписка вручную",
    "POST /deny": "записать отказ агента в прозрачный журнал: reason, policy_id, artifact_hash; "
                  "401 для неверного ключа, 402 при исчерпанной бесплатной квоте",
}

LIMITS = [
    ("Free checks", "5 per day per client, no signup"),
    ("Per call, paid", "$0.005 USDC over x402 (Base)"),
    ("30 days", "99 USDC (India: 49 USDC)"),
    ("Request body", "512 KB maximum for /verify"),
    ("Rate", "__SCAN_PER_HOUR__ scans per hour per IP; 429 with `Retry-After` and `code: RATE_LIMITED`"),
]

ERRORS = [
    ("400", "тело не разобрано; ничего не списано. Поля: `error` (текст), `code` (`INVALID_JSON` / "
            "`NOT_AN_OBJECT` / `ARTIFACT_REQUIRED` / `RECEIPT_REQUIRED` / `EMAIL_REQUIRED` / `BAD_LENGTH` / `RECEIPT_REJECTED` / `TRANSFER_REJECTED` — что именно поправить), `retryable: false`, "
            "`hint` — что именно исправить"),
    ("402", "free limit reached. Body carries `free_remaining: 0`, `resets_at`, and three ways forward: "
            "`free_pack` (100 checks/30 days), `human_review` (one artifact, free), `pay_human` (99 USDC)"),
    ("401", "`error: invalid or expired API key` — ключ неверный или истёк; `buy` ведёт на /pay. "
            "Квота не тронута, повтор с тем же ключом бесполезен"),
    ("405", "метод не тот: например, GET на /mcp или POST на страницу-витрину. "
            "В ответе `error` называет правильный способ вызова"),
    ("409", "`error: this transaction was already used` — этот tx уже дал ключ/квитанцию; "
            "вторая выдача за ту же оплату не делается"),
    ("413", "`code: BODY_TOO_LARGE` — body larger than the limit; уменьшите артефакт, квота не тронута"),
    ("429", "rate limited — `Retry-After` в секундах, `retryable: true`; повторять после паузы, а не сразу"),
    ("404", "путь не существует. Поля: `error`, `code: NOT_FOUND`, `retryable: false`, `hint`, `path`. "
            "Для примеров data-rescue: `SAMPLE_NOT_FOUND` (404, `no-store` — ошибка не кэшируется) и "
            "`SAMPLE_UNAVAILABLE` (503 — файл есть в списке, но не читается на этом хосте)"),
    ("422", "тело разобрано, но не проходит валидацию (например, нет `email` у /api/free-scan). "
            "Поля ошибки называют конкретное место — исправьте и повторите"),
    ("500", "`code: STORAGE_FAILED`, `retryable: true` — внутренний текст не раскрывается; "
            "детали в логах по `X-Request-ID`. internal — пришлите `X-Request-ID`, по нему находим запрос"),
    ("500", "`DELIVERY_FAILED` — платёж принят, но выдача упала; повтор с тем же заголовком оплаты "
            "бесплатен (`paid: true`, `retryable: true`)"),
    ("404", "`FILE_UNAVAILABLE` / `STATUS_UNAVAILABLE` — запрошенного файла или статуса нет; "
            "это не 5xx и повтор не поможет"),
    ("502", "`error: payment provider: …` — карточный провайдер не ответил; оплата не прошла, "
            "повторите позже или заплатите USDC"),
    ("503", "сервис временно не может выполнить шаг: `payment is not configured` (нет кошелька), "
            "`could not check the chain` (RPC недоступен) или карточный провайдер не включён. "
            "Квота не тронута; `Retry-After` нет — это конфигурация, а не нагрузка"),
]

CURL = [
    ("Scan a public MCP server", """curl -s -X POST https://attest.rta.lat/api/scan \\
  -H 'content-type: application/json' \\
  -d '{"url": "https://your-mcp.example/rpc"}'"""),
    ("Transparency log head", """curl -s https://attest.rta.lat/log/head"""),
    ("Free spend scan (short CSV)", """curl -s -X POST https://attest.rta.lat/api/free-scan \\
  -H 'content-type: application/json' \\
  -d '{"email":"YOUR_EMAIL","csv":"date,amount,asset,payee,tx_hash\\n2026-11-01,0.42,USDC,api.vendor.example,0xaaa\\n"}'"""),
# 29.11.2026: `you@example.com` в примере Cloudflare заменял на «[email protected]» — копипаста
# давала невалидный адрес. Плейсхолдер без «@» маскировка не трогает.
    ("Verify a receipt without trusting us", """curl -s -X POST https://attest.rta.lat/api/receipt/verify \\
  -H 'content-type: application/json' \\
  -d '{"receipt": {"paste": "the receipt from /api/receipt/issue"}}'"""),
    ("Verify an artifact", """curl -s -X POST https://attest.rta.lat/verify \\
  -H 'content-type: application/json' \\
  -d '{"artifact": {"findings": [{"id": "f1", "title": "checked the schema"}]}}'"""),
    ("List MCP tools", """curl -s -X POST https://attest.rta.lat/mcp \\
  -H 'content-type: application/json' \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'"""),
    ("Call a tool over MCP", """curl -s -X POST https://attest.rta.lat/mcp \\
  -H 'content-type: application/json' \\
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"verify_artifact","arguments":{"artifact":{"findings":[]}}}}'"""),
    ("Pay per call (x402)", """# 402 → pay 0.005 USDC on Base → retry with the header
curl -s -X POST https://attest.rta.lat/verify \\
  -H 'content-type: application/json' \\
  -H "X-PAYMENT: <payment payload>" \\
  -d '{"artifact": {"findings": []}}'"""),
]

# 03.12.2026: два примера при копипасте упирались в 400, хотя выглядели готовыми:
# `YOUR_EMAIL` отклоняется как EMAIL_REQUIRED, а `{...}` в x402 — не JSON вовсе. Пояснения под блоком.
CURL_NOTES = {
    "Free spend scan (short CSV)": "Replace YOUR_EMAIL with your own address: the placeholder is rejected "
                                   "with 400 EMAIL_REQUIRED — the address is where the report is sent.",
    "Scan a public MCP server": "https://your-mcp.example/rpc is a placeholder; an unresolvable host returns "
                                "400 host does not resolve.",
    "Verify a receipt without trusting us": "A placeholder receipt gets 200 with verdict malformed — paste the "
                                            "object returned by /api/receipt/issue.",
    "Pay per call (x402)": "Without the X-PAYMENT header this is a free call (200); the 402 challenge appears "
                           "only when the paid rail is enabled.",
}


def openapi_paths() -> list[str]:
    try:
        data = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for path, ops in (data.get("paths") or {}).items():
        for method in ops:
            out.append(f"{method.upper()} {path}")
    return sorted(out)


def limits_from_code() -> list[tuple[str, str]]:
    """Лимиты из констант: 256 КБ было вписано руками, а сервис принимает 512 КБ.

    29.11.2026: занижённый лимит — не ложь клиенту, но и не правда: интегратор режет тело
    до 256 КБ без причины. Числа должны приходить из кода, как и на /docs/scan.
    """
    from .service import DEFAULT_FREE_DAILY, MAX_BODY_BYTES, AttestHandler

    kb = MAX_BODY_BYTES // 1024
    rows = [(k, v) for k, v in LIMITS]
    fixed = []
    for key, value in rows:
        if key == "Free checks":
            value = f"{DEFAULT_FREE_DAILY} per day per client, no signup"
        elif key == "Request body":
            value = f"{kb} KB maximum for /verify"
        elif key == "Rate":
            value = value.replace("__SCAN_PER_HOUR__", str(AttestHandler.SCAN_PER_HOUR))
        fixed.append((key, value))
    return fixed


def page_html(limits: list[tuple[str, str]] | None = None) -> str:
    schema_rows = "".join(
        f"<tr><td><code>{p}</code></td><td>см. <a href='/openapi.json'>openapi.json</a></td></tr>"
        for p in openapi_paths())
    extra_rows = "".join(
        f"<tr><td><code>{path}</code></td><td>{desc}</td></tr>"
        for path, desc in EXTRA_ENDPOINTS.items())
    limit_rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>"
                         for k, v in (limits or limits_from_code()))
    error_rows = "".join(f"<tr><td><code>{code}</code></td><td>{text}</td></tr>"
                         for code, text in ERRORS)
    curl_blocks = "".join(
        f"<h3>{title}</h3><pre><code>{body}</code></pre>"
        + (f"<p class=\"s\">{CURL_NOTES[title]}</p>" if title in CURL_NOTES else "")
        for title, body in CURL)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>attest API — endpoints, limits, errors, curl | attest</title>
<meta name="description" content="attest API in one page: verify artifacts, MCP tools over JSON-RPC, free limits, x402 pricing, error contract and copy-paste curl examples.">
<link rel="canonical" href="https://attest.rta.lat/docs/api">
<meta property="og:type" content="website">
<meta property="og:title" content="attest API — endpoints, limits, errors, curl">
<meta property="og:description" content="One page: verify, MCP tools, limits, x402 pricing and the error contract, with commands you can paste.">
<meta property="og:url" content="https://attest.rta.lat/docs/api">
<meta name="twitter:card" content="summary">
<style>
 body{{margin:0;background:#0b0d10;color:#e6e6e6;font:16px/1.65 ui-sans-serif,system-ui,sans-serif}}
 main{{max-width:760px;margin:0 auto;padding:40px 20px 80px}}
 h1{{font-size:30px;margin:0 0 6px}} h2{{font-size:20px;margin:32px 0 10px}}
 h3{{font-size:16px;margin:20px 0 6px;color:#a9b4c0}}
 a{{color:#7fd1b9}} code{{background:#171b21;padding:2px 5px;border-radius:4px;font-size:.92em}}
 pre{{background:#12161c;border:1px solid #232a33;border-radius:8px;padding:12px 14px;overflow:auto}}
 pre code{{background:none;padding:0;font-size:13px}}
 table{{border-collapse:collapse;width:100%;font-size:14.5px;margin:10px 0}}
 th,td{{border:1px solid #232a33;padding:8px 10px;text-align:left;vertical-align:top}}
 th{{background:#141920;color:#8b97a4}} .s{{color:#8b97a4}}
</style></head><body><main>
<h1>API in one page</h1>
<p class="s">Verify an artifact, call the MCP tools, know the limits and the error shape before you write code.</p>

<h2>Endpoints</h2>
<table><tr><th>Path</th><th>Notes</th></tr>{schema_rows}{extra_rows}</table>

<h2>Limits</h2>
<table><tr><th>What</th><th>Value</th></tr>{limit_rows}</table>
<p class="s">Free limit is per client, not per key: five checks a day cover integration, then either a paid
call or the free 100-check pack (<code>/start</code>). Money is never taken without a payment header.</p>

<h2>Errors</h2>
<table><tr><th>Status</th><th>What it means</th></tr>{error_rows}</table>
<p class="s">A <code>402</code> is not a dead end: the body names three ways forward, and one of them is free.</p>

<p><b>Just need one scan?</b> <a href="/scan?ref=docs-api">use the free scan page</a> — no JSON, no key.</p>

<h2>Copy-paste examples</h2>
{curl_blocks}

<h2>Verify without trusting us</h2>
<p>Every paid verdict is Ed25519-signed. <a href="/verify-offline">/verify-offline</a> checks it in the
browser with no network calls; <code>conformance/receipt-vectors.json</code> (CC0) lets your own code
disagree with ours and be right about it.</p>
<p class="s">Machine-readable: <a href="/openapi.json">openapi.json</a> ·
<a href="/llms.txt">llms.txt</a> · <a href="/docs">what a receipt proves</a></p>
</main></body></html>"""
