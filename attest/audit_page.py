"""Публичная страница услуги: AI Agent Risk Audit."""

AUDIT_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Agent Risk Audit — 12 checks, 5 days, written report</title>
<meta name="description" content="A fixed-scope audit of one AI agent: budget caps, kill switch, artifact verification, signed mandate, logs and spend. 12 checks, written report in 5 working days, $499.">
<link rel="canonical" href="https://attest.rta.lat/agent-audit">
<meta property="og:type" content="website">
<meta property="og:title" content="AI Agent Risk Audit — 12 checks, 5 days, $499">
<meta property="og:description" content="One agent, twelve checks, a signed written report in five working days. Budget, kill switch, artifacts, mandate, logs, blast radius.">
<meta property="og:url" content="https://attest.rta.lat/agent-audit">
<meta property="og:image" content="https://attest.rta.lat/og.png">
<meta name="twitter:card" content="summary_large_image">
<style>
:root{--bg:#0b0d12;--ink:#e8e6df;--mut:#9aa0ad;--gold:#d9b26a;--line:#232735;--card:#12151d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,-apple-system,'Segoe UI',sans-serif}
.wrap{max-width:860px;margin:0 auto;padding:56px 22px 80px}
.k{color:var(--gold);letter-spacing:.14em;text-transform:uppercase;font-size:12px}
h1{font-size:clamp(30px,5vw,52px);line-height:1.08;margin:14px 0 10px;letter-spacing:-.02em}
.sub{color:var(--mut);font-size:18px;max-width:640px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:28px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.card b{display:block;margin-bottom:4px}
.price{display:flex;align-items:baseline;gap:12px;margin:26px 0 6px}
.price .n{font-size:44px;font-weight:800}
.price .p{color:var(--mut)}
ul{padding-left:18px}li{margin:6px 0;color:var(--ink)}
.note{color:var(--mut);font-size:14px;border-left:2px solid var(--line);padding-left:12px;margin:22px 0}
a.btn{display:inline-block;background:var(--gold);color:#17130a;font-weight:700;text-decoration:none;padding:14px 22px;border-radius:12px;margin-top:10px}
small{color:var(--mut)}
table{width:100%;border-collapse:collapse;margin:14px 0;font-size:15px}
td,th{border-bottom:1px solid var(--line);padding:8px 6px;text-align:left;vertical-align:top}
</style>
</head>
<body>
<div class="wrap">
  <div class="k">Attest · fixed-scope service</div>
  <h1>AI Agent Risk Audit</h1>
  <p class="sub">One agent, twelve checks, a written report in five working days.
  65% of organisations reported at least one security incident caused by an AI agent
  in the past year (<a href="https://kiteworks.com/cybersecurity-risk-management/ai-agent-security-incidents-2026" rel="noopener">Kiteworks, April 2026</a>).
  This audit tells you what your agent can do before it does it.</p>

  <div class="price"><span class="n">$499</span><span class="p">one agent · one report · one round of questions</span></div>
  {_benchmark_line()}

  <div class="grid">
    <div class="card"><b>Budget</b>Can the agent spend money, and what caps it per call and per day?</div>
    <div class="card"><b>Kill switch</b>Can you stop it without killing the host or losing the audit trail?</div>
    <div class="card"><b>Artifacts</b>Is there an output you can verify after the fact — hash, signature, schema?</div>
    <div class="card"><b>Mandate</b>Is the allowed action written down and signed, or implied by a prompt?</div>
    <div class="card"><b>Logs and spend</b>Can you prove what it did and what it cost, per task?</div>
    <div class="card"><b>Blast radius</b>What breaks if the model is wrong, and how far does it spread?</div>
  </div>

  <h2>What you get</h2>
  <ul>
    <li>A 6–10 page report: findings with severity, evidence (tool names, config lines), and a fix order.</li>
    <li>A one-page summary for the board or the investment committee.</li>
    <li>Signed, verifiable report hash — anyone can check it was not edited after the fact
    (<a href="/.well-known/attest-report-key.json">public key</a>, no access to us needed).</li>
    <li>One round of written questions after delivery.</li>
  </ul>
  <p class="note">Not ready to commit? <a href="/agent-audit/sample.pdf">Read a real report first</a> —
  the same twelve checks on a public MCP endpoint, names withheld: seven pages, with the tool inventory
  and the declared price of every spending tool. The paid audit adds the deployment review,
  the period of logs and one round of questions.
  <a href="/agent-audit/sample.pdf.sig.json">The sample is signed</a> — check it against the
  <a href="/.well-known/attest-report-key.json">public key</a>; the same signature ships with every paid report.</p>

  <h2>How it runs</h2>
  <table>
    <tr><th>Day</th><th>What happens</th></tr>
    <tr><td>0</td><td>You send the agent's tool list (MCP <code>tools/list</code> export or docs), the model, and how it is deployed.</td></tr>
    <tr><td>1–3</td><td>Twelve checks: inventory, permissions, budget, stop path, receipts, logs, data access, dependencies.</td></tr>
    <tr><td>4–5</td><td>Report, fix order, call or written Q&amp;A.</td></tr>
  </table>

  <p class="note">The receipt checks in this audit come from the same work that shaped Calends v1.73 —
  per-member collection receipts, credited as <a href="https://calends.date/en/c/maxim/" rel="noopener">contributor No. 0006</a>.</p>

  <p class="note">No access to production keys or customer data needed. If the evidence is not enough
  for a verdict, the report says so instead of guessing — the same rule the verifier uses.</p>

  <a class="btn" href="mailto:maxim.pkk@gmail.com?subject=AI%20Agent%20Risk%20Audit&body=Agent%20name%3A%0ATool%20list%20(export%20or%20docs)%3A%0ADeployment%3A%0ADeadline%3A">Start an audit — email the intake</a>
  <p><small>Fixed price $499, paid before delivery. No subscription. Report is software-scale, not a penetration test or a legal opinion.
  Prefer to pay first? <a href="https://nidhipati.ailegal.legal/buy?product=agent-risk-audit-499">$499 by card</a> — the intake email follows the payment.</small></p>

  <p><small><a href="/">← attest</a> · <a href="/scan?ref=agent-audit">free scan</a> · <a href="/catalogs">MCP catalogs</a></small></p>
</div>
</body>
</html>"""


def _benchmark_line() -> str:
    """Строка с живым замером: цифры берём из data/benchmark.json, а не пишем руками."""
    import json
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "data" / "benchmark.json"
    try:
        s = json.loads(path.read_text(encoding="utf-8"))["summary"]
    except Exception:  # noqa: BLE001 — нет данных, страница живёт без строки
        return ""
    if not s.get("reachable"):
        return ""
    return (f'<p class="note">Of {s["attempted"]} public MCP servers we tried, {s["reachable"]} answered — '
            f'and {s["pct_no_receipt"]} of those declare no receipt, {s["pct_no_kill"]} no stop switch. '
            f'<a href="/benchmark">See the benchmark</a> — names withheld, method published.</p>')


def audit_page() -> str:
    # Шаблон — обычная строка (CSS с фигурными скобками), поэтому подстановка после сборки.
    return AUDIT_HTML.replace("{_benchmark_line()}", _benchmark_line())
