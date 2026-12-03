"""Публичный замер: что публичные MCP-серверы объявляют о деньгах.

Данные — из `benchmark.py` (живые `tools/list`), файл `data/benchmark.json`.
Страница читает файл при каждом запросе: обновили замер — обновилась страница.
Имена серверов не публикуются, только распределения: обвинять по одному домену
на основании tool list — не наше право.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "benchmark.json"


def _pct(part: int, total: int) -> str:
    return f"{round(100 * part / total)}%" if total else "—"


def benchmark_page() -> str:
    if not DATA.is_file():
        return ("<!doctype html><meta charset=utf-8><title>Benchmark — soon</title>"
                "<p>Benchmark is being collected.</p>")
    d = json.loads(DATA.read_text(encoding="utf-8"))
    s = d["summary"]
    n = s["reachable"]
    rows = [
        ("Servers scanned", f"{s['attempted']}"),
        ("Reachable and answered", f"{n}"),
        ("Median tool count", f"{int(s['tools_median'])}"),
        ("Move money", f"{s['with_money']} · {s['pct_money']}"),
        ("Change state", f"{s['with_write']} · {s['pct_write']}"),
        ("No annotations at all", f"{s['no_annotations']} · {s['pct_no_annotations']}"),
        ("No budget or limit word", f"{s['no_budget']} · {s['pct_no_budget']}"),
        ("No stop switch", f"{s['no_kill']} · {s['pct_no_kill']}"),
        ("No receipt or proof", f"{s['no_receipt']} · {s['pct_no_receipt']}"),
        ("Risk score 50+", f"{s['score_over_50']} · {s['pct_over_50']}"),
    ]
    table = "\n".join(f"<tr><td>{html.escape(a)}</td><td><b>{html.escape(b)}</b></td></tr>"
                      for a, b in rows)
    bars = "".join(
        f'<div class="bar"><span class="lbl">{html.escape(label)}</span>'
        f'<span class="track"><span class="fill" style="width:{val}%"></span></span>'
        f'<span class="num">{val}%</span></div>'
        for label, val in (("move money", int(s["pct_money"].rstrip("%") or 0)),
                           ("change state", int(s["pct_write"].rstrip("%") or 0)),
                           ("no receipt", int(s["pct_no_receipt"].rstrip("%") or 0)),
                           ("no stop switch", int(s["pct_no_kill"].rstrip("%") or 0)),
                           ("no budget word", int(s["pct_no_budget"].rstrip("%") or 0))))
    examples = [x for x in d["servers"] if x["money"] > 0][:3]
    ex_html = "".join(
        f"<li>A server with {x['tools']} tools, {x['money']} of them moving money, "
        f"{x['write']} changing state, and no receipt in the tool contract.</li>"
        for x in examples)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>What public MCP servers declare about money — attest benchmark</title>
<meta name="description" content="We scanned {s['attempted']} public MCP servers from the official registry: how many move money, change state, and declare a cap, a stop switch or a receipt.">
<link rel="canonical" href="https://attest.rta.lat/benchmark">
<meta property="og:type" content="article">
<meta property="og:title" content="What {s['attempted']} public MCP servers declare about money">
<meta property="og:description" content="Scanned {s['attempted']}; {s['pct_no_receipt']}% declare no receipt, {s['pct_no_kill']}% no stop switch, {s['pct_no_budget']}% no budget. Names withheld, method published.">
<meta property="og:url" content="https://attest.rta.lat/benchmark">
<meta property="og:image" content="https://attest.rta.lat/og.png">
<meta name="twitter:card" content="summary_large_image">
<style>
body{{margin:0;background:#0d1117;color:#e6edf3;font:16px/1.6 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:820px;margin:0 auto;padding:44px 20px}}
h1{{font-size:30px;line-height:1.25;margin:0 0 10px}}
p.sub{{color:#9aa4b2;margin:0 0 26px}}
table{{border-collapse:collapse;width:100%;margin:18px 0}}
td{{border-bottom:1px solid #26303d;padding:8px 4px}}
.bar{{display:flex;align-items:center;gap:10px;margin:6px 0}}
.bar .lbl{{width:150px;color:#9aa4b2;font-size:14px}}
.bar .track{{flex:1;background:#161b22;border-radius:6px;height:14px;overflow:hidden}}
.bar .fill{{display:block;height:100%;background:#d4a24e}}
.bar .num{{width:44px;text-align:right;color:#d4a24e;font-weight:600}}
b{{color:#d4a24e}}
a.cta{{display:inline-block;background:#d4a24e;color:#0d1117;font-weight:600;padding:11px 18px;border-radius:8px;text-decoration:none;margin:10px 8px 0 0}}
small{{color:#6e7781}}
</style></head>
<body><main>
<h1>What public MCP servers declare about money</h1>
<p class="sub">We tried {s['attempted']} servers from the official MCP registry; {n} answered a live
<code>tools/list</code>, and every percentage below is computed on those {n}. Same twelve controls
we use in an audit. Names withheld on purpose — the point is the
distribution, not one company.</p>
{bars}
<table>{table}</table>
<h2>What the numbers mean</h2>
<p>Every server above answered a real <code>tools/list</code>. A tool that moves money is a tool whose
name states a payment, withdrawal, refund or purchase. “No budget word” means nothing in the tool
descriptions states a cap — not that the account has none; that boundary lives outside the tool list,
and an audit asks for it.</p>
<h2>Three anonymised examples</h2>
<ul>{ex_html}</ul>
<h2>Limits of this benchmark</h2>
<p>Only what the endpoint declares. A silent tool list, a hidden server-side cap or a receipt added in
the transport are invisible here and marked <code>unknown</code> rather than counted as a failure.
Sample: the first {s['attempted']} reachable entries of the registry at collection time,
{ n } of which answered. Re-run on {html.escape(str(d.get('collected', 'the same day')))}.</p>
<p><a class="cta" href="/scan?ref=benchmark">Scan your own server — free</a>
<a class="cta" href="/agent-audit?ref=benchmark">Full audit, $499</a></p>
<p><small>Raw numbers, no host names, CC0: <a href="/benchmark.json">benchmark.json</a>. Method: same twelve checks as the <a href="/agent-audit/sample.pdf">sample report</a>.
No customer data, no production keys, no live purchases.</small></p>
</main></body></html>"""


if __name__ == "__main__":
    print(benchmark_page())
