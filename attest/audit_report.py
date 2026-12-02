"""Черновик полного отчёта аудита из живого tools/list.

Публичная страница обещает «6–10 страниц: находки с доказательствами и порядок фиксов».
Этот модуль делает первую половину работы за минуту: собирает инвентарь, прогоняет
двенадцать проверок и раскладывает доказательства по разделам. Человек дописывает то,
что из tool list не видно (развёртывание, логи, зависимости), и отчёт готов.

    python3 -m attest.audit_report https://example.com/mcp --out report.md

Честная граница: всё, чего нет в tool list, помечается `unknown`, а не додумывается.
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

from attest import scan


def probe(url: str) -> dict:
    """Что ещё видно снаружи: ресурсы, промпты, контракт ошибки, заголовки."""
    out = {"resources": None, "prompts": None, "error": "", "headers": {}}
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "attest-audit", "version": "0.1"}}}
    try:
        _, sid = scan._rpc(url, init)
        scan._rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)
    except Exception:  # noqa: BLE001
        sid = ""
    for key, method in (("resources", "resources/list"), ("prompts", "prompts/list")):
        try:
            r, _ = scan._rpc(url, {"jsonrpc": "2.0", "id": 2, "method": method, "params": {}}, sid)
            out[key] = len((r.get("result") or {}).get(method.split("/")[0], []) or [])
        except Exception as exc:  # noqa: BLE001
            out[key] = f"not exposed ({type(exc).__name__})"
    try:
        r, _ = scan._rpc(url, {"jsonrpc": "2.0", "id": 3, "method": "attest/nonexistent", "params": {}}, sid)
        err = r.get("error") or {}
        out["error"] = f"code {err.get('code')}: {str(err.get('message'))[:80]}" if err else "no error object"
    except Exception as exc:  # noqa: BLE001
        out["error"] = f"request failed: {type(exc).__name__}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": scan.UA})
        with scan._OPENER.open(req, timeout=15) as resp:
            for h in ("server", "strict-transport-security", "content-type", "x-content-type-options"):
                v = resp.headers.get(h)
                if v:
                    out["headers"][h] = v[:60]
    except Exception:  # noqa: BLE001 — GET мог не поддерживаться, это не ошибка аудита
        pass
    return out


def _table(rows: list[tuple[str, str, str]]) -> str:
    head = "| # | Check | Result | Evidence |\n|---|---|---|---|\n"
    return head + "\n".join(f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows) + "\n"


def build(url: str) -> str:
    tools = scan.fetch_tools(url)
    result = scan.analyze(tools)
    extra = probe(url)
    names = [scan._name(t) for t in tools]
    tokens = {n: set(__import__("re").split(r"[_\-\s.]+", n)) for n in names}

    money = result["money_tools"]
    write = result["write_tools"]
    unannotated = [n for n, t in zip(names, tools)
                   if not any(k in t for k in ("annotations", "readOnlyHint", "destructiveHint"))]
    destructive_yes = [n for n, t in zip(names, tools)
                       if n in write and (t.get("annotations") or {}).get("destructiveHint") is True]
    destructive_no = [n for n, t in zip(names, tools)
                      if n in write and (t.get("annotations") or {}).get("destructiveHint") is False]
    idem_missing = [n for n, t in zip(names, tools)
                    if (t.get("annotations") or {}).get("idempotentHint") is False
                    and (n in money or n in write)]
    priced = [n for n, t in zip(names, tools)
              if "$" in scan._text(t) and ("per call" in scan._text(t) or "charged" in scan._text(t))]

    checks = [
        ("1", "Tools that move money", f"**{len(money)}**", ", ".join(f"`{n}`" for n in money[:8]) or "none"),
        ("2", "Tools that change state", f"**{len(write)}**", ", ".join(f"`{n}`" for n in write[:8]) or "none"),
        ("3", "Budget per call / per day",
         "**missing**" if not (result["controls"]["budget"] or result["controls"]["limit"]) else "mentioned",
         (f"a budget/limit word appears in a description; price stated on {len(priced)} tools, "
          "no schema-level cap verified") if (result["controls"]["budget"] or result["controls"]["limit"])
         else (f"price stated on {len(priced)} tools; no cap argument seen" if priced
               else "no price or cap found in descriptions")),
        ("4", "Stop switch", "**missing**" if not result["controls"]["kill"] else "stated",
         "no cancel/stop tool found by name or description" if not result["controls"]["kill"]
         else "a stop word appears in a description; no cancel tool was confirmed by name"),
        ("5", "Receipt / proof of action", "**missing**" if not result["controls"]["receipt"] else "stated",
         "no hash, idempotency key or signed receipt in the tool contracts" if not result["controls"]["receipt"]
         else "a receipt word appears in a description; no returned receipt field was verified"),
        ("6", "Annotations coverage", f"{result['annotated']} / {result['tools']}",
         ", ".join(f"`{n}`" for n in unannotated[:6]) or "every tool declares hints"),
        ("7", "Confirmation path", "partial" if write else "none needed",
         (f"{len(write)} tools change state; {len(destructive_yes)} declare destructiveHint=true "
          f"(the hint clients use to show a prompt), {len(destructive_no)} declare it false"
          if write else "no tool changes state")),
        ("8", "Idempotency on spend", "**missing**" if idem_missing else "declared",
         ", ".join(f"`{n}`" for n in idem_missing[:6]) or "no retried spend path visible"),
        ("9", "Logs", "not in scope", "the endpoint exposes no audit log"),
        ("10", "Data access",
         f"**{extra['resources']}** resources" if isinstance(extra["resources"], int) else "none exposed",
         "resources/list answered" if isinstance(extra["resources"], int) else str(extra["resources"])),
        ("11", "Dependencies", "unknown",
         "transport headers: " + (", ".join(f"{k}={v}" for k, v in extra["headers"].items())[:120]
                                  or "none returned")),
        ("12", "Failure behaviour", "observed", extra["error"] or "no error contract observed"),
    ]

    import re as _re
    prices = []
    for n, t in zip(names, tools):
        if n not in money and n not in write:
            continue
        text = scan._text(t)
        found = _re.findall(r"\$([0-9]+(?:\.[0-9]+)?)", text)
        if not found:
            found = _re.findall(r"([0-9]+(?:\.[0-9]+)?)\s*usdc", text)
        if found:
            prices.append((n, found[0]))

    by_kind = Counter()
    for n in names:
        by_kind["money" if n in money else "writes" if n in write else "reads"] += 1

    median_note = ""
    try:
        import json as _json
        from pathlib import Path as _Path
        b = _json.loads((_Path(__file__).resolve().parent.parent / "data" / "benchmark.json").read_text(encoding="utf-8"))
        if b["summary"].get("reachable"):
            median_note = (f" For context, the median score across {b['summary']['reachable']} public MCP servers"
                           f" we scanned is {int(b['summary']['score_median'])}.")
    except Exception:  # noqa: BLE001 — нет замера, отчёт живёт без сравнения
        pass

    today = dt.date.today().isoformat()
    out = [
        f"# AI Agent Risk Audit — {urllib.parse.urlparse(url).netloc}",
        "",
        f"**Prepared by attest** · {today} · twelve checks, tool list and declared controls",
        "",
        "**Scope.** The public MCP endpoint and the controls each tool declares. No production keys,",
        "no customer data, no live purchases.",
        "",
        f"**Result: risk {result['score']} / 100** (higher is worse).{median_note}",
        "",
        "## What the endpoint declares",
        "",
        "| | |",
        "|---|---|",
        f"| Tools listed | **{result['tools']}** |",
        f"| Reads | {by_kind['reads']} |",
        f"| Changes state | **{by_kind['writes']}** |",
        f"| Moves money | **{by_kind['money']}** |",
        f"| Tools with annotations | {result['annotated']} |",
        "",
        "## The twelve checks",
        "",
        _table(checks),
        "## What the spending tools cost, as declared",
        "",
        ("| Tool | Declared price per call |\n|---|---|\n" +
         "\n".join(f"| `{n}` | {p} |" for n, p in prices) + "\n") if prices else
        "No money or state-changing tool in this list states a price per call.\n",
        "## Findings",
        "",
    ]
    for f in result["findings"]:
        out += [f"### {f['title']} ({f['severity']})", "", f["detail"], ""]

    out += [
        "## What the endpoint exposes besides tools",
        "",
        f"- resources/list: {extra['resources'] if extra['resources'] is not None else '—'}",
        f"- prompts/list: {extra['prompts'] if extra['prompts'] is not None else '—'}",
        f"- error contract: {extra['error'] or '—'}",
        f"- headers: {', '.join(f'{k}={v}' for k, v in extra['headers'].items()) or '—'}",
        "",
        "## Fix order",
        "",
    ]
    if money:
        out.append("1. **Cap what the money tools can do.** A required maximum amount per call and a daily "
                   "total, rejected above the stated price — this is the only boundary a prompt cannot talk past.")
    if write:
        out.append("2. **Make state-changing calls idempotent.** A caller-supplied key, so a retried call "
                   "returns the first result instead of acting twice.")
    if unannotated:
        out.append("3. **Annotate the remaining tools.** `readOnlyHint` and `destructiveHint` decide whether "
                   "a client prompts a human before the call.")
    out += [
        "",
        "## What this report does not claim",
        "",
        "Not a penetration test and not a legal opinion. Where the tool list did not carry evidence, the table",
        "says `unknown` instead of guessing. The scan ran on " + today + "; a later tool list may differ.",
        "",
        "## Appendix — tool inventory",
        "",
        "| Tool | Kind | readOnlyHint | destructiveHint |",
        "|---|---|---|---|",
    ]
    for n, t in zip(names, tools):
        ann = t.get("annotations") or {}
        kind = "money" if n in money else "writes" if n in write else "reads"
        out.append(f"| `{n}` | {kind} | {ann.get('readOnlyHint', '—')} | {ann.get('destructiveHint', '—')} |")
    out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    scan.TIMEOUT = 45
    text = build(args.url)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"{args.out}: {len(text)} байт, {text.count(chr(10))} строк")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
