#!/usr/bin/env python3
"""Примеры из /docs/api — не картинка, а рабочие запросы.

29.11.2026: страница обещает curl-примеры; я их проверял руками один раз. Теперь это команда:
берём известные примеры (verify и mcp tools/list), выполняем и требуем поля, которые обещаны.

    python3 scripts/smoke_docs_api_examples.py            # прогон
    python3 scripts/smoke_docs_api_examples.py --base http://127.0.0.1:8185
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

VERIFY_BODY = {"artifact": {"findings": [{"id": "f1", "title": "checked the schema"}]}}
MCP_BODY = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


def post(url: str, payload: dict, timeout: int = 25) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "attest-docs-smoke/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except ValueError:
            return e.code, {}


def check(base: str, post_fn=post) -> list[str]:
    problems: list[str] = []
    code, body = post_fn(f"{base}/verify", VERIFY_BODY)
    if code != 200:
        problems.append(f"/verify: HTTP {code}")
    else:
        for field in ("verdict", "trust_score", "attestation"):
            if field not in body:
                problems.append(f"/verify: нет поля {field} (пример в документации его обещает)")
    code, body = post_fn(f"{base}/mcp", MCP_BODY)
    if code != 200:
        problems.append(f"/mcp tools/list: HTTP {code}")
    else:
        tools = ((body.get("result") or {}).get("tools") or [])
        if not tools:
            problems.append("/mcp tools/list: список инструментов пуст")
        elif not any(t.get("name", "").startswith("verify") for t in tools):
            problems.append("/mcp tools/list: нет инструмента verify_*")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://attest.rta.lat")
    a = ap.parse_args()
    problems = check(a.base)
    print(f"проблем: {len(problems)}")
    for p in problems:
        print("  -", p)
    if not problems:
        print("ok: оба примера из /docs/api отвечают тем, что обещано")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
