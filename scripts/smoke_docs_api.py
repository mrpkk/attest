#!/usr/bin/env python3
"""Смоук /docs/api: страница жива, все её разделы на месте, все пути из схемы упомянуты.

Зачем. Документация расходится с кодом тихо: страница обещает эндпоинт, которого уже нет,
или наоборот. Тест `test_docs_api_drift` ловит дрейф в репозитории, этот смоук — то, что
реально отдаёт домен после деплоя.

python3 scripts/smoke_docs_api.py [--base https://attest.rta.lat]
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

SECTIONS = ("Endpoints", "Limits", "Errors", "Copy-paste examples")
#: пути, которые в документации для людей не нужны (служебные/внутренние)
SKIP = {"/health", "/metrics", "/.well-known/security.txt"}


def fetch(url: str) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "attest-docs-smoke/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return 0, ""


def check(base: str, fetcher=fetch) -> list[str]:
    problems: list[str] = []
    code, page = fetcher(f"{base}/docs/api")
    if code != 200:
        return [f"/docs/api: HTTP {code}"]
    for s in SECTIONS:
        if s not in page:
            problems.append(f"нет раздела «{s}»")
    code, schema_raw = fetcher(f"{base}/openapi.json")
    if code != 200:
        problems.append(f"/openapi.json: HTTP {code}")
        return problems
    try:
        paths = json.loads(schema_raw).get("paths", {})
    except json.JSONDecodeError:
        problems.append("/openapi.json не разбирается как JSON")
        return problems
    for path in paths:
        if path in SKIP:
            continue
        if path not in page:
            problems.append(f"эндпоинт {path} есть в схеме, но не в /docs/api")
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
        print("ok: страница жива, разделы на месте, схема и документация совпадают")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
