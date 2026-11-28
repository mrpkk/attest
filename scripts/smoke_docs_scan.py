#!/usr/bin/env python3
"""Смоук /docs/scan на живом домене: 200 и все обязательные блоки.

Зачем: 28.11.2026 прод отдавал страницу старой сборки (были «Example result»/«Limits»,
не было «What is checked»/«Limits, exactly»), потому что процесс не перезапускали.
Тест в suite ловит регресс кода, а этот смоук — расхождение «репозиторий vs что реально отдают».

python3 scripts/smoke_docs_scan.py [--base https://attest.rta.lat]
"""
from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request

BLOCKS = ("What is checked", "Limits, exactly",
          "Example of what a reply looks like", "What the scan does not do")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://attest.rta.lat")
    a = ap.parse_args()
    url = a.base.rstrip("/") + "/docs/scan"
    req = urllib.request.Request(url, headers={"User-Agent": "attest-smoke/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            code, body = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        print(f"HTTP {e.code} · {url}")
        return 1
    except Exception as e:  # сеть
        print(f"нет связи · {url} · {e}")
        return 1
    missing = [b for b in BLOCKS if b not in body]
    cache = ""
    try:
        with urllib.request.urlopen(req, timeout=25) as r2:
            cache = r2.headers.get("Cache-Control", "")
    except Exception:
        pass
    print(f"HTTP {code} · {len(body)} байт · cache-control: {cache or '—'} · {url}")
    if code != 200 or missing:
        print("ПРОБЛЕМЫ:", missing or "код не 200")
        return 1
    print("ok: страница живая и той же сборки, что в репозитории")
    return 0


if __name__ == "__main__":
    sys.exit(main())
