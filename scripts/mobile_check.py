#!/usr/bin/env python3
"""Мобильная проверка витрины: ширина экрана 390, нет горизонтального скролла, CTA видны.

29.11.2026: /store на 390px растягивался до 477 из-за длинной curl-команды в <code>.
Тест CSS ловит регресс, этот скрипт — фактическую раскладку (playwright + xvfb, окно не открывается).
"""
from __future__ import annotations

import argparse
import sys

from playwright.sync_api import sync_playwright


def check(url: str, width: int = 390, height: int = 844) -> list[str]:
    problems: list[str] = []
    with sync_playwright() as p:
        br = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        pg = br.new_context(viewport={"width": width, "height": height},
                            is_mobile=True, has_touch=True).new_page()
        pg.goto(url, wait_until="domcontentloaded", timeout=45000)
        pg.wait_for_timeout(1200)
        inner = pg.evaluate("window.innerWidth")
        scroll = pg.evaluate("document.documentElement.scrollWidth")
        if scroll > inner:
            problems.append(f"горизонтальный скролл: контент {scroll} при экране {inner}")
        if inner != width:
            problems.append(f"вёрстка шире экрана: innerWidth {inner} вместо {width}")
        ctas = pg.evaluate("""() => [...document.querySelectorAll('a.btn')]
            .filter(a => {const r=a.getBoundingClientRect(); return r.top < 900 && r.width > 0})
            .map(a => Math.round(a.getBoundingClientRect().height))""")
        if not ctas:
            problems.append("на первом экране нет ни одной кнопки .btn")
        small = [h for h in ctas if h < 40]
        if small:
            problems.append(f"кнопки ниже 40px: {small}")
        br.close()
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="https://attest.rta.lat/store")
    a = ap.parse_args()
    problems = check(a.url)
    print("проблем:", len(problems))
    for p in problems:
        print("  ✗", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
