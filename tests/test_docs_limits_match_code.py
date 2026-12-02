"""Числа в разделе Limits на /docs/api должны совпадать с кодом.

03.12.2026: проверка, что примеры curl ведут на реальные маршруты, уже есть, а числа — нет. «5 проверок в день»
и «256 КБ» живут и в документации, и в константах; расхождение клиент узнает отказом.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attest import docs_api, service  # noqa: E402


def _limits_text() -> str:
    return " ".join(f"{k} {v}" for k, v in docs_api.LIMITS)


def test_free_daily_matches_service_constant():
    text = _limits_text()
    number = re.search(r"Free checks.*?(\d+) per day", text)
    assert number, text
    assert int(number.group(1)) == service.FREE_DAILY_LIMIT, (number.group(1), service.FREE_DAILY_LIMIT)


def test_body_limit_is_named_in_kilobytes_and_matches_code():
    text = _limits_text()
    kb_doc = re.search(r"(\d+)\s*KB", text)
    assert kb_doc, text
    # В коде лимит тела живёт в байтах: сверяем, что документация не занижает и не завышает.
    limit_bytes = getattr(service, "MAX_BODY_BYTES", None) or getattr(service, "MAX_REQUEST_BYTES", None)
    assert limit_bytes, "в сервисе не нашёл лимит тела — нечего сверять"
    assert int(kb_doc.group(1)) * 1024 == limit_bytes, (kb_doc.group(1), limit_bytes)


def test_prices_in_limits_are_named_with_the_currency():
    """Цена без валюты — не цена. Проверяем, что обе цены названы в USDC, а не «99» само по себе."""
    text = _limits_text()
    assert "99 USDC" in text, text
    assert "49 USDC" in text, text
