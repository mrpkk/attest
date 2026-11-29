"""Справочник /docs/api обязан перечислять все рабочие /api-ручки.

29.11.2026: семь ручек (`/api/audit-intent`, `/api/eu-ai-act/order`, `/api/proof-of-place/*`,
`/api/trust-desk/order`, `/deny`) работали, но в справочнике их не было — интегратор читал исходник.
"""
from __future__ import annotations

import re
from pathlib import Path

from attest.docs_api import ERRORS, EXTRA_ENDPOINTS

ROOT = Path(__file__).resolve().parents[1]


def _literal_paths() -> set[str]:
    src = (ROOT / "attest" / "service.py").read_text(encoding="utf-8")
    found: set[str] = set()
    for m in re.finditer(r'path (?:==|in) \(?([^\n:]+)', src):
        found.update(re.findall(r'"(/[A-Za-z0-9_./-]+)"', m.group(1)))
    # динамические префиксы (`/api/proof-of-place/report/…`) — отдельные ручки, их не сверяем
    return {p for p in found if p.startswith("/api/") and not p.endswith("/")}


def test_every_api_route_is_documented():
    documented = {line.split(" ", 1)[1] for line in EXTRA_ENDPOINTS}
    missing = sorted(_literal_paths() - documented)
    assert not missing, f"ручки есть в коде, но не в /docs/api: {missing}"


def test_error_codes_cover_what_the_service_returns():
    src = (ROOT / "attest" / "service.py").read_text(encoding="utf-8")
    returned = set(re.findall(r"_send_json\((4\d\d|5\d\d)", src))
    documented = {code for code, _ in ERRORS}
    missing = sorted(returned - documented)
    assert not missing, f"коды ответов без объяснения в /docs/api: {missing}"


def test_every_error_code_string_is_documented():
    """29.11.2026: справочник знал статусы, но не все машинные `code` (`ARTIFACT_REQUIRED` и др.)."""
    import pathlib
    import re

    src = (ROOT / "attest" / "service.py").read_text(encoding="utf-8")
    codes = set(re.findall(r'_err_body\(\s*"([A-Z_]+)"', src))
    codes |= set(re.findall(r'"code":\s*"([A-Z_]+)"', src))
    page = (ROOT / "attest" / "docs_api.py").read_text(encoding="utf-8")
    missing = sorted(c for c in codes if c not in page)
    assert not missing, f"коды без объяснения в /docs/api: {missing}"
