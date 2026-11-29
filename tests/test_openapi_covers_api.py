"""openapi.json должен описывать API, а не три пути из десяти.

30.11.2026: контракт содержал только `/health`, `/pricing`, `/verify` — скан, чеки, free-scan, метрики
и журнал в нём отсутствовали, значит клиент не мог сгенерировать SDK по спецификации и шёл читать
человеческую страницу руками.
"""
from __future__ import annotations

import json
from pathlib import Path

from attest.docs_api import EXTRA_ENDPOINTS, openapi_paths

ROOT = Path(__file__).resolve().parents[1]

#: Страницы для людей и HTML-витрины — им место не в OpenAPI, а в /docs/api.
# /verify-offline — HTML-страница, которая проверяет в браузере: POST-эндпоинта нет, и держать его
# в контракте значит обещать адрес, на котором клиент получит 404 (найдено 30.11.2026).
NOT_JSON = ("/verify-receipt", "/refund", "/pay", "/docs/scan/sample.csv", "/docs/api",
            "/verify-offline")


def _paths() -> set[str]:
    return {p for p in (e.split(" ", 1)[1] for e in openapi_paths())}


def test_contract_is_valid_openapi():
    data = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))
    assert data["openapi"].startswith("3.")
    assert data["paths"] and data["components"]["schemas"]


def test_every_json_endpoint_is_in_the_contract():
    missing = []
    for key in EXTRA_ENDPOINTS:
        path = key.split(" ", 1)[1]
        if path in NOT_JSON:
            continue
        if path not in _paths():
            missing.append(path)
    assert not missing, f"в openapi.json нет: {sorted(set(missing))}"


def test_scan_and_receipts_are_described_with_bodies():
    data = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))
    scan = data["paths"]["/api/scan"]["post"]
    assert scan["requestBody"]["content"]["application/json"]["schema"]["required"] == ["url"]
    verify = data["paths"]["/api/receipt/verify"]["post"]
    assert "receipt" in verify["requestBody"]["content"]["application/json"]["schema"]["required"]


def test_error_schema_is_published():
    data = json.loads((ROOT / "openapi.json").read_text(encoding="utf-8"))
    err = data["components"]["schemas"]["Error"]
    assert {"error", "code", "retryable", "hint"} <= set(err["properties"])
