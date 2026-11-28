"""Примеры документации: логика проверки (без сети) — что считаем расхождением."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import smoke_docs_api_examples as ex  # noqa: E402


def test_good_examples_pass():
    def fake(url, payload, timeout=25):
        if url.endswith("/verify"):
            return 200, {"verdict": "accept", "trust_score": 100.0, "attestation": {"record": {}}}
        return 200, {"result": {"tools": [{"name": "verify_artifact"}]}}

    assert ex.check("https://x", fake) == []


def test_missing_documented_field_is_reported():
    def fake(url, payload, timeout=25):
        if url.endswith("/verify"):
            return 200, {"verdict": "accept"}
        return 200, {"result": {"tools": [{"name": "verify_artifact"}]}}

    problems = ex.check("https://x", fake)
    assert any("trust_score" in p for p in problems)


def test_empty_tools_list_is_reported():
    def fake(url, payload, timeout=25):
        if url.endswith("/verify"):
            return 200, {"verdict": "accept", "trust_score": 1, "attestation": {}}
        return 200, {"result": {"tools": []}}

    assert any("пуст" in p for p in ex.check("https://x", fake))
