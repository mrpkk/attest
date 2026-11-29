"""Модули с нулевым покрытием, которые реально работают в продакшене.

29.11.2026: `pytest --cov` показал 0% у `attest/indexnow.py` (пинг поисковиков), `lp_verify.py`
(офлайн-проверка доказательства) и нескольких страниц. IndexNow я уже запускал живьём — без единого
теста: сломался бы он молча, и индексация просто перестала бы обновляться.
"""
from __future__ import annotations

import json
import urllib.error

import pytest

from attest import indexnow


class _Resp:
    def __init__(self, status: int, body: bytes = b"ok"):
        self.status = status
        self._body = body

    def read(self, n: int = -1) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_payload_names_host_key_and_urls():
    data = indexnow.payload(["https://attest.rta.lat/scan"])
    assert data["host"] == "attest.rta.lat"
    assert data["key"] and data["keyLocation"] == f"https://attest.rta.lat/{data['key']}.txt"
    assert data["urlList"] == ["https://attest.rta.lat/scan"]


def test_send_reports_success(monkeypatch):
    monkeypatch.setattr(indexnow.urllib.request, "urlopen", lambda req, timeout=20: _Resp(200))
    code, body = indexnow.send(["https://attest.rta.lat/scan"])
    assert code == 200 and body == "ok"


def test_send_does_not_raise_on_http_error(monkeypatch):
    """422 от IndexNow — не падение скрипта, а код, который надо показать."""
    def boom(req, timeout=20):
        raise urllib.error.HTTPError(req.full_url, 422, "Unprocessable", {}, None)

    monkeypatch.setattr(indexnow.urllib.request, "urlopen", boom)
    code, body = indexnow.send(["https://attest.rta.lat/scan"])
    assert code == 422


def test_missing_key_file_gives_a_clear_error(tmp_path, monkeypatch):
    monkeypatch.setattr(indexnow, "ROOT", tmp_path)
    with pytest.raises(RuntimeError, match="IndexNow"):
        indexnow.key()


def test_payload_is_valid_json_for_the_endpoint():
    body = json.dumps(indexnow.payload(["https://attest.rta.lat/scan"])).encode()
    parsed = json.loads(body)
    assert parsed["urlList"] and parsed["keyLocation"].endswith(".txt")


def test_lp_verify_cli_rejects_bad_key(tmp_path, capsys):
    """Офлайн-проверка не должна выдавать «ok» при мусорном доказательстве."""
    from attest import lp_verify

    proof = tmp_path / "proof.json"
    proof.write_text("{}", encoding="utf-8")
    rc = lp_verify.main([str(proof), "--key", "ed25519:" + "0" * 64])
    assert rc == 1
    out = capsys.readouterr().out.lower()
    assert "ok" not in out.split()[0], out


def test_readme_states_a_measured_coverage_number():
    """Покрытие — факт из прогона, а не «хорошо протестировано»."""
    from pathlib import Path

    readme = Path(__file__).resolve().parents[1] / "README.md"
    text = readme.read_text(encoding="utf-8")
    assert "## Test coverage" in text
    assert "80%" in text and "--cov-report=term-missing" in text
