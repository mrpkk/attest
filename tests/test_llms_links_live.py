"""Ссылки в llms.txt должны отвечать: для LLM-клиента 404 — это «сервиса нет».

30.11.2026: sitemap проверялся, llms.txt — нет. Файл читают агенты и RAG-системы; мёртвая ссылка там
означает, что инструмент описан, но недоступен.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service
from attest.service import MANIFEST_FILES


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_llms_txt_is_served(base):
    assert "llms.txt" in MANIFEST_FILES
    body = urllib.request.urlopen(f"{base}/llms.txt", timeout=15).read().decode()
    assert body.strip()


def test_every_path_mentioned_in_llms_exists(base):
    text = urllib.request.urlopen(f"{base}/llms.txt", timeout=15).read().decode()
    paths = set()
    for match in re.findall(r"https://attest\.rta\.lat(/[^\s)>,`\"']*)", text):
        paths.add(match.rstrip(".,;:`"))
    assert paths, "в llms.txt должны быть ссылки"
    for path in paths:
        try:
            with urllib.request.urlopen(f"{base}{path}", timeout=15) as resp:
                assert resp.status == 200, path
        except urllib.error.HTTPError as exc:  # noqa: PERF203
            pytest.fail(f"в llms.txt ссылка {path} → {exc.code}")


def test_scan_is_described_with_its_ref(base):
    text = urllib.request.urlopen(f"{base}/llms.txt", timeout=15).read().decode()
    assert "/scan?ref=llms" in text, "скан должен упоминаться с ref, иначе источник теряется"
