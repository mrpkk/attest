"""Все ссылки со /scan живые, и есть путь «посмотреть результат до запуска».

30.11.2026: страница скана вела на доки, планы, витрину и оплату — но не на образец готового
результата `/sample-audit`, хотя он существует (200). Человек не видел, что получит.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture()
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "m.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _links(base: str) -> list[str]:
    page = urllib.request.urlopen(f"{base}/scan", timeout=20).read().decode()
    return sorted({m for m in re.findall(r'href="([^"]+)"', page) if m.startswith("/")})


def test_scan_links_to_a_finished_sample(base):
    assert any("sample-audit" in link for link in _links(base)), "нет пути «посмотреть результат»"


def test_every_internal_link_from_scan_is_alive(base):
    for link in _links(base):
        url = f"{base}{link}"
        try:
            with urllib.request.urlopen(url, timeout=15) as resp:
                assert resp.status == 200, link
        except urllib.error.HTTPError as exc:  # noqa: PERF203
            pytest.fail(f"{link} → {exc.code}")


def test_scan_links_carry_ref(base):
    for link in _links(base):
        if link == "/scan":
            continue
        assert "ref=" in link, f"{link} без ref"
