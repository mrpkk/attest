"""Примеры data-rescue: страница обещает файлы — файлы обязаны отдаваться.
29.11.2026: /data-rescue/samples/messy.csv отдавал 404, хотя страница статуса ссылалась на него.
"""
from __future__ import annotations

import threading
import urllib.error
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


def _get(url: str):
    with urllib.request.urlopen(url, timeout=15) as r:
        return r.status, r.headers, r.read()


@pytest.mark.parametrize("name", ["messy.csv", "messy_clean.csv", "report.json"])
def test_each_sample_is_served_as_download(base, name):
    status, headers, body = _get(f"{base}/data-rescue/samples/{name}")
    assert status == 200
    assert body
    assert f'filename="{name}"' in headers.get("Content-Disposition", "")
    assert "attachment" in headers.get("Content-Disposition", "")


def test_unknown_sample_is_404_with_code(base):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(f"{base}/data-rescue/samples/../../etc/passwd")
    assert exc.value.code == 404


def test_messy_and_clean_differ_so_comparison_is_real(base):
    _, _, before = _get(f"{base}/data-rescue/samples/messy.csv")
    _, _, after = _get(f"{base}/data-rescue/samples/messy_clean.csv")
    assert before != after


def test_unknown_sample_is_not_cached(base):
    """404 не должен жить в кэше 4 часа: иначе исправление роута никто не увидит."""
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(f"{base}/data-rescue/samples/nope.csv")
    assert exc.value.code == 404
    assert "no-store" in exc.value.headers.get("Cache-Control", "")
