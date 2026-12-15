"""Все curl-примеры из /docs/api проверены запуском, а не глазами.

03.12.2026: из восьми примеров два при копипасте давали 400, хотя выглядели готовыми: `YOUR_EMAIL` отклоняется
как EMAIL_REQUIRED, а `{...}` в x402 — не JSON. Пример без пояснения хуже отсутствия примера.
"""
from __future__ import annotations

import json
import pathlib
import re
import socket
import subprocess
import sys
import threading
import urllib.request

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attest.docs_api import CURL, CURL_NOTES, page_html  # noqa: E402


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def local_base(tmp_path_factory):
    """Локальный сервис attest на свободном порту — примеры бьют в него, не в интернет."""
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-c",
         f"from attest.service import serve; serve('127.0.0.1', {port})"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            with urllib.request.urlopen(base + "/health", timeout=1) as r:
                if r.status == 200:
                    break
        except Exception:
            pass
        import time
        time.sleep(0.25)
    yield base
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()


def _run(block: str, base: str) -> tuple[int, str]:
    lines = block.splitlines()
    if lines and lines[0].strip().startswith("#"):
        lines = lines[1:]
    cmd = "\n".join(lines).replace("https://attest.rta.lat", base)
    p = subprocess.run(["bash", "-c", cmd + " -w '\\n%{http_code}'"],
                       capture_output=True, text=True, timeout=45)
    out = p.stdout.strip().splitlines()
    return (int(out[-1]) if out and out[-1].isdigit() else 0), p.stdout


def test_no_documented_example_returns_a_server_error(local_base):
    bad = []
    for title, block in CURL:
        code, body = _run(block, local_base)
        if code == 0 or code >= 500:
            bad.append((title, code, body[:120]))
    assert not bad, bad


def test_working_examples_really_return_200(local_base):
    for title, block in CURL:
        if title in ("Scan a public MCP server", "Free spend scan (short CSV)",
                     "Pay per call (x402)"):
            continue
        code, body = _run(block, local_base)
        assert code == 200, (title, code, body[:160])


def test_x402_example_body_is_valid_json():
    block = dict(CURL)["Pay per call (x402)"]
    d = re.search(r"-d '(\{.*\})'", block, re.S)
    assert d, "в примере x402 нет -d"
    json.loads(d.group(1))


def test_placeholders_are_explained_on_the_page():
    html = page_html()
    for title in ("Free spend scan (short CSV)", "Scan a public MCP server", "Pay per call (x402)"):
        assert title in CURL_NOTES
        assert CURL_NOTES[title] in html, f"нет пояснения к {title}"


def test_free_scan_placeholder_is_named_in_the_note():
    assert "YOUR_EMAIL" in CURL_NOTES["Free spend scan (short CSV)"]
    assert "EMAIL_REQUIRED" in CURL_NOTES["Free spend scan (short CSV)"]
