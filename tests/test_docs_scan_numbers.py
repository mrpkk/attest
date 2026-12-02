"""Числа на /docs/scan берутся из кода и совпадают во всех трёх языках.

03.12.2026: страница подставляет лимит, размер файла и число проверок из кода, но тест сверял только колонки и
ссылку на пример. Здесь проверяем сами числа: лимит сканов в сутки, килобайты, количество проверок — и то, что
английский, хинди и русский блоки не расходятся между собой.
"""
from __future__ import annotations

import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.free_scan as free_scan
import attest.service as service


@pytest.fixture(scope="module")
def page(tmp_path_factory):
    old = service.STATE_PATH
    service.STATE_PATH = tmp_path_factory.mktemp("state") / "m.json"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/docs/scan", timeout=25) as resp:
        html = resp.read().decode("utf-8", "ignore")
    srv.shutdown(); srv.server_close(); service.STATE_PATH = old
    return html


def test_daily_limit_matches_service_constant(page):
    stated = re.search(r"<b>Free limit: (\d+) scans per day", page)
    assert stated, "страница не называет лимит сканов"
    assert int(stated.group(1)) == service.FREE_DAILY_LIMIT, (stated.group(1), service.FREE_DAILY_LIMIT)


def test_file_limit_matches_free_scan_constant(page):
    stated = re.search(r"(\d+)\s*KB", page)
    assert stated, "страница не называет лимит размера файла"
    assert int(stated.group(1)) == free_scan.MAX_CSV_BYTES // 1024


def test_check_count_matches_the_code(page):
    stated = re.search(r"(\d+)\s*(?:checks|проверк)", page)
    assert stated, "страница не называет число проверок"
    assert int(stated.group(1)) == len(free_scan.CHECKS), (stated.group(1), len(free_scan.CHECKS))


def test_translations_name_the_same_limit(page):
    """Хинди и русский блоки подставляют тот же __FREE_LIMIT__; расхождение = клиенту обещано разное."""
    limit = service.FREE_DAILY_LIMIT
    for marker, label in (("सीमा", "хинди"), ("Лимит", "русский")):
        block = page[page.find(marker): page.find(marker) + 200]
        assert str(limit) in block, f"в блоке {label} лимит не совпадает с {limit}"
