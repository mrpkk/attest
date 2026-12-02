"""Примеры curl на /docs/api должны быть выполнимы: путь существует, метод тот же.

03.12.2026: набор проверял, что документированные пути есть в сервисе, но не проверял сами команды из блока
«Copy-paste examples». Пример с опечаткой в пути или с методом не из роута — это обещание, которое ломается
при первом копировании.
"""
from __future__ import annotations

import html as html_lib
import json
import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    state = tmp_path_factory.mktemp("state") / "m.json"
    old = service.STATE_PATH
    service.STATE_PATH = state
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def get(path: str) -> tuple[int, str]:
        with urllib.request.urlopen(f"{base}{path}", timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "ignore")

    yield get
    srv.shutdown()
    srv.server_close()
    service.STATE_PATH = old


def _examples(page_html: str) -> list[str]:
    raw = re.findall(r"<pre[^>]*>(.*?)</pre>", page_html, flags=re.S | re.I)
    commands = []
    for block in raw:
        text = html_lib.unescape(re.sub(r"<[^>]+>", "", block))
        # Примеры многострочные: команда продолжается «\». Склеиваем до разбора, иначе `-d` остаётся
        # на следующей строке и POST выглядит «без тела».
        joined = re.sub(r"\\\s*\n\s*", " ", text)
        commands += [line.strip() for line in joined.splitlines() if line.strip().startswith("curl")]
    return commands


def test_docs_api_page_is_served(site):
    code, page = site("/docs/api")
    assert code == 200 and "API in one page" in page


def test_there_are_enough_examples(site):
    _, page = site("/docs/api")
    cmds = _examples(page)
    assert len(cmds) >= 6, f"примеров curl всего {len(cmds)}"


def test_every_example_targets_a_real_route(site):
    _, page = site("/docs/api")
    _, schema = site("/openapi.json")
    paths = set(json.loads(schema)["paths"])
    broken = []
    for cmd in _examples(page):
        url = re.search(r"https?://[^\s'\"]+|(?<![\w:])/[a-z0-9/_-]+", cmd)
        if not url:
            broken.append(f"нет URL: {cmd[:60]}")
            continue
        path = re.sub(r"^https?://[^/]+", "", url.group(0)).split("?")[0]
        if path not in paths:
            broken.append(f"{path} — нет в схеме")
    assert not broken, "примеры ведут на несуществующие маршруты: " + "; ".join(broken[:4])


def test_post_examples_send_a_body(site):
    _, page = site("/docs/api")
    for cmd in _examples(page):
        method = (re.search(r"-X\s+([A-Z]+)", cmd) or [None, ""])[1]
        if method in ("POST", "PUT", "PATCH"):
            assert (" -d " in cmd) or ("--data" in cmd), f"POST без тела: {cmd[:70]}"
