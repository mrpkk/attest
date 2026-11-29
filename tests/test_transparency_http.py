"""Прозрачный журнал: запись, голова, доказательство включения — через HTTP.

29.11.2026: эти ручки работали в проде, но HTTP-тестов не было. Журнал — доказательство,
что артефакт/отказ существовал; без него «наша лента» — просто файл.
"""
from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import attest.service as service
from attest.receipt.log import verify_inclusion


@pytest.fixture()
def base(tmp_path, monkeypatch):
    # Свой STATE_PATH: тест не пишет в боевой журнал прозрачности.
    monkeypatch.setattr(service, "STATE_PATH", tmp_path / "metrics.json")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), service.AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _get(url):
    with urllib.request.urlopen(url, timeout=15) as r:
        return r.status, json.loads(r.read().decode())


def _post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def test_statement_is_logged_and_head_signed(base):
    code, body = _post(f"{base}/log/register", {"statement": "smoke: attest 29.11"})
    assert code == 200 and body["index"] == 0
    code, head = _get(f"{base}/log/head")
    assert code == 200 and head["size"] == 1
    assert len(head["root"]) == 64 and head["signature"]
    assert head["damaged_tail"] is False


def test_inclusion_proof_verifies_offline(base):
    """Доказательство должно проверяться без доверия сервису — иначе это не доказательство."""
    for i, text in enumerate(("first", "second", "third")):
        code, body = _post(f"{base}/log/register", {"statement": text})
        assert code == 200 and body["index"] == i
    _, head = _get(f"{base}/log/head")
    code, proof = _get(f"{base}/log/proof/1")
    assert code == 200
    leaf = bytes.fromhex(proof["leaf"])
    root = bytes.fromhex(head["root"])
    nodes = [bytes.fromhex(p) for p in proof["proof"]]
    assert verify_inclusion(leaf, proof["index"], head["size"], nodes, root) is True
    # тот же лист с другим индексом — не проходит
    assert verify_inclusion(leaf, 2, head["size"], nodes, root) is False


def test_empty_statement_is_rejected(base):
    code, body = _post(f"{base}/log/register", {"statement": "  "})
    assert code == 400 and "statement" in body.get("error", "")
