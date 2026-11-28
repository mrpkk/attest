"""HTTP-уровень воронки: /scan и /store считаются, каналы видны в /api/funnel.

29.11.2026: и то, и другое проверялось только чтением исходника. Здесь — живой сервер на свободном порту.
"""
from __future__ import annotations

import json
import threading
import urllib.request
import uuid
from http.server import ThreadingHTTPServer

from attest.service import AttestHandler, METRICS


def _get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=15) as r:
        return r.status, r.read().decode("utf-8", "replace")


def test_scan_and_store_views_reach_the_funnel():
    # conftest глушит запись (ATTEST_METRICS=0), иначе тесты затирают продакшн-файл метрик.
    # Здесь включаем на один тест и возвращаем как было.
    was_enabled = METRICS.enabled
    METRICS.enabled = True
    ref = f"probe-{uuid.uuid4().hex[:8]}"
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        for path in (f"/scan?ref={ref}", f"/scan?ref={ref}", f"/store?ref={ref}"):
            code, _ = _get(base + path)
            assert code == 200, path
        code, body = _get(base + "/api/funnel")
        assert code == 200
        data = json.loads(body)
        assert "views_by_channel" in data, "каналы не отдаются наружу"
        assert data["views_by_channel"].get(ref, 0) >= 3, data["views_by_channel"].get(ref)
        assert data["views"] >= 3
        assert "free_scans" in data and "paywall_hits" in data
    finally:
        srv.shutdown()
        srv.server_close()
        METRICS.enabled = was_enabled


def test_missing_artifact_is_structured_at_http_level():
    """Тот же контракт, что обещан в /docs/api, но через настоящий запрос."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/verify"
    try:
        req = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"},
                                     method="POST")
        try:
            urllib.request.urlopen(req, timeout=10)
            raise AssertionError("ожидали 400")
        except urllib.error.HTTPError as exc:
            body = json.loads(exc.read().decode())
            assert exc.code == 400
            assert set(body) == {"error", "code", "retryable", "hint"}, body
            assert body["code"] == "ARTIFACT_REQUIRED"
    finally:
        srv.shutdown()
        srv.server_close()


def test_funnel_names_the_402_metric_honestly():
    """"paywall_hits" считает все 402 подряд, включая ботов: имя обманывает, нужен явный api_402."""
    import json
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from attest.service import AttestHandler

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/api/funnel", timeout=15) as r:
            data = json.loads(r.read().decode())
        assert "api_402_responses" in data and "paywall_hits" in data
        assert data["api_402_responses"] == data["paywall_hits"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_free_scans_are_broken_down_by_channel():
    """Просмотры считались по каналам, а сканы — только суммой; вопрос «какой ref даёт живых» был без ответа."""
    import json
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from attest.service import AttestHandler

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AttestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}/api/funnel", timeout=15) as r:
            data = json.loads(r.read().decode())
        assert "free_checks_by_channel" in data
        assert isinstance(data["free_checks_by_channel"], dict)
        # инвариант: сумма по каналам равна общему числу бесплатных проверок (не «сканов страницы»)
        assert sum(data["free_checks_by_channel"].values()) == data["checks_free"]
    finally:
        srv.shutdown()
        srv.server_close()
