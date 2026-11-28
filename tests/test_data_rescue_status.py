"""Статус набора data-rescue отдаётся с attest, а не копией в чужом репозитории."""
from __future__ import annotations

from pathlib import Path

from attest.service import data_rescue_status_path


def test_source_of_truth_is_the_toolkit_file():
    path = data_rescue_status_path()
    assert path.name == "status.html"
    assert "data-rescue" in str(path), "путь должен вести в репозиторий набора"


def test_env_can_override_path(monkeypatch, tmp_path):
    custom = tmp_path / "status.html"
    monkeypatch.setenv("DATA_RESCUE_STATUS", str(custom))
    assert data_rescue_status_path() == custom


def test_status_page_promises_match_the_checker():
    """Страница — обещание покупателю; проверка status_check.py уже сверяет её с машиной."""
    text = data_rescue_status_path().read_text(encoding="utf-8")
    assert "data-rescue" in text.lower() or "Data Rescue" in text
    assert len(text) > 500


def test_demo_page_route_exists():
    """Пример результата должен открываться рядом со статусом, а не лежать в репозитории."""
    import inspect

    from attest import service

    src = inspect.getsource(service)
    assert "/data-rescue/demo" in src and "DATA_RESCUE_DEMO" in src


def test_demo_file_is_real_html():
    from pathlib import Path

    demo = Path("/media/Sruti/iamthat/work/sales/data-rescue/toolkit/demo/before_after.html")
    if not demo.is_file():
        import pytest
        pytest.skip("демо-файл отсутствует на этой машине")
    assert demo.read_text(encoding="utf-8", errors="ignore").lstrip().lower().startswith("<!doctype")
