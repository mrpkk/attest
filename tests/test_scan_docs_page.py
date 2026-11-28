"""Страница /docs/scan: четыре обязательных блока и лимит, совпадающий с кодом."""
from __future__ import annotations

from pathlib import Path

from attest.product_pages import scan_docs_page
from attest.service import FREE_DAILY_LIMIT

ROOT = Path(__file__).resolve().parents[1]


def test_docs_scan_has_all_four_blocks():
    html = scan_docs_page()
    for block in ("What is checked", "Limits, exactly", "Example of what a reply looks like",
                  "What the scan does not do"):
        assert block in html, block


def test_docs_scan_states_real_free_limit():
    html = scan_docs_page()
    assert f"Free limit: {FREE_DAILY_LIMIT} scans per day" in html
    assert "__FREE_LIMIT__" not in html


def test_docs_scan_page_in_sitemap_and_linked():
    from attest.service import _sitemap
    assert "<loc>https://attest.rta.lat/docs/scan</loc>" in _sitemap()
    assert 'href="/docs/scan' in (ROOT / "attest" / "scan.py").read_text(encoding="utf-8")


def test_checks_on_page_come_from_the_single_code_list():
    """Страница не может пообещать проверку, которой нет в free_scan.CHECKS (26.11.2026)."""
    from attest.free_scan import CHECKS

    html = scan_docs_page()
    for check in CHECKS:
        assert check["title"] in html, f"проверка {check['key']} пропала со страницы"
        assert check["means"] in html, f"у {check['key']} разошлось описание"
    titles = [c["title"] for c in CHECKS]
    assert len(titles) == len(set(titles)) == 6


def test_page_says_checks_are_read_by_a_person():
    """Все шесть проверок сейчас human-reviewed — это должно быть сказано, а не подразумеваться."""
    from attest.free_scan import CHECK_STATUS

    assert CHECK_STATUS == "manual"
    html = scan_docs_page()
    assert "read by a person on your file" in html
    assert "no score" in html


def test_size_limit_matches_the_parser():
    """«200 KB» на странице — это ровно тот лимит, который стоит в коде."""
    from attest.free_scan import MAX_CSV_BYTES

    html = scan_docs_page()
    assert f"{MAX_CSV_BYTES // 1024} KB" in html


def test_page_stays_light():
    assert len(scan_docs_page().encode("utf-8")) < 30_000


def test_docs_scan_has_hindi_and_russian_blocks():
    """Индия — первый класс интерфейса: страница без хинди не считается готовой."""
    from attest.service import FREE_DAILY_LIMIT

    html = scan_docs_page()
    assert "हिन्दी — सारांश" in html, "нет блока на хинди"
    assert "Русский — коротко" in html, "нет блока на русском"
    hindi = html.split("हिन्दी — सारांश")[1].split("Русский")[0]
    russian = html.split("Русский — коротко")[1]
    for block, label in ((hindi, "hi"), (russian, "ru")):
        assert str(FREE_DAILY_LIMIT) in block, f"{label}: лимит не совпадает с кодом"
        assert "6" in block, f"{label}: не названо число проверок"
        assert "200" in block, f"{label}: не назван размер файла"


def test_all_three_languages_agree_on_numbers():
    """Числа в трёх языках должны совпадать, иначе перевод врёт."""
    html = scan_docs_page()
    assert html.count(str(__import__("attest.service", fromlist=["FREE_DAILY_LIMIT"]).FREE_DAILY_LIMIT)) >= 3
    assert html.count("200 KB") + html.count("200 КБ") >= 2


def test_page_documents_the_api_path_with_real_error_text():
    """Агенту нужен машинный путь, и он должен совпадать с тем, что сервис реально отвечает."""
    from attest.free_scan import MAX_CSV_BYTES

    html = scan_docs_page()
    assert "/api/free-scan" in html
    assert "curl -s -X POST" in html
    assert f"{MAX_CSV_BYTES // 1024} KB" in html
    src = (ROOT / "attest" / "service.py").read_text(encoding="utf-8")
    for text in ("a valid email is required", "csv must be a string"):
        assert text in src, f"сообщение изменилось в коде: {text}"
        assert text in html, f"документация не называет актуальный текст: {text}"
    assert "429" in html


def test_page_still_fits_the_weight_budget_after_api_section():
    assert len(scan_docs_page().encode("utf-8")) < 32_000


def test_sitemap_has_lastmod_for_every_url():
    """Краулер должен видеть свежесть: у каждой страницы карты — ISO-дата."""
    import re

    from attest.service import _sitemap

    xml = _sitemap()
    locs = re.findall(r"<loc>[^<]+</loc>", xml)
    mods = re.findall(r"<lastmod>(\d{4}-\d{2}-\d{2})</lastmod>", xml)
    assert len(locs) == len(mods) >= 20, "не у каждой страницы есть lastmod"
    assert all(m >= "2026-01-01" for m in mods)


def test_llms_install_is_served_and_points_to_scan():
    """Манифест существует, но не отдавался (404) — агент его не видел; и в нём не было /scan."""
    from pathlib import Path

    from attest.service import MANIFEST_FILES

    root = Path(__file__).resolve().parents[1]
    assert "llms-install.md" in MANIFEST_FILES, "сервис снова не отдаёт инструкцию установки"
    text = (root / "llms-install.md").read_text(encoding="utf-8")
    assert "https://attest.rta.lat/scan" in text, "в инструкции нет шага «сначала бесплатный скан»"


def test_faq_is_visible_not_only_in_jsonld():
    """Cloaking: вопросы из FAQPage JSON-LD обязаны быть на странице текстом (28.11.2026)."""
    import json
    import re

    from attest.product_pages import scan_docs_page, scan_faq_jsonld

    html = scan_docs_page(5)
    questions = [q["name"] for q in json.loads(scan_faq_jsonld())["mainEntity"]]
    assert questions, "FAQ-схема пустая"
    visible = re.sub(r"<[^>]+>", " ", re.sub(r"<script.*?</script>", " ", html, flags=re.S))
    visible = re.sub(r"\s+", " ", visible)
    for q in questions:
        assert q in visible, f"вопрос есть в JSON-LD, но не на странице: {q[:60]}"


def test_findings_limit_is_one_number_in_code_and_copy():
    """29.11.2026: страница обещала «three findings», код отдавал четыре (findings[:4])."""
    from attest import scan
    from attest.scan import FREE_FINDINGS

    html = scan.scan_page()
    assert "{FREE_FINDINGS}" not in html, "плейсхолдер утёк в HTML"
    assert f"{FREE_FINDINGS} findings" in html, "текст расходится с константой"
    src = (Path(__file__).resolve().parents[1] / "attest" / "scan.py").read_text(encoding="utf-8")
    assert "findings[:FREE_FINDINGS]" in src, "срез находок не использует константу"
    code = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("#"))
    assert "findings[:4]" not in code


def test_scan_page_faq_is_visible_not_only_jsonld():
    """29.11.2026: третий вопрос FAQ был только в разметке — на странице его не было (cloaking)."""
    import json

    from attest.scan import SCAN_FAQ, scan_faq_jsonld, scan_page

    html = scan_page()
    visible = html.split("FAQ", 1)[-1]
    for q, _ in SCAN_FAQ:
        assert q in visible, f"вопрос есть в JSON-LD, но не на странице: {q[:50]}"
    assert html.count("<details>") == len(SCAN_FAQ)
    schema = json.loads(scan_faq_jsonld())
    assert len(schema["mainEntity"]) == len(SCAN_FAQ)
