"""Публичная оферта для модерации эквайринга (ЮKassa/Robokassa).

Почему страница, а не файл в репозитории: оферта обязана содержать ФИО, ИНН, город и контакт —
это персональные данные. Они берутся из `~/.env` в момент запроса и никогда не попадают в git.
Если чего-то не хватает, страница честно рендерится как «черновик» с `noindex`: готовый к модерации
текст появится сам, как только владелец добавит переменные.
"""
from __future__ import annotations

import html
import os
from pathlib import Path

ENV = Path.home() / ".env"
# 03.12.2026: у ИП для модерации эквайринга нужен ещё ОГРНИП — без него анкета неполная, а страница
# этого не замечала и могла выглядеть «готовой».
FIELDS = {"fio": ("NAME", "ФИО"), "inn": ("INN", "ИНН"), "ogrnip": ("OGRNIP", "ОГРНИП"),
          "city": ("ADDRESS_CITY", "город"), "contact": ("TG_CONTACT", "контакт")}
SITE = "https://attest.rta.lat"
EMAIL = "maxim.pkk@gmail.com"


def _env(key: str) -> str:
    value = os.environ.get(key, "").strip()
    if value:
        return value
    try:
        for line in ENV.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def requisites() -> dict[str, str]:
    req = {name: _env(env_key) for name, (env_key, _) in FIELDS.items()}
    # 08.12.2026: в ~/.env актуальные имена ADDRESS_CITY; CITY оставлен как старое имя.
    if not req.get("city"):
        req["city"] = _env("CITY")
    # Контакт для оферты: TG_CONTACT, иначе официальный e-mail (он уже в тексте оферты).
    if not req.get("contact"):
        req["contact"] = EMAIL
    return req


def missing() -> list[str]:
    req = requisites()
    return [label for name, (_, label) in FIELDS.items() if not req.get(name)]


def page() -> str:
    """HTML оферты. Полная — когда есть все реквизиты, иначе черновик с noindex."""
    req = requisites()
    gaps = missing()
    draft = bool(gaps)
    banner = ("<p class=\"draft\"><b>Черновик:</b> не заполнено — " + ", ".join(gaps) +
              ". Страница не индексируется и не годится для модерации эквайринга.</p>") if draft else ""
    noindex = '<meta name="robots" content="noindex">' if draft else ""
    exec_line = (f"Исполнитель: {html.escape(req['fio'] or '—')}, ИНН "
                 f"{html.escape(req['inn'] or '—')}"
                 + (f", ОГРНИП {html.escape(req['ogrnip'])}" if req.get('ogrnip') else "")
                 + ", статус: индивидуальный предприниматель, "
                 f"адрес для корреспонденции: {html.escape(req['city'] or '—')}.")
    contact_line = (f"Сайт: {SITE} · E-mail: {EMAIL} · Связь: {html.escape(req['contact'] or '—')}.")
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Публичная оферта — attest</title>{noindex}
<style>body{{max-width:52rem;margin:2rem auto;padding:0 1rem;font:16px/1.6 system-ui,sans-serif;color:#111}}
h1{{font-size:24px}}h2{{font-size:18px;margin-top:1.6rem}}.draft{{background:#fff3cd;border:1px solid #ffe08a;padding:.7rem;border-radius:6px}}
code{{background:#f4f4f4;padding:1px 4px;border-radius:4px}}</style></head><body>
<h1>Публичная оферта на оказание услуг</h1>
{banner}
<p>{exec_line}</p>
<p>{contact_line}</p>
<h2>1. Предмет</h2>
<p>Исполнитель оказывает услуги по проверке артефактов AI-агентов (схема, пустота, происхождение,
полномочия) и по сканированию MCP-серверов; результаты выдаются в виде отчёта и подписанного вердикта.
Перечень и цены — на странице <a href="{SITE}/store">{SITE}/store</a>.</p>
<h2>2. Цена и оплата</h2>
<p>Цены указаны в долларах США. Оплата — банковской картой через платёжного провайдера либо в USDC
на сети Base. Моментом оплаты считается подтверждение платежа провайдером (или подтверждение перевода
в сети). Доступ к платным результатам предоставляется после подтверждения оплаты.</p>
<h2>3. Порядок оказания</h2>
<p>Услуга считается оказанной в момент выдачи результата (отчёт, вердикт, ключ доступа). Срок — до
3 рабочих дней с момента оплаты, если на странице услуги не указано иное.</p>
<h2>4. Возврат</h2>
<p>Если результат не выдан или не соответствует описанию услуги, Исполнитель возвращает оплату
в полном объёме по заявлению на {EMAIL}. Правила и сроки — на странице
<a href="{SITE}/docs/refund">{SITE}/docs/refund</a>. Возврат закрывает и доступ, выданный по заказу.</p>
<h2>5. Персональные данные</h2>
<p>Исполнитель обрабатывает только данные, необходимые для оказания услуги и исполнения требований
закона: e-mail покупателя, идентификатор заказа, сведения о платеже. Данные не передаются третьим лицам,
кроме платёжного провайдера, и хранятся не дольше, чем нужно для расчётов и отчётности.</p>
<h2>6. Ответственность</h2>
<p>Исполнитель отвечает за качество выданного результата. Решение о том, как использовать вердикт,
принимает покупатель; вердикт не является юридическим заключением.</p>
<h2>7. Изменения</h2>
<p>Актуальная редакция всегда на этой странице. Дата публикации: 29.11.2026.</p>
</body></html>"""
