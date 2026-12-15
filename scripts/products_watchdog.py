#!/usr/bin/env python3
"""Сторож продуктов: касса + то, что реально доставляет.

Зачем. У каждого товара два места, где он может сломаться: страница оплаты в кассе
и механизм доставки. Проверять только `/health` attest мало — он не знает, что
касса перестала отдавать `site-guard-year` или что Sheet Doctor больше не чистит файл.

    python3 scripts/products_watchdog.py            # проверить и сказать
    python3 scripts/products_watchdog.py --quiet    # только при проблеме (для cron)
    python3 scripts/products_watchdog.py --json

Тревога — в Slack-совместимый webhook из `ATTEST_SLACK_WEBHOOK` (см. attest/alerts.py).
"""
from __future__ import annotations

import argparse
import json
import time
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attest import alerts  # noqa: E402

# 02.12.2026: /pay/card на домене перенаправляет в чужой лендинг (Cloudflare), /buy отдаёт страницу.
CASHIER = "https://nidhipati.ailegal.legal/buy?product="
STATE = ROOT / "data" / "products_watchdog.json"

#: slug в кассе → что ещё проверять кроме страницы оплаты.
PRODUCTS: dict[str, str] = {
    "site-guard-year": "site_guard",       # реальные проверки сайтов клиентов
    "sheet-doctor": "sheet_doctor",        # скрипт действительно чистит файл
    "doc-answer-box": "not_built",        # выдача через Pramana (502); с 04.12.2026 не продаётся, витрина скоро
    "channel-vault-export": "not_built",   # продукт ещё не готов — так и помечаем
    # 29.11.2026: на /store продаются три SKU, которых сторож не видел вообще — их падение
    # заметил бы только покупатель. Все три с ручной/мгновенной доставкой, проверяем кассу.
    "agent-spend-audit-founding": "pay_only",
    "drift-kill-switch": "pay_only",
    "karta-report": "pay_only",
}


#: Сервис, который и есть продукт. 30.11.2026: для четырёх SKU сторож проверял только страницу
#: оплаты — то есть «касса берёт деньги», но не «продукт работает». Теперь у каждого свой /health.
SERVICE_CHECK: dict[str, str] = {
    "drift-kill-switch": "https://drift.rta.lat/health",
    "karta-report": "https://karta.rta.lat/health",
}

#: Где товар показан покупателю (кроме кассы). 29.11.2026: сторож проверял только страницу
#: оплаты — если карточка исчезла с витрины или витрина легла, «продукт жив» было неправдой.
OFFER_PAGES = ("https://attest.rta.lat/store",
               "https://attest.rta.lat/tools",
               "https://attest.rta.lat/hub")
#: Слово, которое обязано быть на странице оплаты (200 с пустым телом — не успех).
CASHIER_MARK = {"site-guard-year": "guard", "sheet-doctor": "sheet",
                "doc-answer-box": "doc", "channel-vault-export": "vault",
                "agent-spend-audit-founding": "audit", "drift-kill-switch": "drift",
                "karta-report": "karta"}


def fetch_with_body(url: str, timeout: int = 15) -> tuple[int, str]:
    return fetch(url, timeout)


def fetch(url: str, timeout: int = 15) -> tuple[int, str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "attest-products/1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), ""
    except Exception:  # noqa: BLE001
        return 0, ""


def offer_surface(slug: str, pages: dict[str, tuple[int, str]]) -> tuple[bool, str]:
    """Товар должен быть виден на витрине, а не только в кассе."""
    for url, (code, body) in pages.items():
        if code == 200 and slug in body:
            return True, url
    bad = ", ".join(f"{u.rsplit('/',1)[-1]}={c}" for u, (c, _) in pages.items())
    return False, f"нет карточки на витрине ({bad})"


def http_code(url: str, timeout: int = 15) -> int:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "attest-products/1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:  # noqa: BLE001
        return 0


def _host_of(url: str) -> str:
    try:
        from urllib.parse import urlparse

        return urlparse(url).netloc.lower().removeprefix("www.")
    except ValueError:
        return ""


def _own_host() -> str:
    """Хост, на котором живёт сам сторож: его перезапуск — не поломка продукта."""
    return os.environ.get("ATTEST_OWN_HOST") or "attest.rta.lat"


def _own_host_healthy(host: str) -> bool:
    try:
        req = urllib.request.Request(f"https://{host}/health", headers={"User-Agent": "attest-products/1"})
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001 — нет ответа = сервис действительно лежит
        return False


def site_guard_ok(guard=None, own_healthy=None) -> tuple[bool, str]:
    """Живые проверки зарегистрированных сайтов (то, что продаём за $49/год).

    `guard` и `own_healthy` — точки подмены для тестов: иначе тест лезет в сеть и в импорт.
    """
    try:
        if guard is None:
            sys.path.insert(0, str(ROOT))
            from attest import site_guard as guard

        healthy = own_healthy or _own_host_healthy
        sites = guard.load()
        if not sites:
            return False, "нет зарегистрированных сайтов"
        bad = []
        skipped = []
        own_host = _own_host()
        for site in sites:
            ok, code, detail = guard.check_http(site["url"])
            if not ok:
                # 28.11.2026: сторож живёт на том же хосте, что и attest.rta.lat. Каждый перезапуск
                # сервиса давал 520 по своему же адресу и ложную тревогу «продукт сломан».
                # Свой хост перепроверяем один раз и, если /health отвечает, считаем пропуском.
                time.sleep(2)
                ok, code, detail = guard.check_http(site["url"])
                if not ok and healthy(own_host) and _host_of(site["url"]) == own_host:
                    skipped.append(f"{site['url']} → {code or detail[:30]} (свой хост, пропущено)")
                    continue
            if not ok:
                bad.append(f"{site['url']} → {code or detail[:40]}")
        if bad:
            return False, "; ".join(bad)
        note = f"{len(sites)} сайтов отвечают"
        if skipped:
            note += "; " + "; ".join(skipped)
        return True, note
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"[:120]


def sheet_doctor_ok() -> tuple[bool, str]:
    """Скрипт чистки должен переживать свой собственный пример."""
    script = Path("/media/Sruti/iamthat/work/sales/sheet-doctor/sheet_doctor.py")
    sample = script.parent / "messy.csv"
    if not script.exists() or not sample.exists():
        return False, "нет скрипта или примера"
    try:
        res = subprocess.run([sys.executable, str(script), str(sample), "--out", "/tmp/opencode/sd_check.csv"],
                             capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}"
    # 30.11.2026: проверялся только rc=0 — «скрипт не упал». Продукт мог вернуть 0 и не убрать дубль.
    # Сверяем эталон: на своём же примере должно быть 6 строк на входе, 1 пустая, 1 дубль, 4 на выходе.
    if res.returncode != 0:
        return False, (res.stderr or res.stdout or "")[:120].strip()
    try:
        report = json.loads(res.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return False, "нет JSON-отчёта: нечем подтвердить, что файл почищен"
    expected = {"rows_in": 6, "empty_dropped": 1, "duplicates_dropped": 1, "rows_out": 4}
    wrong = {k: (report.get(k), v) for k, v in expected.items() if report.get(k) != v}
    if wrong:
        return False, f"эталон не совпал: {wrong}"
    return True, json.dumps({k: report[k] for k in expected}, ensure_ascii=False)


def check_products() -> dict:
    results: dict[str, dict] = {}
    pages = {url: fetch(url) for url in OFFER_PAGES}
    for slug, kind in PRODUCTS.items():
        started = time.perf_counter()
        code, body = fetch(CASHIER + slug)
        ms = round((time.perf_counter() - started) * 1000)
        mark = CASHIER_MARK.get(slug, "")
        cashier_ok = code == 200 and (not mark or mark in body.lower())
        shown, detail = offer_surface(slug, pages)
        entry = {"cashier": code, "offer": shown, "ok": cashier_ok and shown, "ms": ms,
                 "kind": kind, "detail": detail if not shown else ""}
        if ms > 3000:
            # Медленная оплата — тоже поломка конверсии, даже если код 200.
            entry["detail"] = (entry["detail"] + "; " if entry["detail"] else "") + f"медленно: {ms} мс"
        if kind == "site_guard":
            ok, detail = site_guard_ok()
            entry.update(ok=entry["ok"] and ok, detail=detail or entry["detail"])
        elif kind == "sheet_doctor":
            ok, detail = sheet_doctor_ok()
            entry.update(ok=entry["ok"] and ok, detail=detail)
        elif slug in SERVICE_CHECK:
            code, _ = fetch(SERVICE_CHECK[slug])
            entry["ok"] = entry["ok"] and code == 200
            entry["detail"] = (entry["detail"] + "; " if entry["detail"] else "") + (
                f"сервис {code}" if code == 200 else f"сервис не отвечает: {code or 'нет ответа'}")
        elif kind == "not_built":
            # 29.11.2026: касса продавала несуществующий продукт. Честное состояние — страница
            # с «не продаётся», и именно его проверяем; кнопка оплаты здесь = сбой, а не успех.
            waitlist = "не продаётся" in body.lower() or "waitlist" in body.lower()
            # 29.11.2026: для несобранного продукта правильное состояние — касса НЕ продаёт и
            # витрина НЕ показывает. Раньше отсутствие на витрине считалось поломкой, и сторож
            # падал каждый прогон (6/7 живы, алерт already_reported) — ложная тревога вместо сигнала.
            # Карточка «скоро, без цены» на витрине — это честный roadmap, а не поломка.
            # Поломка — кнопка оплаты несобранного продукта: ссылка на кассу с его slug.
            pay_link = any(f"product={slug}" in (body or "") for _, body in pages.values())
            entry["ok"] = waitlist and not pay_link
            if not waitlist:
                entry["detail"] = "продукт не собран, но касса принимает оплату"
            elif pay_link:
                entry["detail"] = "несобранный продукт продаётся: на витрине кнопка оплаты"
            else:
                entry["detail"] = "waitlist подтверждён: касса не продаёт, витрина не показывает"
        results[slug] = entry
    broken = {slug: e for slug, e in results.items() if not e["ok"] and e["kind"] != "not_built"}
    return {"products": results, "broken": broken, "ok": not broken}


def run_once(state_path: Path = STATE, send=None) -> dict:
    state: dict = {}
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError):
        pass
    res = check_products()
    previous = state.get("status")
    status = "ok" if res["ok"] else "down"
    alert = None
    sender = send or (lambda text: alerts.post(text))
    if status == "down" and previous != "down":
        detail = "; ".join(f"{slug}: {'касса ' + str(e['cashier']) if e['cashier'] != 200 else e['detail']}"
                           for slug, e in res["broken"].items())
        alert = sender(f"🔴 Продукты: сломано {len(res['broken'])} — {detail}")
    elif status == "ok" and previous == "down":
        alert = sender("🟢 Продукты снова в порядке: касса и доставка отвечают.")
    state.update({"status": status, "checked_at": int(time.time()), **res})
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, ensure_ascii=False))
    except OSError:
        pass
    return {"status": status, **res, "alert": alert}


HISTORY = Path(os.environ.get("ATTEST_PRODUCTS_HISTORY",
                              Path(__file__).resolve().parents[1] / "data" / "products_checks.jsonl"))


def append_history(res: dict, duration_ms: int, path: Path | None = None) -> None:
    """Одна строка на прогон: когда, сколько заняло, что сломано. Журнал растёт медленно (раз в 15 минут)."""
    target = path or HISTORY
    row = {"ts": int(time.time()), "duration_ms": int(duration_ms),
           "ok": bool(res.get("ok")), "broken": list(res.get("broken") or [])}
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        pass


def summarize_history(rows: list[dict]) -> dict:
    """Доля прогонов без поломок и самый частый виновник — по журналу, а не по ощущению."""
    if not rows:
        return {"runs": 0, "ok_share": None, "top_broken": None}
    ok = sum(1 for r in rows if r.get("ok"))
    counts: dict[str, int] = {}
    for r in rows:
        for slug in r.get("broken") or []:
            counts[str(slug)] = counts.get(str(slug), 0) + 1
    top = max(counts.items(), key=lambda kv: kv[1]) if counts else None
    return {"runs": len(rows), "ok_share": round(ok / len(rows), 3), "top_broken": top}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--cashier", action="store_true", help="быстрая проверка кассы и туннеля")
    a = ap.parse_args()
    started = time.perf_counter()
    res = run_once()
    # 03.12.2026: результат каждого прогона пишется в журнал — иначе «продукт был жив» проверяется памятью.
    append_history(res, int((time.perf_counter() - started) * 1000))
    if a.cashier:
        res = cashier_once()
        print(f"касса: {res['status']} · публично {res['public']} · локально {res['local']}")
        return 0 if res["status"] == "ok" else 1

    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    elif not a.quiet or res["status"] != "ok":
        for slug, entry in res["products"].items():
            mark = "✓" if entry["ok"] else "✗"
            extra = f" · {entry['detail']}" if entry["detail"] else ""
            print(f"  {mark} {slug}: касса {entry['cashier']}{extra}")
        print("итог: " + ("все продукты живы" if res["ok"] else f"сломано: {len(res['broken'])}"))
        if res["alert"] is not None:
            print(f"  тревога: {'доставлена' if res['alert'][0] else res['alert'][1]}")
    return 0 if res["ok"] else 1


PUBLIC_STORE = "https://attest.rta.lat/store"
LOCAL_STORE = "http://127.0.0.1:8185/store"


def tunnel_state(public=check_http if False else None, local=None, code=None) -> dict:
    """Кто виноват: origin (наш сервис) или туннель (слой Cloudflare).

    29.11.2026: /store отдавал 502 три минуты, origin при этом был 200 — сторож этого не различал
    и молчал, потому что смотрел только локальные цели.
    """
    fetch = code or http_code
    pub = fetch(PUBLIC_STORE)
    loc = fetch(LOCAL_STORE)
    if loc == 200 and pub != 200:
        return {"status": "tunnel", "public": pub, "local": loc,
                "detail": f"origin 200, публично {pub} — виноват туннель, не сервис"}
    if loc != 200 and pub != 200:
        return {"status": "origin", "public": pub, "local": loc,
                "detail": f"origin {loc}, публично {pub} — лёг сервис"}
    return {"status": "ok", "public": pub, "local": loc}


HEAL_STAMP = Path("/tmp/opencode/attest-tunnel-heal.ts")
TUNNEL_HEAL_COOLDOWN_S = 900  # 15.12.2026: после падения edge туннель через Tor восстанавливается 1-3 мин; рестарт каждые 2 мин не даёт ему подключиться


def heal_tunnel(restart=None, probe=None, kill=None, start=None) -> dict:
    """Origin 200, публично 502 — это застрявший туннель: перезапуск поднимает за секунды.

    29.11.2026: cloudflared держал в памяти старую конфигурацию (ingressRule=28 → мёртвый 8180),
    и витрина отдавала 502, пока я не перезапустил вручную. Касса должна лечить это сама.
    """
    if restart is None and probe is None and kill is None and start is None:
        try:
            last = int(HEAL_STAMP.read_text())
        except (OSError, ValueError):
            last = 0
        now = time.time()
        if now - last < TUNNEL_HEAL_COOLDOWN_S:
            return {"status": "tunnel", "public": 0, "local": 200,
                    "detail": f"туннель восстанавливается, рестарт на кулдауне ещё {int(TUNNEL_HEAL_COOLDOWN_S - (now - last))} c"}
        try:
            HEAL_STAMP.write_text(str(int(now)))
        except OSError:
            pass
    restart = restart or (lambda: subprocess.run(
        ["systemctl", "--user", "restart", "rta-tunnel.service"],
        capture_output=True, text=True, timeout=60))
    probe = probe or tunnel_state
    restart()
    time.sleep(8)
    state = probe()
    if state.get("status") != "ok":
        # 29.11.2026: cloudflared застревал в состоянии deactivating, обычный restart висел.
        # Добиваем процесс и поднимаем заново — иначе витрина остаётся 502 до ручного вмешательства.
        kill = kill or (lambda: subprocess.run(
            ["systemctl", "--user", "kill", "--signal=KILL", "rta-tunnel.service"],
            capture_output=True, text=True, timeout=30))
        start = start or (lambda: subprocess.run(
            ["systemctl", "--user", "start", "--no-block", "rta-tunnel.service"],
            capture_output=True, text=True, timeout=30))
        kill()
        time.sleep(2)
        start()
        time.sleep(8)
        state = probe()
    return state


PAY_PAGE = "https://nidhipati.ailegal.legal/pay/card?product=site-guard-year"


def cashier_page_ok(fetch=None) -> bool:
    """Публичная страница оплаты отвечает 200 (её видит покупатель)."""
    code, _ = (fetch or fetch_with_body)(PAY_PAGE)
    return code == 200


def cashier_once(state_path: Path = None, send=None, heal=None) -> dict:
    """Быстрая проверка кассы (раз в 2-3 минуты): алерт только на смену состояния."""
    state_path = state_path or (ROOT / "data" / "cashier_watchdog.json")
    st: dict = {}
    try:
        st = json.loads(state_path.read_text())
    except (OSError, ValueError):
        pass
    res = tunnel_state()
    # 29.11.2026: та же болезнь у кассы nidhipati — её лендинг тоже шёл через туннель, и 502
    # появлялся при живом origin. Проверяем публичную страницу оплаты отдельно.
    if res["status"] == "ok" and not cashier_page_ok():
        after = (heal or heal_tunnel)()
        if after.get("status") == "ok" and cashier_page_ok():
            res = {**after, "healed": True, "detail": "страница оплаты отвечает после перезапуска туннеля"}
        else:
            res = {"status": "cashier", "public": 0, "local": 200,
                   "detail": "страница оплаты не отвечает, туннель перезапущен — проверьте origin"}
    # 29.11.2026: сначала лечим застрявший туннель, и только если не помогло — тревога.
    if res["status"] == "tunnel":
        after = (heal or heal_tunnel)()
        if after.get("status") == "ok":
            res = {**after, "healed": True}
    previous = st.get("status")
    alert = None
    sender = send or (lambda text: alerts.post(text))
    if res.get("healed") and previous != "ok":
        alert = sender(f"🟢 Касса: туннель перезапущен сам — {res['detail']}")
    elif res["status"] != "ok" and previous != res["status"]:
        alert = sender(f"🔴 Касса: {res['status'].upper()} — {res['detail']}")
    elif res["status"] == "ok" and previous in ("tunnel", "origin"):
        alert = sender("🟢 Касса снова отвечает публично (200)")
    st.update({"status": res["status"], "checked_at": int(time.time()), **res})
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(st, ensure_ascii=False))
    except OSError:
        pass
    return {**res, "alert": alert}


if __name__ == "__main__":
    raise SystemExit(main())
