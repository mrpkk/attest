#!/usr/bin/env python3
"""Внешний сторож attest: /health и /verify → тревога в Slack при смене состояния.

Почему отдельным процессом: если сервис лежит, он сам о себе не сообщит. Сторож
ходит снаружи, помнит прошлое состояние и пишет **один раз** на падение и один раз
на возврат — иначе тревога превращается в спам.

    python3 scripts/watchdog.py              # проверить и, если надо, сообщить
    python3 scripts/watchdog.py --quiet      # только при проблеме (для cron)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from attest import alerts  # noqa: E402

BASE = "https://attest.rta.lat"
# Проверяем не только «жив», но и путь продажи: страница бесплатного скана и
# счётчик воронки. Упавший /free-scan — это потерянный покупатель, а /health при
# этом может отвечать 200.
CHECKS = ("/health", "/free-scan", "/api/funnel")
STATE = ROOT / "data" / "watchdog.json"


#: Порог «медленно»: 200, но человек уже ушёл. 3 с — это в 3 раза больше нормы аттеста (~1 с через CF).
SLOW_SECONDS = 3.0


def probe(url: str, timeout: int = 12) -> int:
    return probe_timed(url, timeout)[0]


def probe_timed(url: str, timeout: int = 12) -> tuple[int, float]:
    """Код ответа и время в секундах.

    30.11.2026: сторож смотрел только код. Сайт, отвечающий 200 за 8 секунд при таймауте 12,
    считался здоровым — хотя посетитель к этому моменту уже ушёл, и это хуже честного 502.
    """
    import time as _time

    started = _time.perf_counter()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "attest-watchdog/1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = int(resp.status)
            resp.read(64)
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
    except Exception:  # noqa: BLE001 — сеть/таймаут
        code = 0
    return code, round(_time.perf_counter() - started, 2)


def check(base: str = BASE, probes=None, timed=None) -> dict:
    measured = {}
    for path in CHECKS:
        if timed is not None:
            measured[path] = timed(f"{base}{path}")
        elif probes is not None:
            measured[path] = ((probes or probe)(f"{base}{path}"), 0.0)
        else:
            measured[path] = probe_timed(f"{base}{path}")
    results = {path: code for path, (code, _) in measured.items()}
    bad = {path: code for path, code in results.items() if code != 200}
    slow = {path: seconds for path, (code, seconds) in measured.items()
            if code == 200 and seconds > SLOW_SECONDS}
    return {"ok": not bad and not slow, "results": results, "bad": bad, "slow": slow}


def run_once(state_path: Path = STATE, base: str = BASE, probes=None,
             send=None) -> dict:
    state = {}
    try:
        state = json.loads(state_path.read_text())
    except (OSError, ValueError):
        pass
    res = check(base, probes)
    # Медленно — не «упал»: отдельное состояние, иначе slow-алерт уходил бы через канал падений
    # и сбрасывал cooldown восстановления.
    status = "down" if res["bad"] else "ok"
    previous = state.get("status")
    sent = None
    sender = send or (lambda text: alerts.post(text))

    if status == "ok" and res.get("slow"):
        detail = ", ".join(f"{p} → {s} с" for p, s in res["slow"].items())
        if state.get("slow") != (sorted(res["slow"]) or None):
            sent = sender(f"⚠️ attest медленный (200, но дольше {SLOW_SECONDS:.0f} с): {detail}")
    elif status == "down" and previous != "down":
        detail = ", ".join(f"{p} → {c}" for p, c in res["bad"].items())
        if send is None:
            # 30.11.2026: сторож слал текст напрямую и не звал alert_down — из-за этого /health
            # показывал last_down_alert_at: null, хотя сайт лежал (530 29.11). Вызываем общий канал,
            # чтобы состояние в /health было правдой, а не «алертов не было».
            sent = alerts.alert_down(detail, url=None)
            sent = (bool(sent.get("sent")), sent.get("reason", ""))
        else:
            sent = sender(f"🔴 attest недоступен: {detail}. Проверить: "
                          f"systemctl status attest; journalctl -u attest -n 40")
    elif status == "ok" and previous == "down":
        sent = sender("🟢 attest снова отвечает 200.")
        try:
            # Сброс cooldown: иначе следующее падение в течение 15 минут останется без тревоги.
            alerts.reset()
        except Exception:  # noqa: BLE001 — сброс не должен ломать сторож
            pass

    state.update({"status": status, "checked_at": int(time.time()),
                  "results": res["results"], "slow": sorted(res.get("slow") or []) or None})
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, ensure_ascii=False))
    except OSError:
        pass
    return {"status": status, **res, "alert": sent}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = run_once()
    if a.json:
        print(json.dumps(res, ensure_ascii=False))
    elif not a.quiet or res["status"] != "ok":
        print(f"attest: {res['status']}")
        for path, code in res["results"].items():
            print(f"  {path} → {code}")
        if res["alert"] is not None:
            print(f"  тревога: {'доставлена' if res['alert'][0] else res['alert'][1]}")
    return 0 if res["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
