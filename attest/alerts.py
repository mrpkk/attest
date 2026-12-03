"""Алерты attest: падение и всплеск ошибок → Slack-совместимый webhook.

Зачем. Сервис живёт без присмотра; «упало» и «сыпет 500-ми» до сих пор замечал
только тот, кто сам зашёл на /health. Здесь два сигнала:

* `watchdog.py` — внешний проход: /health и /verify отвечают не 200 → тревога;
* `alert_errors()` — внутренний счётчик 5xx: если за окно их больше порога,
  сообщение уходит один раз за окно, а не на каждый запрос.

Транспорт — Slack incoming webhook (`{"text": "..."}`), потому что он же
принимается Mattermost и большинством «slack-compatible» приёмников. Адрес
берётся из `ATTEST_SLACK_WEBHOOK` в `~/.env`; без него алерты пишутся в лог и
считаются недоставленными — молчания не изображаем.
"""
from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

log = logging.getLogger("attest.alerts")

ENV_KEY = "ATTEST_SLACK_WEBHOOK"
ERROR_WINDOW_SECONDS = 300.0
ERROR_THRESHOLD = 5
_state = {"sent_at": 0.0, "errors": [], "down_sent_at": 0.0, "last_ok_at": 0.0}


def _env_value(key: str) -> str:
    value = os.environ.get(key, "").strip()
    if value:
        return value
    try:
        for line in (Path.home() / ".env").read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{key}="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def webhook_configured() -> bool:
    return bool(_env_value(ENV_KEY))


def webhook_problem(url: str | None = None) -> str:
    """Почему webhook не заработает — до того, как случится авария.

    03.12.2026: `webhook_configured()` считал настроенным любой непустой текст, поэтому опечатка или
    перевод строки в ~/.env давали «slack» в /health, а тревога при падении уходила в никуда и только
    потом — в запасной канал. Теперь форма проверяется: https, без пробелов, у Slack — путь /services/.
    """
    raw = url if url is not None else _env_value(ENV_KEY)
    if not raw:
        return "webhook не задан"
    if any(ch.isspace() for ch in raw):
        return "адрес содержит пробел или перевод строки — Slack его не примет"
    low = raw.lower()
    if not low.startswith("https://"):
        rest = low.split("://", 1)[-1]
        host = rest.split("/", 1)[0].split(":")[0]
        # Локальный релей/тестовый приёмник по http — допустимая цель; внешний http Slack отвергнет.
        if host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
            return "нужен https:// — Slack и Mattermost не принимают http"
    host = low.split("/", 3)[2] if "/" in low[8:] else low[8:]
    path = "/" + low.split("/", 3)[3] if low.count("/") >= 3 else ""
    if "hooks.slack.com" in host and not path.startswith("/services/"):
        return "для hooks.slack.com путь должен начинаться с /services/"
    if not path.strip("/"):
        return "в адресе нет пути — это не webhook"
    return ""


#: Запасной канал. Slack-webhook владелец ещё не завёл (26.11.2026: в ~/.env ноль совпадений),
#: поэтому тревога уходила только в journalctl — то есть её никто не видел. Telegram-канал проекта
#: уже работает, и он честно называется запасным, а не «Slack».
TG_TOKEN_KEY = "TG_TOKEN"
TG_CHAT_KEY = "ATTEST_ALERT_CHAT"
TG_CHAT_DEFAULT = "330822359"  # личный чат владельца, тот же, куда пишут другие сторожа
TG_API = "https://api.telegram.org"


def _post_telegram(text: str, timeout: int = 25) -> tuple[bool, str]:
    """Отправка в Telegram через Tor. Токен идёт в конфиге curl по stdin, не в argv."""
    import subprocess

    token = _env_value(TG_TOKEN_KEY)
    chat = _env_value(TG_CHAT_KEY) or TG_CHAT_DEFAULT
    if not token:
        return False, "telegram_not_configured"
    cfg = ('socks5-hostname = "127.0.0.1:9050"\n'
           f'url = "{TG_API}/bot{token}/sendMessage"\n'
           'header = "Content-Type: application/x-www-form-urlencoded"\n'
           'data-urlencode = "chat_id=' + chat + '"\n'
           'data-urlencode = "text=' + text[:3500].replace('"', "'") + '"\n'
           f"silent\nmax-time = {timeout}\n")
    try:
        r = subprocess.run(["curl", "-s", "-K", "-"], input=cfg, capture_output=True,
                           text=True, timeout=timeout + 10)
        ok = '"ok":true' in r.stdout.replace(" ", "")
        return ok, "" if ok else f"telegram_{r.stdout[:60].strip() or 'no_response'}"
    except Exception as exc:  # noqa: BLE001 — тревога не должна ронять сервис
        return False, f"telegram_{type(exc).__name__}"


def _transient(reason: str) -> bool:
    """Стоит ли повторять: сеть, таймаут, 429 и 5xx — да; 4xx (кроме 429) — нет, повтор бесполезен."""
    if reason.startswith("http_"):
        code = int(reason.split("_", 1)[1] or 0)
        return code == 429 or 500 <= code < 600
    return True


def slack_escape(text: str) -> str:
    """Slack/Mattermost трактуют <, > и & как разметку: без экранирования текст алерта ломается.

    Порядок важен: сначала &, иначе получим &amp;lt; из уже экранированного <.
    """
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def post(text: str, url: str | None = None, timeout: int = 10,
         attempts: int = 2, retry_delay: float = 2.0) -> tuple[bool, str]:
    """Отправить сообщение. (доставлено, причина отказа) — без исключений наружу.

    Один повтор на транзиентную ошибку (сеть, 429, 5xx): webhook-приёмники падают и
    восстанавливаются, а потерянный алерт — это «тишина вместо тревоги» (26.11.2026).
    """
    target = url or _env_value(ENV_KEY)
    if target and url is None and webhook_problem(target):
        # Настроен, но заведомо мёртв: не тратим попытку на инцидент — сразу запасной канал.
        why = webhook_problem(target)
        note = f"⚠️ Slack webhook настроен неверно ({why}). "
        ok2, why2 = _post_telegram(note + text)
        log.warning("webhook: %s; Telegram: %s (%s)", why, ok2, why2)
        if ok2:
            _mark_delivered()
            return True, ""
        _keep_undelivered(text, f"webhook_config:{why}; telegram:{why2}")
        return False, f"webhook_config:{why}; telegram:{why2}"
    if not target:
        ok, why = _post_telegram(text)
        if ok:
            _mark_delivered()
        log.warning("alert без webhook, отправлен в Telegram: %s (доставлено=%s %s)",
                    text[:160], ok, why)
        if not ok:
            _keep_undelivered(text, why)
        return ok, ("" if ok else why)
    payload = json.dumps({"text": slack_escape(text[:1900])}).encode("utf-8")
    req = urllib.request.Request(
        target, data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "attest-alerts/1"})
    reason = ""
    for attempt in range(max(1, attempts)):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    _mark_delivered()
                    return True, ""
                reason = f"http_{resp.status}"
        except urllib.error.HTTPError as exc:
            reason = f"http_{exc.code}"
        except Exception as exc:  # noqa: BLE001 — сеть/таймаут: алерт не должен ронять сервис
            reason = f"{type(exc).__name__}"
        if attempt + 1 < max(1, attempts) and _transient(reason) and retry_delay > 0:
            time.sleep(retry_delay)
        elif not _transient(reason):
            break
    if url is None:
        # 29.11.2026: webhook из ~/.env может быть мёртвым (отозван, 404) — тогда алерт молча
        # исчезал. Явный url (тесты, ручной вызов) — это осознанная цель, для неё фолбэка нет.
        note = f"⚠️ Slack webhook не принял ({reason}). "
        ok2, why2 = _post_telegram(note + text)
        log.warning("webhook %s; Telegram: %s (%s)", reason, ok2, why2)
        if ok2:
            _mark_delivered()
        else:
            _keep_undelivered(text, f"webhook:{reason}; telegram:{why2}")
        return ok2, ("" if ok2 else f"webhook:{reason}; telegram:{why2}")
    return False, reason


def delivery_channel() -> str:
    """Куда реально уйдёт алерт: slack (webhook), telegram (запасной) или никуда."""
    if webhook_configured() and not webhook_problem():
        return "slack"
    if _env_value(TG_TOKEN_KEY):
        return "telegram"
    return "none"


def alert_errors(count: int = 1, now: float | None = None,
                 threshold: int = ERROR_THRESHOLD, url: str | None = None,
                 reason: str = "") -> dict:
    """Учесть `count` ошибок 5xx; при превышении порога — одно сообщение за окно.

    29.11.2026: в алерте не было ни пути, ни кода — в 3 утра «5 ошибок 5xx» не говорит, где искать.
    `reason` приходит из `_send_json` («GET /api/scan → 500»).
    """
    _hydrate()
    now = time.time() if now is None else now
    recent = [t for t in _state["errors"] if now - t <= ERROR_WINDOW_SECONDS]
    recent.extend([now] * max(1, int(count)))
    _state["errors"] = recent
    if len(recent) < threshold:
        return {"sent": False, "reason": "below_threshold", "errors": len(recent)}
    if _state["sent_at"] and now - _state["sent_at"] < ERROR_WINDOW_SECONDS:
        return {"sent": False, "reason": "already_sent", "errors": len(recent)}
    where = f" Последняя: {reason[:120]}." if reason else ""
    ok, why = post(
        f"⚠️ attest: {len(recent)} ошибок 5xx за {int(ERROR_WINDOW_SECONDS // 60)} мин.{where} "
        f"Проверить: https://attest.rta.lat/stats и journalctl -u attest", url=url)
    if ok:
        _state["sent_at"] = now
    _save_state()
    return {"sent": ok, "errors": len(recent), "reason": why or "sent"}


def alert_down(reason: str = "", now: float | None = None,
               cooldown: float = 900.0, url: str | None = None) -> dict:
    """Сервис недоступен/не отвечает: одно сообщение за 15 минут, а не каждую минуту.

    Отдельный счётчик от алертов 5xx: падение сервиса и всплеск ошибок — разные события,
    и глушить одно другим нельзя.
    """
    _hydrate()
    now = time.time() if now is None else now
    if _state["down_sent_at"] and now - _state["down_sent_at"] < cooldown:
        return {"sent": False, "reason": "already_sent"}
    ok, why = post(f"🔴 attest DOWN: {reason[:160] or 'health недоступен'} · "
                   f"проверить: systemctl --user status attest, journalctl -u attest", url=url)
    if ok:
        _state["down_sent_at"] = now
    _save_state()
    return {"sent": ok, "reason": why or "sent"}


#: Отдельный счётчик для платёжных отказов: это не 5xx и не падение сервиса, но деньги не приходят.
PAYMENT_WINDOW_SECONDS = 900.0
PAYMENT_THRESHOLD = 3
_payment_state = {"fails": [], "sent_at": 0.0}


def alert_payment_failure(reason: str = "", now: float | None = None,
                          threshold: int = PAYMENT_THRESHOLD, url: str | None = None) -> dict:
    """Платёж не проходит N раз за окно — одно сообщение.

    Зачем отдельно. Молчаливый отказ кассы выглядит как «нет продаж»: клиент уходит, метрики
    остаются ровными. Тревога по 5xx этого не ловит, потому что отказ платёжный — 402/400.
    """
    now = time.time() if now is None else now
    recent = [t for t in _payment_state["fails"] if now - t <= PAYMENT_WINDOW_SECONDS]
    recent.append(now)
    _payment_state["fails"] = recent
    if len(recent) < threshold:
        return {"sent": False, "reason": "below_threshold", "fails": len(recent)}
    if now - _payment_state["sent_at"] < PAYMENT_WINDOW_SECONDS:
        return {"sent": False, "reason": "already_sent", "fails": len(recent)}
    ok, why = post(f"💳 attest: {len(recent)} отказов оплаты за "
                   f"{int(PAYMENT_WINDOW_SECONDS // 60)} мин ({reason[:80]}). "
                   f"Проверить: https://attest.rta.lat/api/funnel и /stats", url=url)
    if ok:
        _payment_state["sent_at"] = now
    return {"sent": ok, "fails": len(recent), "reason": why or "sent"}


def reset_payment_state() -> None:
    _payment_state["fails"] = []
    _payment_state["sent_at"] = 0.0


def status() -> dict:
    """Что видно снаружи: настроен ли канал и когда последний раз что-то уходило."""
    return {"webhook_configured": webhook_configured(),
            "webhook_problem": webhook_problem(),
            "delivery_channel": delivery_channel(),
            "last_error_alert_at": _state["sent_at"] or None,
            "last_down_alert_at": _state["down_sent_at"] or None,
            "undelivered": len(undelivered()),
            "last_ok_at": (_state.get("last_ok_at") or _load_delivery_state()) or None,
            "last_ok_age_s": round(time.time() - (_state.get("last_ok_at") or _load_delivery_state()), 1)
            if (_state.get("last_ok_at") or _load_delivery_state()) else None}


def reset() -> None:
    """Сбросить состояние (для тестов и для нового окна)."""
    _state["sent_at"] = 0.0
    _state["last_ok_at"] = 0.0
    _state["down_sent_at"] = 0.0
    _state["errors"] = []


def _main(argv: list[str] | None = None) -> int:
    """CLI: `python -m attest.alerts --status` и `--test` (реальная отправка в канал)."""
    import argparse
    import json as _json

    ap = argparse.ArgumentParser(description="attest: алерты")
    ap.add_argument("--status", action="store_true", help="показать, настроен ли канал")
    ap.add_argument("--test", action="store_true", help="отправить тестовый алерт в канал")
    ap.add_argument("--redeliver", action="store_true", help="повторить недоставленные алерты")
    a = ap.parse_args(argv)
    if a.status or not (a.status or a.test):
        print(_json.dumps(status(), ensure_ascii=False))
    if a.redeliver:
        print(_json.dumps(redeliver(), ensure_ascii=False))
        return 0
    if a.test:
        ok, why = post("🧪 attest: тестовый алерт (проверка канала). Если видите это — алерты работают.")
        print(_json.dumps({"delivered": ok, "detail": why or "ok"}, ensure_ascii=False))
        return 0 if ok else 1
    return 0


UNDELIVERED = Path(os.environ.get("ATTEST_UNDELIVERED")
                    or (Path.home() / ".local" / "state" / "attest-undelivered.jsonl"))


def _keep_undelivered(text: str, why: str) -> None:
    """Алерт, который не дошёл ни в Slack, ни в Telegram, нельзя терять молча.

    29.11.2026: при отказе обоих каналов оставалась только строка в логе. Теперь текст лежит в файле,
    /health показывает количество, а `--redeliver` пробует отправить снова.
    """
    try:
        UNDELIVERED.parent.mkdir(parents=True, exist_ok=True)
        with UNDELIVERED.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": round(time.time(), 1), "why": why, "text": text[:1500]},
                                ensure_ascii=False) + "\n")
    except OSError:
        pass


def undelivered(limit: int = 200) -> list[dict]:
    rows: list[dict] = []
    try:
        for line in UNDELIVERED.read_text(encoding="utf-8", errors="ignore").splitlines()[-limit:]:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        return []
    return rows


#: Алерт старше этого не переотправляем: тревога «сломано» из прошлого часа после восстановления
#: вводит в заблуждение сильнее, чем молчание. Такие строки списываются как устаревшие.
UNDELIVERED_TTL_SECONDS = 6 * 3600


def redeliver(sender=None, now: float | None = None,
              ttl: int = UNDELIVERED_TTL_SECONDS) -> dict:
    """Повторить отправку накопленного. Успешные и устаревшие строки удаляются, остальные остаются."""
    send = sender or (lambda text: post(text))
    now = time.time() if now is None else now
    rows = undelivered()
    stale = [r for r in rows if now - float(r.get("ts") or 0) > ttl]
    rows = [r for r in rows if now - float(r.get("ts") or 0) <= ttl]
    ok = 0
    left = []
    for row in rows:
        sent, _ = send(row.get("text") or "")
        if sent:
            ok += 1
        else:
            left.append(row)
    try:
        if left:
            UNDELIVERED.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in left))
        elif UNDELIVERED.exists():
            UNDELIVERED.unlink()
    except OSError:
        pass
    return {"tried": len(rows), "delivered": ok, "left": len(left), "stale_dropped": len(stale)}


ALERT_STATE = Path(os.environ.get("ATTEST_ALERT_STATE")
                   or (Path.home() / ".local" / "state" / "attest-alerts.json"))


_hydrated = False


def _hydrate() -> None:
    """Поднять счётчики с диска: без этого перезапуск обнулял окно 5xx и кулдаун.

    29.11.2026: сервис, который падает после 4 ошибок и поднимается, никогда не доходил до порога 5 —
    тревога молчала ровно в самом плохом сценарии.
    """
    global _hydrated
    if _hydrated:
        return
    _hydrated = True
    try:
        data = json.loads(ALERT_STATE.read_text())
    except (OSError, ValueError, TypeError):
        return
    try:
        _state["errors"] = [float(t) for t in data.get("errors") or []][-50:]
        _state["sent_at"] = float(data.get("sent_at") or 0.0)
        _state["down_sent_at"] = float(data.get("down_sent_at") or 0.0)
        _state["last_ok_at"] = float(data.get("last_ok_at") or 0.0)
    except (ValueError, TypeError):
        pass


def _save_state() -> None:
    try:
        ALERT_STATE.parent.mkdir(parents=True, exist_ok=True)
        ALERT_STATE.write_text(json.dumps({
            "last_ok_at": _state.get("last_ok_at", 0.0),
            "sent_at": _state.get("sent_at", 0.0),
            "down_sent_at": _state.get("down_sent_at", 0.0),
            "errors": _state.get("errors", [])[-50:],
        }))
    except OSError:
        pass


def _load_delivery_state() -> float:
    try:
        data = json.loads(ALERT_STATE.read_text())
        return float(data.get("last_ok_at") or 0.0)
    except (OSError, ValueError, TypeError):
        return 0.0


def _save_delivery_state(ts: float) -> None:
    _state["last_ok_at"] = ts
    _save_state()


def _mark_delivered() -> None:
    _state["last_ok_at"] = time.time()
    _save_delivery_state(_state["last_ok_at"])


if __name__ == "__main__":
    raise SystemExit(_main())
