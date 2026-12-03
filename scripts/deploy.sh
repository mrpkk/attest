#!/bin/bash
# Деплой attest с проверкой, что запущенный код — это HEAD.
# Причина (03.12.2026): restart падал с «Address already in use», старый процесс
# продолжал работать, а "active" показывал успех. Проверяем коммит в /health.
set -uo pipefail
cd "$(dirname "$0")/.."
if [ -n "$(git status --porcelain)" ]; then
  echo "дерево грязное: закоммить правки — иначе /health покажет старый HEAD при новом коде" >&2
  exit 2
fi
WANT=$(git rev-parse --short HEAD)
check() {
  curl -s -m 3 http://127.0.0.1:8185/health \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("commit",""))' 2>/dev/null
}
systemctl --user restart attest.service >/dev/null 2>&1 || true
for _ in $(seq 1 8); do
  sleep 1
  GOT=$(check)
  if [ "$GOT" = "$WANT" ]; then echo "deploy ok: $WANT"; exit 0; fi
done
echo "head $WANT не поднялся (сейчас: ${GOT:-нет ответа}) — снимаю висящий процесс" >&2
PID=$(ss -tlnp 2>/dev/null | grep ':8185' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "${PID:-}" ] && kill "$PID" 2>/dev/null && sleep 1
systemctl --user start attest.service >/dev/null 2>&1 || true
sleep 2
GOT=$(check)
if [ "$GOT" = "$WANT" ]; then echo "deploy ok after kill: $WANT"; exit 0; fi
echo "deploy FAILED: head $WANT, работает ${GOT:-нет ответа}" >&2
exit 1
