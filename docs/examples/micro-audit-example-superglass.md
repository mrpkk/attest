# Micro-audit (public, static) — superglass MCP/HTTP surface

- Дата: 2026-12-14
- Цель: https://github.com/royosherove/superglass (MCP server + local HTTP server)
- Скоуп: статический обзор публичного репо (mcp/server.ts, mcp/run.ts, server/app.ts, server/index.ts, cli). Без запуска, без динамического пентеста, без доступа к приватным окружениям.
- Метод: grep по опасным паттернам (exec/spawn/eval/fetch/auth/bind), чтение транспорт/сети/файловых операций.

## Что это
- Локальный редактор диаграмм. MCP-сервер (stdio, `@modelcontextprotocol/sdk`, `mcp/run.ts` использует `StdioServerTransport`) работает как клиент к локальному Superglass server (`backend`). HTTP API слушает по умолчанию `127.0.0.1` (DEFAULT_HOST), проверяет Host (только localhost).

## Наблюдения (факты)
- Транспорт MCP: stdio (`mcp/run.ts:22` StdioServerTransport) — не сетевой слушатель сам по себе. (+)
- HTTP сервер: bind по умолчанию 127.0.0.1 (`server/app.ts:75,87,337`), защита от DNS rebinding по Host/Origin (`146-159,755-773`). (+)
- Опасные exec/eval в ядре mcp/server+server/app не найдены grep-ом; `spawn` есть в cli/browser/running (запуск браузера/процесса) — ожидаемо для локального инструмента. (±)
- Файловые операции есть (`readFile/writeFile/rm/mkdir` в mcp/server.ts) — соответствует назначению (диаграммы/экспорт), но это поверхность записи/чтения файлов. (±)
- Явной auth/authz модели для HTTP API не видно (локальный trust boundary = localhost). Для локального режима нормально; риск при выставлении наружу. (- при неверной конфигурации)

## Риски (приоритет)
| Риск | Уровень | Почему | Фикс |
|---|---:|---|---|
| Случайная экспозиция HTTP API наружу (`--host 0.0.0.0`) без auth | Med | localhost-проверки ослабнутся конфигом; API управляет файлами/экспортом | Явный warning + auth token при non-local bind; запрет 0.0.0.0 по умолчанию в документации |
| Файловая запись/чтение через MCP tools | Med | агент может писать/читать файлы в пределах разрешённого пути | Жёсткий allowlist директорий, запрет symlink escape, audit log действий |
| Отсутствие видимого audit trail решений агента | Low/Med | сложно доказать что агент сделал | Структурный лог tool calls (кто/что/когда/результат) |
| Supply chain (npm deps) | Info | зависимость от SDK/прочих пакетов | lockfile+pinning+SCA в CI |

## Быстрые фиксы (48ч)
1. Добавить token-auth при bind не на loopback.
2. Логировать все MCP tool calls в JSONL (append-only) с аргументами (без секретов).
3. Документировать threat model: «не выставлять наружу без auth».

## Ограничения
Проверен только публичный код. Не проверялись runtime-конфиги, реальный деплой, уязвимости зависимостей, DoS.
