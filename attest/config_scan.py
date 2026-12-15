"""Сканер локальных конфигов AI-CLI: Claude Code, Codex CLI, Gemini CLI, Cursor.

Зачем: главный вопрос покупателя — «что мой агент может сделать и что этому мешает».
MCP-скан по URL смотрит на публичный tools/list; этот модуль смотрит на то, что
реально лежит на машине: какие MCP-серверы прописаны в конфиге CLI, какие
команды/аргументы/переменные туда переданы, нет ли там секретов, незакреплённых
пакетов, `curl | sh` и опасных флагов. Только stdlib и только чтение.

  python3 -m attest.config_scan [files...] [--json] [--kind auto|claude|codex|gemini|cursor]
  attest config-scan [files...]

Если файлы не указаны — ищутся известные места четырёх CLI в $HOME и текущем каталоге.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .poison import scan_for_poison

KINDS = ("claude", "codex", "gemini", "cursor")
DEFAULT_PATHS: dict[str, tuple[str, ...]] = {
    "claude": ("~/.claude.json", "~/.mcp.json", "./.mcp.json",
               "./.claude/settings.json", "./.claude/settings.local.json"),
    "codex": ("~/.codex/config.toml", "./.codex/config.toml"),
    "gemini": ("~/.gemini/settings.json", "./.gemini/settings.json"),
    "cursor": ("~/.cursor/mcp.json", "./.cursor/mcp.json"),
}

SECRET_KEY_RE = re.compile(
    r"(?i)(token|secret|passw|pwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)")
ENV_REF_RE = re.compile(
    r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]+>|env:[^ ]+|vault:[^ ]+)$")
SHELL_WRAPPER_RE = re.compile(
    r"(?:^|/)(?:sh|bash|zsh|dash|ksh|cmd|powershell|pwsh)(?:\.exe)?\s+(?:-c|-command|/c)\b",
    re.IGNORECASE)
REMOTE_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z|da)?sh\b", re.IGNORECASE)
DESTRUCTIVE_RE = re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+[/~]", re.IGNORECASE)
DANGEROUS_FLAGS = (
    "--dangerously-skip-permissions", "--yolo", "--allow-all", "--trust-all-tools",
    "--auto-approve", "--privileged", "--no-sandbox",
)
LAUNCHERS = {"npx", "bunx", "uvx", "pipx"}
URL_SECRET_RE = re.compile(r"(?i)(?:[?&](?:token|key|api[_-]?key|secret|password|access_token)=)")


def detect_kind(path: str, data: dict[str, Any] | None = None, text: str = "") -> str:
    """Определить CLI по имени пути (и, если нужно, по структуре)."""
    p = (path or "").replace("\\", "/").lower()
    if ".cursor" in p or "cursor/mcp.json" in p:
        return "cursor"
    if ".gemini" in p:
        return "gemini"
    if ".codex" in p or p.endswith("config.toml"):
        return "codex"
    if ".claude" in p or p.endswith("/.mcp.json") or p == ".mcp.json":
        return "claude"
    if isinstance(data, dict) and isinstance(data.get("mcp_servers"), dict):
        return "codex"
    if text.lstrip().startswith("["):
        return "codex"
    return "claude"


def _parse(text: str, path: str, kind: str) -> dict[str, Any]:
    if kind == "codex" or path.lower().endswith(".toml"):
        return tomllib.loads(text)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("config root must be an object")
    return data


def _as_entry(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {"value": value}


def extract_servers(data: dict[str, Any], kind: str) -> dict[str, dict[str, Any]]:
    """Достать все MCP-серверы из конфига любого из четырёх CLI."""
    servers: dict[str, dict[str, Any]] = {}
    for key in ("mcpServers", "mcp_servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, entry in block.items():
                servers[str(name)] = _as_entry(entry)
    # Claude Code хранит проекты в ~/.claude.json: projects.<path>.mcpServers
    projects = data.get("projects")
    if kind == "claude" and isinstance(projects, dict):
        for proj, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict):
                for name, entry in pdata["mcpServers"].items():
                    servers[f"{proj}:{name}"] = _as_entry(entry)
    # Cursor иногда хранит серверы на верхнем уровне для старого формата
    if kind == "cursor":
        for name, entry in data.items():
            if isinstance(entry, dict) and ("command" in entry or "url" in entry) and name not in servers:
                if name not in ("mcpServers", "projects", "settings"):
                    servers.setdefault(str(name), entry)
    return servers


def _looks_like_literal_secret(value: str) -> bool:
    v = (value or "").strip()
    if not v or ENV_REF_RE.match(v):
        return False
    if v.startswith(("${", "env:", "vault:", "<")):
        return False
    return len(v) >= 8


def _mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 4:
        return "***"
    return v[:2] + "…" + v[-2:]


def _package_pinned(args: list[str]) -> tuple[bool, str]:
    """Есть ли у пакета в аргументах npx/uvx точная версия."""
    pkg = ""
    for a in args:
        if not isinstance(a, str) or not a.strip():
            continue
        if a.startswith("-"):
            continue
        if "=" in a and a.split("=", 1)[0] in ("--package", "-p"):
            pkg = a.split("=", 1)[1]
            break
        pkg = a
        break
    if not pkg:
        return True, ""
    if pkg.endswith("@latest"):
        return False, pkg
    at = pkg.rfind("@")
    if at > 0 and at < len(pkg) - 1:  # scoped @scope/name@1.2.3 уже закреплён
        return True, pkg
    return False, pkg


def _check_server(name: str, entry: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    cmd = str(entry.get("command") or "").strip()
    args_raw = entry.get("args") or []
    args = [str(a) for a in args_raw] if isinstance(args_raw, list) else [str(args_raw)]
    args = [a for a in args if a]
    cmdline = " ".join([cmd, *args]).strip()

    if cmdline:
        if SHELL_WRAPPER_RE.search(cmdline):
            out.append({"severity": "high", "code": "shell_wrapper",
                        "detail": f"команда запускает shell с -c: {shell_first(cmd)}"})
        if REMOTE_PIPE_RE.search(cmdline):
            out.append({"severity": "high", "code": "remote_exec_pipe",
                        "detail": "скачивание и исполнение из сети одной строкой"})
        if DESTRUCTIVE_RE.search(cmdline):
            out.append({"severity": "high", "code": "destructive_command",
                        "detail": "в аргументах есть рекурсивное удаление из корня/домашнего каталога"})
        for flag in DANGEROUS_FLAGS:
            if flag in args or flag in cmd or re.search(rf"(?:^|\s){re.escape(flag)}(?:\s|$)", cmdline):
                out.append({"severity": "high", "code": "dangerous_flag",
                            "detail": f"флаг снятия ограничений: {flag}"})
        base = cmd.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if base in LAUNCHERS:
            pinned, pkg = _package_pinned(args)
            if pkg and not pinned:
                out.append({"severity": "medium", "code": "unpinned_package",
                            "detail": f"{base} запускает незакреплённый пакет {pkg} (нет @версии)"})

    # env: секреты в открытом виде
    env = entry.get("env")
    if isinstance(env, dict):
        for k, v in env.items():
            if SECRET_KEY_RE.search(str(k)) and isinstance(v, str) and _looks_like_literal_secret(v):
                out.append({"severity": "high", "code": "inline_secret",
                            "detail": f"env.{k} содержит литерал секрета ({_mask(v)}); нужен ${'{'}…{'}'} или keychain"})
            if isinstance(v, str) and REMOTE_PIPE_RE.search(v):
                out.append({"severity": "high", "code": "remote_exec_pipe",
                            "detail": f"env.{k} содержит скачивание-и-исполнение"})

    # url / httpUrl: http и секреты в URL
    for field in ("url", "httpUrl", "serverUrl"):
        raw = entry.get(field)
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            parts = urlsplit(raw.strip())
        except ValueError:
            continue
        if parts.scheme == "http":
            out.append({"severity": "medium", "code": "insecure_remote_url",
                        "detail": f"{field} использует http:// (трафик без TLS)"})
        if URL_SECRET_RE.search(raw) or parts.password:
            out.append({"severity": "high", "code": "secret_in_url",
                        "detail": f"{field} содержит секрет в URL; храните токен в env/keychain"})

    # Описания инструментов, если они приложены к конфигу (или вложены в запись)
    poisonable = {k: v for k, v in entry.items() if k not in ("command", "args", "env", "url", "httpUrl")}
    try:
        hits = scan_for_poison(poisonable) if poisonable else []
    except Exception:  # noqa: BLE001 — сканер не должен падать на странном конфиге
        hits = []
    for h in hits:
        out.append({"severity": "high", "code": f"tool_poison:{h.kind}",
                    "detail": f"маркер отравления контекста в {h.where}"})
    return out


def shell_first(cmd: str) -> str:
    return cmd.replace("\\", "/").rsplit("/", 1)[-1][:40]


def scan_text(text: str, path: str = "", kind: str | None = None) -> dict[str, Any]:
    """Просканировать один конфиг (JSON/TOML). Бросает ValueError на мусоре."""
    k = kind if kind in KINDS else None
    data: dict[str, Any] | None = None
    try:
        data = _parse(text, path, k or "claude")
    except Exception:
        if k is None:
            # попробовать TOML, потом JSON — файл мог быть без расширения
            try:
                data = tomllib.loads(text)
            except Exception:
                try:
                    data = json.loads(text)
                except Exception as exc:
                    raise ValueError("не JSON и не TOML") from exc
        else:
            raise ValueError("не удалось разобрать конфиг")
    if not isinstance(data, dict):
        raise ValueError("корень конфига не объект")
    k = k or detect_kind(path, data, text)
    servers = extract_servers(data, k)
    findings: list[dict[str, str]] = []
    for name, entry in servers.items():
        for f in _check_server(name, entry):
            findings.append({**f, "server": name})

    # Подозрительные разрешения на уровне конфига (Claude/Codex)
    if data.get("dangerouslySkipPermissions") is True or data.get("dangerously_skip_permissions") is True:
        findings.append({"severity": "high", "code": "dangerous_flag", "server": "*",
                         "detail": "включён dangerouslySkipPermissions"})
    for proj, pdata in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
        if isinstance(pdata, dict) and str(pdata.get("trust_level", "")).lower() == "trusted" and k == "codex":
            findings.append({"severity": "low", "code": "trusted_project", "server": str(proj),
                             "detail": "проект помечен trust_level=trusted"})

    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = min(100, high * 35 + med * 15 + max(0, len(findings) - high - med) * 5)
    verdict = "reject" if high else ("review" if findings else "accept")
    return {"path": path, "kind": k, "servers": len(servers), "server_names": sorted(servers),
            "findings": findings, "score": score, "verdict": verdict}


def discover_files(cwd: str | Path | None = None) -> list[Path]:
    """Существующие конфиги четырёх CLI в $HOME и cwd (только чтение)."""
    base = Path(cwd) if cwd else Path.cwd()
    found: list[Path] = []
    seen: set[tuple[str, str]] = set()
    for paths in DEFAULT_PATHS.values():
        for raw in paths:
            p = Path(raw).expanduser() if raw.startswith("~") else base / raw
            try:
                rp = str(p.resolve())
            except OSError:
                continue
            if p.is_file() and rp not in seen:
                seen.add(rp)
                found.append(p)
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="attest config-scan",
                                 description="Scan Claude Code / Codex CLI / Gemini CLI / Cursor MCP configs")
    ap.add_argument("paths", nargs="*", help="файлы конфигов (по умолчанию — известные места)")
    ap.add_argument("--kind", choices=("auto", *KINDS), default="auto")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    paths = [Path(p).expanduser() for p in args.paths] if args.paths else discover_files()
    if not paths:
        print("конфиги Claude Code / Codex CLI / Gemini CLI / Cursor не найдены")
        return 0
    results: list[dict[str, Any]] = []
    worst = 0
    for path in paths:
        if not path.is_file():
            print(f"пропуск: нет файла {path}", file=sys.stderr)
            continue
        try:
            text = path.read_text("utf-8")
            k = None if args.kind == "auto" else args.kind
            res = scan_text(text, str(path), k)
        except (OSError, ValueError) as exc:
            print(f"ошибка {path}: {exc}", file=sys.stderr)
            worst = max(worst, 20)
            continue
        results.append(res)
        if res["verdict"] == "reject":
            worst = max(worst, 20)
        elif res["verdict"] == "review":
            worst = max(worst, 10)
        if not args.json:
            print(f"{path}: kind={res['kind']} servers={res['servers']} "
                  f"verdict={res['verdict']} risk={res['score']}")
            for f in res["findings"]:
                print(f"  - [{f['severity']}] {f['code']} ({f['server']}): {f['detail']}")
    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
