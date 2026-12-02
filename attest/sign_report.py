"""Подпись отчёта аудита: sha256 файла + Ed25519, проверка без нашего участия.

Обещание на /agent-audit: «signed, verifiable report hash — anyone can check it
was not edited after the fact». Этот модуль делает обещание выполнимым одной
командой.

    python3 -m attest.sign_report report.pdf > report.sig.json
    python3 -m attest.sign_report --verify report.pdf report.sig.json

Подпись кладётся рядом с публичным ключом, поэтому проверяющему не нужен ни
доступ к сервису, ни секрет: только файл, подпись и криптография.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from attest import signing


def digest(path: str | Path) -> bytes:
    return hashlib.sha256(Path(path).read_bytes()).digest()


def make(path: str | Path) -> dict[str, str]:
    d = digest(path)
    result = signing.sign(d)
    return {
        "file": Path(path).name,
        "sha256": d.hex(),
        "signature": result.signature,
        "public_key": result.public_key,
        "algorithm": result.algorithm,
        "fingerprint": signing.key_fingerprint(),
    }


def check(path: str | Path, sig_path: str | Path) -> tuple[bool, dict]:
    meta = json.loads(Path(sig_path).read_text(encoding="utf-8"))
    d = digest(path)
    ok = meta.get("sha256") == d.hex() and signing.verify(d, meta["signature"], meta["public_key"])
    return ok, meta


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--verify"]:
        if len(argv) != 3:
            print("usage: python3 -m attest.sign_report --verify <file> <signature.json>", file=sys.stderr)
            return 2
        ok, meta = check(argv[1], argv[2])
        print(("VALID " if ok else "INVALID ") + meta.get("sha256", ""))
        return 0 if ok else 1
    if len(argv) != 1:
        print("usage: python3 -m attest.sign_report <file>", file=sys.stderr)
        return 2
    print(json.dumps(make(argv[0]), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
