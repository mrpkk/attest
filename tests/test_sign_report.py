"""Отчёт можно подписать и проверить, не имея секрета."""
import json

from attest import sign_report


def test_sign_and_verify_roundtrip(tmp_path):
    f = tmp_path / "report.pdf"
    f.write_bytes(b"%PDF-1.4 audit sample\n")
    meta = sign_report.make(f)
    sig = tmp_path / "report.sig.json"
    sig.write_text(json.dumps(meta), encoding="utf-8")
    assert meta["sha256"] and meta["signature"] and meta["public_key"]
    ok, _ = sign_report.check(f, sig)
    assert ok


def test_changed_file_fails_verification(tmp_path):
    f = tmp_path / "report.pdf"
    f.write_bytes(b"original")
    meta = sign_report.make(f)
    sig = tmp_path / "report.sig.json"
    sig.write_text(json.dumps(meta), encoding="utf-8")
    f.write_bytes(b"edited")
    ok, _ = sign_report.check(f, sig)
    assert not ok


def test_cli_exit_codes(tmp_path, capsys):
    f = tmp_path / "r.txt"
    f.write_text("x", encoding="utf-8")
    assert sign_report.main([str(f)]) == 0
    meta_path = tmp_path / "r.sig.json"
    meta_path.write_text(capsys.readouterr().out, encoding="utf-8")
    assert sign_report.main(["--verify", str(f), str(meta_path)]) == 0
    f.write_text("y", encoding="utf-8")
    assert sign_report.main(["--verify", str(f), str(meta_path)]) == 1
