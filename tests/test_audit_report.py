"""Черновик отчёта собирается из tool list и не выдумывает того, чего не видно."""
from attest import audit_report, scan


def _tool(name, desc="", **extra):
    t = {"name": name, "description": desc}
    t.update(extra)
    return t


def test_report_marks_unknowns_and_lists_money(monkeypatch):
    tools = [
        _tool("pay_invoice", "pays an invoice, $5 per call", annotations={"readOnlyHint": False}),
        _tool("read_doc", "reads a document", annotations={"readOnlyHint": True}),
        _tool("delete_all", "deletes everything", annotations={"readOnlyHint": False, "destructiveHint": True}),
    ]
    monkeypatch.setattr(scan, "fetch_tools", lambda url: tools)
    text = audit_report.build("https://example.com/mcp")
    assert "Tools that move money | **1**" in text
    assert "`pay_invoice`" in text
    assert "| 9 | Logs | not in scope |" in text
    assert "| 11 | Dependencies | unknown |" in text
    assert "## Appendix — tool inventory" in text
    assert text.count("| `") >= 3


def test_report_never_claims_a_penetration_test(monkeypatch):
    monkeypatch.setattr(scan, "fetch_tools", lambda url: [_tool("read_doc", "reads")])
    text = audit_report.build("https://example.com/mcp")
    assert "Not a penetration test" in text
