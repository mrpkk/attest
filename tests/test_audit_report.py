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
    monkeypatch.setattr(audit_report, "probe", lambda url: {"resources": 0, "prompts": 0,
                                                             "error": "code -32601: Method not found",
                                                             "headers": {}})
    text = audit_report.build("https://example.com/mcp")
    assert "Tools that move money | **1**" in text
    assert "`pay_invoice`" in text
    assert "| 9 | Logs | not in scope |" in text
    assert "| 11 | Dependencies | unknown |" in text
    assert "## Appendix — tool inventory" in text
    assert text.count("| `") >= 3


def test_report_never_claims_a_penetration_test(monkeypatch):
    monkeypatch.setattr(scan, "fetch_tools", lambda url: [_tool("read_doc", "reads")])
    monkeypatch.setattr(audit_report, "probe", lambda url: {"resources": 0, "prompts": 0,
                                                             "error": "", "headers": {}})
    text = audit_report.build("https://example.com/mcp")
    assert "Not a penetration test" in text


def test_declared_prices_are_listed_for_spending_tools(monkeypatch):
    tools = [
        _tool("buy_badge", "buys a badge, $5 per call", annotations={"readOnlyHint": False}),
        _tool("pay_invoice", "pays an invoice, 0.25 USDC per call", annotations={"readOnlyHint": False}),
        _tool("read_doc", "reads", annotations={"readOnlyHint": True}),
    ]
    monkeypatch.setattr(scan, "fetch_tools", lambda url: tools)
    monkeypatch.setattr(audit_report, "probe", lambda url: {"resources": 0, "prompts": 0,
                                                             "error": "", "headers": {}})
    text = audit_report.build("https://example.com/mcp")
    assert "What the spending tools cost" in text
    assert "| `buy_badge` | 5 |" in text
    assert "| `pay_invoice` | 0.25 |" in text
    assert "`read_doc`" not in text.split("What the spending tools cost")[1].split("## Findings")[0]
