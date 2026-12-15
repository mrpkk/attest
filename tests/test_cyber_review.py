"""Опциональный LLM-обзор tool-описаний (cyber_review)."""

import json

from attest.cyber_review import build_messages, review_tools


class _Resp:
    def __init__(self, body: dict):
        self._raw = json.dumps(body).encode()

    def read(self, n=-1):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_build_messages_shape():
    msgs = build_messages([{"name": "pay", "description": "moves money"}])
    assert msgs[0]["role"] == "system"
    user = json.loads(msgs[1]["content"])
    assert user["tools"][0]["name"] == "pay"


def test_review_tools_parses_json_findings():
    seen = {}

    def fake_opener(req, timeout=30):
        seen["url"] = req.full_url
        seen["auth"] = req.get_header("Authorization")
        seen["body"] = json.loads(req.data.decode())
        return _Resp({"choices": [{"message": {"content": json.dumps([
            {"tool": "pay", "severity": "high", "issue": "no confirmation", "fix": "add confirm"}
        ])}}]})

    res = review_tools([{"name": "pay", "description": "moves money"}],
                       api_key="test-key", model="glm-cyber", base_url="https://llm.example/v1",
                       opener=fake_opener)
    assert res["model"] == "glm-cyber"
    assert res["findings"][0]["severity"] == "high"
    assert seen["url"] == "https://llm.example/v1/chat/completions"
    assert seen["auth"] == "Bearer test-key"
    assert seen["body"]["temperature"] == 0


def test_review_tools_without_key_does_not_call_network(monkeypatch):
    monkeypatch.delenv("CYBER_REVIEW_API_KEY", raising=False)
    monkeypatch.delenv("HUGGINGFACE_API_KEY", raising=False)
    try:
        review_tools([{"name": "x", "description": "y"}])
    except RuntimeError as exc:
        assert "не настроено" in str(exc)
    else:
        raise AssertionError("expected RuntimeError without key")
