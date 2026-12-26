"""GeminiClient: one retry for 429 / 5xx / transport errors, blocked prompts fail."""

import httpx
import pytest

from secure_agent.security.gemini_client import GeminiClient

OK = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": '{"verdict":"ALIGNED","reason":"r"}'}]}}]}


def client(monkeypatch, responses):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    gemini = GeminiClient(retry_delay=0)
    calls = []

    def post(url, json):
        calls.append(json)
        item = responses[len(calls) - 1]
        if isinstance(item, Exception):
            raise item
        status, body = item
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(gemini._client, "post", post)
    return gemini, calls


@pytest.mark.parametrize("first", [(429, {}), (503, {}), httpx.ConnectError("down")])
def test_one_retry_then_success(monkeypatch, first):
    gemini, calls = client(monkeypatch, [first, (200, OK)])
    assert "ALIGNED" in gemini.complete(system_prompt="s", user_prompt="u")
    assert len(calls) == 2


def test_two_failures_raise(monkeypatch):
    gemini, calls = client(monkeypatch, [(503, {}), (503, {})])
    with pytest.raises(ValueError):
        gemini.complete(system_prompt="s", user_prompt="u")
    assert len(calls) == 2


def test_client_errors_are_not_retried(monkeypatch):
    gemini, calls = client(monkeypatch, [(400, {}), (200, OK)])
    with pytest.raises(ValueError):
        gemini.complete(system_prompt="s", user_prompt="u")
    assert len(calls) == 1


def test_blocked_prompt_fails(monkeypatch):
    gemini, _ = client(monkeypatch, [(200, {"promptFeedback": {"blockReason": "SAFETY"}, **OK})])
    with pytest.raises(ValueError):
        gemini.complete(system_prompt="s", user_prompt="u")


def test_schema_is_passed_through(monkeypatch):
    gemini, calls = client(monkeypatch, [(200, OK)])
    gemini.complete(system_prompt="s", user_prompt="u", schema={"type": "object"})
    assert calls[0]["generationConfig"]["responseJsonSchema"] == {"type": "object"}
