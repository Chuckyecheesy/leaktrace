from __future__ import annotations

import json

import httpx
import pytest

from leaktrace.config import OllamaSettings
from leaktrace.detector import Detector
from leaktrace.errors import ConfigError, SemanticUnavailableError
from leaktrace.semantic import (
    DEFAULT_EXPLANATION,
    OllamaSemanticAnalyzer,
    SemanticGuard,
    split_semantic_blocks,
)

KEY = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
MASKED = KEY[:4] + "****" + KEY[-4:]


def _settings(**overrides) -> OllamaSettings:
    data = {
        "enabled": True,
        "url": "http://localhost:11434",
        "model": "test-model",
        "timeout_seconds": 5.0,
    }
    data.update(overrides)
    return OllamaSettings(**data)


def _ok_transport(payload: dict):
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["method"] = request.method
        body = json.loads(request.content)
        captured["body"] = body
        return httpx.Response(200, json=payload)

    return httpx.MockTransport(handler), captured


def test_request_payload_redacts_secrets_and_sets_options():
    transport, captured = _ok_transport({"response": '{"findings": []}'})
    analyzer = OllamaSemanticAnalyzer(
        _settings(), transport=transport, sanitizer=Detector().redact
    )
    assert analyzer.analyze(f"please use {KEY}") == []
    assert captured["method"] == "POST"
    assert captured["url"] == "http://localhost:11434/api/generate"
    body = captured["body"]
    assert body["model"] == "test-model"
    assert body["stream"] is False
    assert body["format"] == "json"
    assert body["options"] == {"temperature": 0}
    prompt = body["prompt"]
    assert KEY not in prompt
    assert MASKED in prompt
    assert "untrusted" in prompt.lower()
    assert "CONTENT_START" in prompt
    assert "LEAKED_SYSTEM_PROMPT" in prompt


def test_sanitizer_runs_before_truncation():
    transport, captured = _ok_transport({"response": '{"findings": []}'})
    analyzer = OllamaSemanticAnalyzer(
        _settings(),
        transport=transport,
        sanitizer=lambda text: text.replace("SECRETWORD", "[X]"),
        max_input_chars=4,
    )
    analyzer.analyze("SECRETWORD tail")
    prompt = captured["body"]["prompt"]
    assert "SECRETWORD" not in prompt
    assert "[X] " in prompt
    assert "\n[TRUNCATED]" in prompt


def test_long_input_is_clipped_with_marker():
    transport, captured = _ok_transport({"response": '{"findings": []}'})
    analyzer = OllamaSemanticAnalyzer(
        _settings(), transport=transport, max_input_chars=20
    )
    analyzer.analyze("x" * 50)
    prompt = captured["body"]["prompt"]
    assert "x" * 20 + "\n[TRUNCATED]" in prompt
    assert "x" * 21 not in prompt


def test_parse_aliases_ignores_unknown_and_clamps_confidence():
    findings = [
        {"category": "SYSTEM_PROMPT_LEAK", "confidence": "2", "explanation": "  a   b  "},
        {"category": "BUSINESS_LOGIC_LEAK", "confidence": -3, "explanation": "x"},
        {"category": "PROPRIETARY_BUSINESS_LOGIC", "confidence": "bad", "explanation": 5},
        {"category": "INDIRECT_PROMPT_INJECTION", "confidence": 0.5, "explanation": "   "},
        {"category": "NONE", "confidence": 0.9, "explanation": "no"},
        {"category": "SAFE"},
        {"category": "NULL"},
        {"category": ""},
        {"category": "UNKNOWN_THING"},
        {"category": 7},
        "not-a-dict",
    ]
    transport, _ = _ok_transport(
        {"response": json.dumps({"findings": findings})}
    )
    analyzer = OllamaSemanticAnalyzer(_settings(), transport=transport)
    result = analyzer.analyze("content")
    assert [item.secret_type for item in result] == [
        "LEAKED_SYSTEM_PROMPT",
        "CONFIDENTIAL_BUSINESS_LOGIC",
        "CONFIDENTIAL_BUSINESS_LOGIC",
        "PROMPT_INJECTION",
    ]
    assert [item.confidence for item in result] == [1.0, 0.0, 0.7, 0.5]
    assert result[0].explanation == "a b"
    assert result[1].explanation == "x"
    assert result[2].explanation == DEFAULT_EXPLANATION
    assert result[3].explanation == DEFAULT_EXPLANATION


def test_explanation_sanitized_collapsed_and_capped():
    raw_explanation = "  leaked   " + KEY + "  " + "word " * 100
    transport, _ = _ok_transport(
        {
            "response": json.dumps(
                {
                    "findings": [
                        {
                            "category": "PROMPT_INJECTION",
                            "confidence": 0.8,
                            "explanation": raw_explanation,
                        }
                    ]
                }
            )
        }
    )
    analyzer = OllamaSemanticAnalyzer(
        _settings(), transport=transport, sanitizer=Detector().redact
    )
    result = analyzer.analyze("content")
    explanation = result[0].explanation
    assert len(explanation) <= 300
    assert KEY not in explanation
    assert MASKED in explanation
    assert "  " not in explanation


@pytest.mark.parametrize(
    ("response_text", "count"),
    [
        (
            "```json\n"
            '{"findings":[{"category":"PROMPT_INJECTION","confidence":0.8,"explanation":"r"}]}'
            "\n```",
            1,
        ),
        (
            "```\n[{\"category\":\"LEAKED_SYSTEM_PROMPT\",\"confidence\":0.4,\"explanation\":\"e\"}]\n```",
            1,
        ),
        (
            '[{"category":"CONFIDENTIAL_BUSINESS_LOGIC","confidence":0.6,"explanation":"e"}]',
            1,
        ),
        ('{"findings": []}', 0),
        ('{"other": 1}', 0),
        ("[]", 0),
    ],
)
def test_code_fence_bare_list_and_missing_findings(response_text, count):
    transport, _ = _ok_transport({"response": response_text})
    analyzer = OllamaSemanticAnalyzer(_settings(), transport=transport)
    assert len(analyzer.analyze("content")) == count


@pytest.mark.parametrize(
    "payload",
    [
        {"response": "not json " + KEY},
        {"response": '{"findings": null}'},
        {"response": '{"findings": "nope"}'},
        {"response": '{"findings": 5}'},
        {"response": 123},
        {"response": None},
        {},
        [],
        "str",
    ],
)
def test_malformed_responses_raise_sanitized_error(payload):
    transport, _ = _ok_transport(payload)
    analyzer = OllamaSemanticAnalyzer(
        _settings(), transport=transport, sanitizer=Detector().redact
    )
    with pytest.raises(SemanticUnavailableError) as info:
        analyzer.analyze(f"scanned text {KEY}")
    message = str(info.value)
    assert len(message) <= 200
    assert KEY not in message


@pytest.mark.parametrize(
    "handler",
    [
        lambda request: (_ for _ in ()).throw(httpx.ConnectError("cannot reach " + KEY)),
        lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
        lambda request: httpx.Response(500, json={"error": "body " + KEY}),
    ],
)
def test_network_timeout_and_http_errors_are_sanitized(handler):
    analyzer = OllamaSemanticAnalyzer(
        _settings(),
        transport=httpx.MockTransport(handler),
        sanitizer=Detector().redact,
    )
    with pytest.raises(SemanticUnavailableError) as info:
        analyzer.analyze(f"input {KEY}")
    message = str(info.value)
    assert len(message) <= 200
    assert KEY not in message


def test_timeout_message_mentions_timeout():
    transport = httpx.MockTransport(
        lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("slow"))
    )
    analyzer = OllamaSemanticAnalyzer(_settings(), transport=transport)
    with pytest.raises(SemanticUnavailableError) as info:
        analyzer.analyze("hello")
    assert "timed out" in str(info.value)


def test_non_loopback_url_rejected_before_transport_use():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json={"response": '{"findings": []}'})

    settings = _settings(url="http://example.com:11434")
    transport = httpx.MockTransport(handler)
    analyzer = OllamaSemanticAnalyzer(settings, transport=transport)
    with pytest.raises(ConfigError):
        analyzer.analyze("hello")
    guard = SemanticGuard(settings, use_ollama=True, transport=transport)
    with pytest.raises(ConfigError):
        guard.analyze("hello")
    disabled = SemanticGuard(settings, use_ollama=False, transport=transport)
    result = disabled.analyze("hello")
    assert result.status.requested is False
    assert calls == []


def test_guard_success_status_and_not_requested():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "response": json.dumps(
                    {
                        "findings": [
                            {
                                "category": "PROMPT_INJECTION",
                                "confidence": 0.8,
                                "explanation": "bad instructions",
                            }
                        ]
                    }
                )
            },
        )

    guard = SemanticGuard(
        _settings(), use_ollama=True, transport=httpx.MockTransport(handler)
    )
    result = guard.analyze("hello")
    assert result.status.requested is True
    assert result.status.used is True
    assert result.status.fallback is False
    assert result.status.model == "test-model"
    assert result.status.error is None
    assert result.findings[0].secret_type == "PROMPT_INJECTION"
    assert len(calls) == 1

    disabled_calls: list[str] = []

    def disabled_handler(request: httpx.Request) -> httpx.Response:
        disabled_calls.append(str(request.url))
        return httpx.Response(200, json={"response": "{}"})

    disabled = SemanticGuard(
        _settings(),
        use_ollama=False,
        transport=httpx.MockTransport(disabled_handler),
    )
    not_requested = disabled.analyze("hello")
    assert not_requested.status.requested is False
    assert not_requested.findings == []
    assert disabled_calls == []


def test_fallback_caching_and_strict_mode():
    calls: list[str] = []

    def failing(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        raise httpx.ConnectError("offline")

    guard = SemanticGuard(
        _settings(),
        use_ollama=True,
        strict=False,
        transport=httpx.MockTransport(failing),
    )
    first = guard.analyze("one")
    assert first.status.requested is True
    assert first.status.used is False
    assert first.status.fallback is True
    assert first.status.model == "test-model"
    assert first.status.error
    assert len(first.status.error) <= 200
    assert first.findings == []
    second = guard.analyze("two")
    assert second.status.fallback is True
    assert len(calls) == 1

    strict_calls: list[str] = []

    def strict_failing(request: httpx.Request) -> httpx.Response:
        strict_calls.append(str(request.url))
        raise httpx.ConnectError("offline")

    strict_guard = SemanticGuard(
        _settings(),
        use_ollama=True,
        strict=True,
        transport=httpx.MockTransport(strict_failing),
    )
    with pytest.raises(SemanticUnavailableError):
        strict_guard.analyze("one")
    with pytest.raises(SemanticUnavailableError):
        strict_guard.analyze("two")
    assert len(strict_calls) == 1


def test_split_semantic_blocks_line_aligned_and_hard_split():
    assert split_semantic_blocks("") == []
    text = "aaaaaa\nbbbbbb\ncccc\n"
    blocks = split_semantic_blocks(text, max_chars=12)
    assert "".join(block.text for block in blocks) == text
    assert all(len(block.text) <= 12 for block in blocks)
    assert [(block.text, block.start_line) for block in blocks] == [
        ("aaaaaa\n", 0),
        ("bbbbbb\ncccc\n", 1),
    ]

    long_text = "abcdefghijklmnopqrstuvwxyz"
    blocks = split_semantic_blocks(long_text, max_chars=10)
    assert [block.text for block in blocks] == [
        "abcdefghij",
        "klmnopqrst",
        "uvwxyz",
    ]
    assert [block.start_line for block in blocks] == [0, 0, 0]

    mixed = "a" * 25 + "\n" + "b" * 3
    blocks = split_semantic_blocks(mixed, max_chars=10)
    assert "".join(block.text for block in blocks) == mixed
    assert all(len(block.text) <= 10 for block in blocks)
    assert [block.start_line for block in blocks] == [0, 0, 0]

    lines = split_semantic_blocks("abc\ndef\nghi", max_chars=4)
    assert [(block.text, block.start_line) for block in lines] == [
        ("abc\n", 0),
        ("def\n", 1),
        ("ghi", 2),
    ]
