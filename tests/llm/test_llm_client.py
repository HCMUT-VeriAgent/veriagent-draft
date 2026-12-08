"""Unit tests for LLMClient (IReasoning) with httpx2.MockTransport (ADR D5, D13)."""

import json
from pathlib import Path
from typing import Any

import httpx2
import pytest
from veriagent.core.interfaces import IReasoning
from veriagent.llm import (
    LLMClient,
    LlmClientError,
    LlmConfig,
    LlmProviderFormat,
    sanitize_schema_for_provider,
)
from veriagent.memory.trace_logger import TraceLogger


def test_sanitize_schema_strips_unsupported_keywords() -> None:
    raw = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:tool:test",
        "title": "Demo",
        "$defs": {"Unused": {"type": "string"}},
        "type": "object",
        "properties": {
            "target": {"type": "string", "examples": ["src/Vault.sol"]},
        },
        "required": ["target"],
    }
    cleaned = sanitize_schema_for_provider(raw)
    assert "$schema" not in cleaned
    assert "$id" not in cleaned
    assert "$defs" not in cleaned
    assert "examples" not in cleaned["properties"]["target"]
    assert cleaned["required"] == ["target"]


async def test_openai_compat_tool_calling_retries_429_503_and_logs_trace(tmp_path: Path) -> None:
    attempts = 0
    captured_payload: dict[str, Any] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts, captured_payload
        attempts += 1
        captured_payload = json.loads(request.content.decode("utf-8"))
        if attempts == 1:
            return httpx2.Response(
                429, json={"error": "rate_limited"}, headers={"retry-after": "0"}
            )
        if attempts == 2:
            return httpx2.Response(503, json={"error": "upstream_unavailable"})
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "content": "Inspecting target file.",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "alpha__inspect",
                                        "arguments": json.dumps({"file_path": "src/Vault.sol"}),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 200},
            },
        )

    trace = TraceLogger(tmp_path / "trace.jsonl")
    cfg = LlmConfig(
        provider=LlmProviderFormat.OPENAI_COMPAT,
        model_id="gpt-4o-pinned",
        api_key="sk-secret-test",
        temperature=0.0,
        max_retries=3,
        base_backoff_s=0.0,
        input_cost_per_1m_usd=2.5,
        output_cost_per_1m_usd=10.0,
    )
    client = LLMClient(cfg, trace_logger=trace, transport=httpx2.MockTransport(handler))
    assert isinstance(client, IReasoning)

    client.set_trace_context(audit_id="AUD-1", phase="RECON", step_id="STP-1")
    tools = [
        {
            "name": "alpha.inspect",
            "description": "Inspect file",
            "input_schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"file_path": {"type": "string"}},
                "required": ["file_path"],
            },
        }
    ]
    res = await client.generate_with_tools(
        "Static system",
        [{"role": "user", "content": "Run recon"}],
        tools,
    )

    assert attempts == 3
    assert captured_payload["model"] == "gpt-4o-pinned"
    assert captured_payload["temperature"] == 0.0
    assert captured_payload["tools"][0]["function"]["name"] == "alpha__inspect"
    assert "$schema" not in captured_payload["tools"][0]["function"]["parameters"]

    assert res["tool_calls"] == [
        {
            "id": "call_1",
            "name": "alpha.inspect",
            "arguments": {"file_path": "src/Vault.sol"},
        }
    ]
    assert res["usage"]["total_tokens"] == 1200
    assert res["usage"]["cost_usd"] == round((1000 * 2.5 + 200 * 10.0) / 1_000_000.0, 8)

    events = trace.read_events()
    assert len(events) == 1
    assert events[0]["event_type"] == "llm_call"
    assert events[0]["model"] == "gpt-4o-pinned"
    assert events[0]["temperature"] == 0.0
    assert "sk-secret-test" not in json.dumps(events[0])


async def test_anthropic_format_and_context_overflow_detection(tmp_path: Path) -> None:
    def ok_handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
        assert body["tools"][0]["name"] == "beta__scan"
        return httpx2.Response(
            200,
            json={
                "stop_reason": "tool_use",
                "content": [
                    {"type": "text", "text": "Scanning"},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "beta__scan",
                        "input": {"file": "src/Vault.sol"},
                    },
                ],
                "usage": {"input_tokens": 500, "output_tokens": 100},
            },
        )

    client = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.ANTHROPIC,
            model_id="claude-sonnet-pinned",
            api_key="anth-key",
        ),
        transport=httpx2.MockTransport(ok_handler),
    )
    res = await client.generate_with_tools(
        "Sys",
        [{"role": "user", "content": "Scan"}],
        [{"name": "beta.scan", "description": "Scan", "input_schema": {}}],
    )
    assert res["tool_calls"][0]["name"] == "beta.scan"
    assert res["tool_calls"][0]["arguments"] == {"file": "src/Vault.sol"}

    def overflow_handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            400,
            json={"error": {"message": "maximum context length exceeded: too many tokens"}},
        )

    overflow_client = LLMClient(
        LlmConfig(provider=LlmProviderFormat.OPENAI_COMPAT, model_id="gpt-4o", max_retries=2),
        transport=httpx2.MockTransport(overflow_handler),
    )
    with pytest.raises(LlmClientError) as exc_info:
        await overflow_client.generate_with_tools("Sys", [{"role": "user", "content": "Huge"}], [])
    assert exc_info.value.context_overflow is True
    assert exc_info.value.retryable is False


async def test_429_parses_please_retry_in_seconds_and_sleeps_exact_duration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from veriagent.llm.client import parse_retry_delay_s

    assert parse_retry_delay_s("Quota exceeded. Please retry in 14.75s.") == pytest.approx(14.75)
    assert parse_retry_delay_s("Please retry in 500ms") == pytest.approx(0.5)
    assert parse_retry_delay_s('{"retryDelay": "22s"}') == pytest.approx(22.0)

    slept: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr("veriagent.llm.client.asyncio.sleep", _fake_sleep)

    attempts = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx2.Response(
                429,
                json={
                    "error": {
                        "code": 429,
                        "message": ("You exceeded your current quota. Please retry in 17.25s."),
                        "status": "RESOURCE_EXHAUSTED",
                    }
                },
            )
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": "OK after retry", "tool_calls": []},
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    client = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gemini-3-flash-preview",
            api_key="test-key",
            max_retries=2,
            base_backoff_s=0.5,
        ),
        transport=httpx2.MockTransport(handler),
    )
    res = await client.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
    assert attempts == 2
    assert slept == [pytest.approx(17.25)]
    assert res["text"] == "OK after retry"


async def test_transient_502_503_504_and_timeout_retry_with_bounded_backoff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    slept: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr("veriagent.llm.client.asyncio.sleep", _fake_sleep)

    # Case 1: 502 -> 503 -> 504 -> 200 succeeds within default max_retries=3
    statuses = [502, 503, 504, 200]
    calls = 0

    def gateway_handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        code = statuses[calls]
        calls += 1
        if code != 200:
            return httpx2.Response(code, json={"error": f"gateway_{code}"})
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": "Recovered after 5xx", "tool_calls": []},
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 6},
            },
        )

    client = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gpt-4o",
            api_key="test-key",
        ),
        transport=httpx2.MockTransport(gateway_handler),
    )
    res = await client.generate_with_tools("Sys", [{"role": "user", "content": "Ping"}], [])
    assert calls == 4
    assert res["text"] == "Recovered after 5xx"
    assert len(slept) == 3
    assert 1.0 <= slept[0] <= 1.2
    assert 2.0 <= slept[1] <= 2.4
    assert 4.0 <= slept[2] <= 4.8

    # Case 2: ReadTimeout -> ConnectError -> 200 succeeds
    slept.clear()
    timeout_calls = 0

    def timeout_handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal timeout_calls
        timeout_calls += 1
        if timeout_calls == 1:
            raise httpx2.ReadTimeout("upstream read timed out")
        if timeout_calls == 2:
            raise httpx2.ConnectError("connection reset by peer")
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": "Recovered after timeout", "tool_calls": []},
                    }
                ],
                "usage": {"prompt_tokens": 8, "completion_tokens": 4},
            },
        )

    timeout_client = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gpt-4o",
            max_retries=2,
            base_backoff_s=1.0,
            jitter_ratio=0.2,
        ),
        transport=httpx2.MockTransport(timeout_handler),
    )
    res2 = await timeout_client.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
    assert timeout_calls == 3
    assert res2["text"] == "Recovered after timeout"
    assert len(slept) == 2
    assert 1.0 <= slept[0] <= 1.2
    assert 2.0 <= slept[1] <= 2.4


async def test_retry_exhaustion_and_non_recoverable_errors_raise_clearly(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    slept: list[float] = []

    async def _fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr("veriagent.llm.client.asyncio.sleep", _fake_sleep)

    # 1. Persistent 503 exhausts retries (max_retries=2 -> 3 attempts) and logs error trace
    attempts_503 = 0

    def always_503(request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts_503
        attempts_503 += 1
        return httpx2.Response(503, json={"error": "service unavailable"})

    trace = TraceLogger(tmp_path / "trace_err.jsonl")
    c503 = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gpt-4o",
            max_retries=2,
            base_backoff_s=1.0,
        ),
        trace_logger=trace,
        transport=httpx2.MockTransport(always_503),
    )
    c503.set_trace_context(audit_id="AUD-ERR", phase="RECON")
    with pytest.raises(LlmClientError) as exc_503:
        await c503.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
    assert attempts_503 == 3
    assert len(slept) == 2
    assert exc_503.value.status_code == 503
    assert exc_503.value.retryable is True
    assert "3/3" in str(exc_503.value)
    events = trace.read_events()
    assert len(events) == 1
    assert events[0]["status"] == "error"

    # 2. Persistent ReadTimeout exhausts retries clearly
    slept.clear()
    attempts_to = 0

    def always_timeout(request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts_to
        attempts_to += 1
        raise httpx2.ReadTimeout("timed out")

    c_to = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gpt-4o",
            max_retries=2,
            base_backoff_s=1.0,
        ),
        transport=httpx2.MockTransport(always_timeout),
    )
    with pytest.raises(LlmClientError) as exc_to:
        await c_to.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
    assert attempts_to == 3
    assert len(slept) == 2
    assert exc_to.value.retryable is True
    assert "3/3" in str(exc_to.value)

    # 3. Non-recoverable errors (400, 401, 403, 404, 429 hard quota) fail immediately without retry
    for status_code, body in (
        (400, {"error": {"message": "invalid request"}}),
        (401, {"error": {"message": "invalid api key"}}),
        (403, {"error": {"message": "forbidden"}}),
        (404, {"error": {"message": "model not found"}}),
        (
            429,
            {
                "error": {
                    "type": "insufficient_quota",
                    "message": (
                        "You exceeded your current quota, please check your plan and billing."
                    ),
                }
            },
        ),
    ):
        slept.clear()
        calls = 0

        def _non_retryable_handler(
            request: httpx2.Request,
            code: int = status_code,
            payload: dict[str, Any] = body,
        ) -> httpx2.Response:
            nonlocal calls
            calls += 1
            return httpx2.Response(code, json=payload)

        c_err = LLMClient(
            LlmConfig(
                provider=LlmProviderFormat.OPENAI_COMPAT,
                model_id="gpt-4o",
                max_retries=3,
                base_backoff_s=1.0,
            ),
            transport=httpx2.MockTransport(_non_retryable_handler),
        )
        with pytest.raises(LlmClientError) as exc_info:
            await c_err.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
        assert calls == 1, f"HTTP {status_code} should not be retried"
        assert slept == []
        assert exc_info.value.status_code == status_code
        assert exc_info.value.retryable is False


async def test_fallback_models_recover_after_primary_502_and_skip_on_401(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    async def _no_sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr("veriagent.llm.client.asyncio.sleep", _no_sleep)

    tried_models: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        model = str(body["model"])
        tried_models.append(model)
        if model == "gpt-6.1-terra":
            return httpx2.Response(
                502,
                text=(
                    "<!DOCTYPE html><html><head>"
                    "<title>modelapi.vn | 502: Bad gateway</title></head></html>"
                ),
            )
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": f"OK from {model}", "tool_calls": []},
                    }
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )

    trace = TraceLogger(tmp_path / "trace_fb.jsonl")
    client = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gpt-6.1-terra",
            fallback_models=["gpt-6.2-astra", "gpt-5.6-terra"],
            max_retries=1,
            base_backoff_s=0.1,
        ),
        trace_logger=trace,
        transport=httpx2.MockTransport(handler),
    )
    client.set_trace_context(audit_id="AUD-FB", phase="SCOPING")
    res = await client.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
    assert res["model"] == "gpt-6.2-astra"
    assert res["text"] == "OK from gpt-6.2-astra"
    assert tried_models == ["gpt-6.1-terra", "gpt-6.1-terra", "gpt-6.2-astra"]
    events = trace.read_events()
    assert len(events) == 1
    assert events[0]["model"] == "gpt-6.2-astra"

    # Non-retryable 401 must NOT trigger fallback models
    tried_401: list[str] = []

    def handler_401(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        tried_401.append(str(body["model"]))
        return httpx2.Response(401, json={"error": {"message": "invalid api key"}})

    c401 = LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="gpt-6.1-terra",
            fallback_models=["gpt-6.2-astra"],
            max_retries=2,
        ),
        transport=httpx2.MockTransport(handler_401),
    )
    with pytest.raises(LlmClientError) as exc_401:
        await c401.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])
    assert exc_401.value.status_code == 401
    assert tried_401 == ["gpt-6.1-terra"]
    await c401.aclose()


async def test_content_policy_400_falls_back_immediately_and_reuses_http_client() -> None:
    tried_models: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        model = str(body["model"])
        tried_models.append(model)
        if model == "primary-model":
            return httpx2.Response(
                400,
                json={"error": {"message": "Request blocked by content_policy violation"}},
            )
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": "Handled by fallback", "tool_calls": []},
                    }
                ],
                "usage": {"prompt_tokens": 15, "completion_tokens": 8},
            },
        )

    async with LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="primary-model",
            fallback_models=["fallback-model"],
            max_retries=3,
        ),
        transport=httpx2.MockTransport(handler),
    ) as client:
        res1 = await client.generate_with_tools("Sys", [{"role": "user", "content": "PoC"}], [])
        http_first = client._http_client
        res2 = await client.generate_with_tools("Sys", [{"role": "user", "content": "PoC 2"}], [])
        http_second = client._http_client

    assert res1["model"] == "fallback-model"
    assert res2["model"] == "fallback-model"
    # Primary model tried ONCE per call (no wasted retry sleep on 400 policy block)
    assert tried_models == ["primary-model", "fallback-model", "primary-model", "fallback-model"]
    assert http_first is not None
    assert http_first is http_second
    assert client._http_client is None


async def test_fallback_model_uses_active_model_pricing_and_prompt_cache_discount() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["model"] == "expensive-primary":
            return httpx2.Response(502, text="Bad gateway")
        return httpx2.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": "OK", "tool_calls": []},
                    }
                ],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 200,
                    "prompt_tokens_details": {"cached_tokens": 600},
                },
            },
        )

    async with LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.OPENAI_COMPAT,
            model_id="expensive-primary",
            fallback_models=["gpt-4o-mini"],
            max_retries=0,
            input_cost_per_1m_usd=3.0,
            output_cost_per_1m_usd=15.0,
            fallback_pricing_per_1m_usd={"gpt-4o-mini": (0.15, 0.60)},
        ),
        transport=httpx2.MockTransport(handler),
    ) as client:
        res = await client.generate_with_tools("Sys", [{"role": "user", "content": "Hi"}], [])

    assert res["model"] == "gpt-4o-mini"
    assert res["usage"]["cached_input_tokens"] == 600
    # Uncached 400 @ $0.15/1M + cached 600 @ $0.075/1M + output 200 @ $0.60/1M
    expected_cost = round((400 * 0.15 + 600 * 0.075 + 200 * 0.60) / 1_000_000.0, 8)
    assert res["usage"]["cost_usd"] == pytest.approx(expected_cost)

    # Anthropic request marks last tool with cache_control=ephemeral
    captured: dict[str, Any] = {}

    def anth_handler(request: httpx2.Request) -> httpx2.Response:
        captured.update(json.loads(request.content.decode("utf-8")))
        return httpx2.Response(
            200,
            json={
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {
                    "input_tokens": 1000,
                    "cache_read_input_tokens": 500,
                    "output_tokens": 50,
                },
            },
        )

    async with LLMClient(
        LlmConfig(
            provider=LlmProviderFormat.ANTHROPIC,
            model_id="claude-sonnet-4",
            input_cost_per_1m_usd=3.0,
            output_cost_per_1m_usd=15.0,
        ),
        transport=httpx2.MockTransport(anth_handler),
    ) as anth_client:
        anth_res = await anth_client.generate_with_tools(
            "Sys",
            [{"role": "user", "content": "Hi"}],
            [{"name": "alpha.scan", "description": "Scan", "input_schema": {}}],
        )
    assert captured["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert anth_res["usage"]["cached_input_tokens"] == 500
