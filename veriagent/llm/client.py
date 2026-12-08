"""Async LLM API client implementing IReasoning with native tool-calling (ADR D5, D13).

Supports OpenAI-compatible (`/chat/completions`) and Anthropic (`/messages`) formats
over `httpx2.AsyncClient`, with:
- Pinned `model_id` and `temperature=0.0` default for experimental reproducibility.
- Automatic retry with exponential backoff on HTTP 429 / 5xx and transient transport errors.
- JSON Schema sanitization and namespaced tool-name encoding (`server.tool` <-> `server__tool`).
- Context-overflow detection and structured `TraceLogger` recording (prompt hash, tokens, cost).
"""

from __future__ import annotations

import asyncio
import copy
import json
import random
import re
import time
from collections.abc import Mapping
from enum import StrEnum
from typing import Any

import httpx2
from pydantic import BaseModel, Field

from veriagent.memory.trace_logger import TraceLogger, hash_prompt

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_UNSUPPORTED_SCHEMA_KEYS = frozenset({"$schema", "$id", "examples", "$comment", "title"})
_QUOTA_EXHAUSTED_MARKERS = (
    "insufficient_quota",
    "billing_hard_limit",
    "check your plan and billing",
    "credit balance is too low",
    "daily quota",
    "quota exhausted",
    "exceeded your current quota",
)
_RETRY_IN_RE = re.compile(
    r"please\s+retry\s+in\s+([0-9]+(?:\.[0-9]+)?)\s*(ms|s)\b",
    re.IGNORECASE,
)
_RETRY_DELAY_JSON_RE = re.compile(
    r'"retryDelay"\s*:\s*"([0-9]+(?:\.[0-9]+)?)\s*(ms|s)"',
    re.IGNORECASE,
)
_HTML_TITLE_RE = re.compile(r"<title>\s*(.*?)\s*</title>", re.IGNORECASE | re.DOTALL)


def _summarize_error_body(raw_body: str, max_len: int = 1000) -> str:
    """Keep JSON/text error bodies intact, but collapse HTML gateway pages to their `<title>`."""
    stripped = raw_body.strip()
    if stripped.lower().startswith(("<!doctype html", "<html")):
        match = _HTML_TITLE_RE.search(stripped)
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()
            return f"HTML error page: {title}"
    return raw_body[:max_len]


def parse_retry_delay_s(
    body_text: str,
    headers: Mapping[str, str] | None = None,
) -> float | None:
    """Parse retry wait time (seconds) from `Please retry in Xs` body text or `retry-after`."""
    for pattern in (_RETRY_IN_RE, _RETRY_DELAY_JSON_RE):
        match = pattern.search(body_text)
        if match:
            value = float(match.group(1))
            unit = match.group(2).lower()
            return value / 1000.0 if unit == "ms" else value

    if headers:
        retry_after = headers.get("retry-after")
        if retry_after is not None:
            try:
                parsed = float(retry_after.strip())
                if parsed >= 0.0:
                    return parsed
            except ValueError:
                pass
    return None


def _is_quota_exhausted(
    status_code: int,
    body_text: str,
    headers: Mapping[str, str] | None = None,
) -> bool:
    """Detect non-recoverable HTTP 429 quota/billing exhaustion (no retry window given)."""
    if status_code != 429:
        return False
    if parse_retry_delay_s(body_text, headers) is not None:
        return False
    lower = body_text.lower()
    return any(marker in lower for marker in _QUOTA_EXHAUSTED_MARKERS)


def compute_backoff_s(
    attempt: int,
    *,
    base_backoff_s: float,
    max_backoff_s: float = 8.0,
    jitter_ratio: float = 0.2,
) -> float:
    """Compute bounded exponential backoff (`base * 2**attempt`) with light additive jitter."""
    if base_backoff_s <= 0.0:
        return 0.0
    raw = min(base_backoff_s * (2**attempt), max_backoff_s)
    jitter = random.uniform(0.0, raw * jitter_ratio) if jitter_ratio > 0.0 else 0.0
    return raw + jitter


class LlmProviderFormat(StrEnum):
    OPENAI_COMPAT = "openai_compat"
    ANTHROPIC = "anthropic"


class LlmClientError(RuntimeError):
    """Structured error raised by LLMClient on API, transport, or context-limit failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
        context_overflow: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.context_overflow = context_overflow


class LlmConfig(BaseModel):
    provider: LlmProviderFormat = LlmProviderFormat.OPENAI_COMPAT
    model_id: str = Field(..., min_length=1)
    api_key: str = ""
    base_url: str = ""
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=64)
    timeout_s: float = Field(default=90.0, gt=0.0)
    max_retries: int = Field(default=3, ge=0)
    base_backoff_s: float = Field(default=1.0, ge=0.0)
    max_backoff_s: float = Field(default=8.0, ge=0.0)
    jitter_ratio: float = Field(default=0.2, ge=0.0, le=1.0)
    fallback_models: list[str] = Field(default_factory=list)
    input_cost_per_1m_usd: float = Field(default=0.0, ge=0.0)
    output_cost_per_1m_usd: float = Field(default=0.0, ge=0.0)
    fallback_pricing_per_1m_usd: dict[str, tuple[float, float]] = Field(default_factory=dict)

    def resolved_base_url(self) -> str:
        if self.base_url.strip():
            return self.base_url.rstrip("/")
        if self.provider == LlmProviderFormat.ANTHROPIC:
            return "https://api.anthropic.com/v1"
        return "https://api.openai.com/v1"


def encode_tool_name(name: str) -> str:
    """Encode `server.tool` into provider-safe `[a-zA-Z0-9_-]+` function name."""
    return name.replace(".", "__")


def decode_tool_name(encoded: str, mapping: dict[str, str] | None = None) -> str:
    if mapping and encoded in mapping:
        return mapping[encoded]
    return encoded.replace("__", ".", 1)


def sanitize_schema_for_provider(schema: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively strip non-portable JSON Schema keywords for provider tool definitions."""
    if not schema:
        return {"type": "object", "properties": {}}

    cleaned = copy.deepcopy(schema)

    def _walk(node: Any) -> Any:
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if not isinstance(node, dict):
            return node
        for key in list(node.keys()):
            if key in _UNSUPPORTED_SCHEMA_KEYS:
                node.pop(key, None)
        if "$defs" in node:
            serialized = json.dumps({k: v for k, v in node.items() if k != "$defs"})
            if "#/$defs/" not in serialized:
                node.pop("$defs", None)
        for key, val in list(node.items()):
            node[key] = _walk(val)
        return node

    result = _walk(cleaned)
    if not isinstance(result, dict):
        return {"type": "object", "properties": {}}
    result.setdefault("type", "object")
    if result.get("type") == "object":
        result.setdefault("properties", {})
    return result


def _is_context_overflow(status_code: int, body_text: str) -> bool:
    if status_code not in {400, 413}:
        return False
    lower = body_text.lower()
    return any(
        needle in lower
        for needle in (
            "context_length_exceeded",
            "maximum context length",
            "prompt is too long",
            "too many tokens",
            "context window",
        )
    )


def _is_content_policy_error(status_code: int, body_text: str) -> bool:
    """Detect provider content/safety policy refusals eligible for fallback model routing."""
    if status_code not in {400, 403, 422}:
        return False
    lower = body_text.lower()
    return any(
        needle in lower
        for needle in (
            "content_policy",
            "content_filter",
            "content management policy",
            "policy violation",
            "safety filter",
            "safety system",
            "safety_settings",
            "blocked by",
            "moderation",
            "unsafe content",
            "prohibited_content",
        )
    )


class LLMClient:
    """Native tool-calling LLM client implementing `IReasoning` (ADR D5, D13)."""

    def __init__(
        self,
        config: LlmConfig,
        *,
        trace_logger: TraceLogger | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._trace_logger = trace_logger
        self._transport = transport
        self._trace_audit_id: str | None = None
        self._trace_phase: str | None = None
        self._trace_step_id: str | None = None
        self._next_tool_choice: str | None = None
        self._http_client: httpx2.AsyncClient | None = None

    def _get_http_client(self) -> httpx2.AsyncClient:
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx2.AsyncClient(
                timeout=self._config.timeout_s,
                transport=self._transport,
            )
        return self._http_client

    async def aclose(self) -> None:
        if self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()
        self._http_client = None

    async def __aenter__(self) -> LLMClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    @property
    def config(self) -> LlmConfig:
        return self._config

    def set_next_tool_choice(self, tool_choice: str | None) -> None:
        """Set a one-shot `tool_choice` override (e.g. `'required'`) for the next call."""
        self._next_tool_choice = tool_choice

    def set_trace_context(
        self,
        *,
        audit_id: str | None = None,
        phase: str | None = None,
        step_id: str | None = None,
    ) -> None:
        self._trace_audit_id = audit_id
        self._trace_phase = phase
        self._trace_step_id = step_id

    def _resolve_rates_for_model(self, model_id: str | None) -> tuple[float, float]:
        if (
            model_id
            and model_id != self._config.model_id
            and self._config.fallback_pricing_per_1m_usd
        ):
            if model_id in self._config.fallback_pricing_per_1m_usd:
                return self._config.fallback_pricing_per_1m_usd[model_id]
            lower = model_id.strip().lower()
            for key, rates in self._config.fallback_pricing_per_1m_usd.items():
                kl = key.strip().lower()
                if lower == kl or lower.startswith(kl):
                    return rates
        return (self._config.input_cost_per_1m_usd, self._config.output_cost_per_1m_usd)

    def _compute_cost_usd(
        self,
        input_tokens: int,
        output_tokens: int,
        *,
        model_id: str | None = None,
        cached_input_tokens: int = 0,
    ) -> float:
        in_rate, out_rate = self._resolve_rates_for_model(model_id)
        cached = max(0, min(cached_input_tokens, input_tokens))
        uncached = input_tokens - cached
        cache_multiplier = 0.1 if self._config.provider == LlmProviderFormat.ANTHROPIC else 0.5
        cost = (
            uncached * in_rate + cached * in_rate * cache_multiplier + output_tokens * out_rate
        ) / 1_000_000.0
        return round(cost, 8)

    def _build_request(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        model_id: str | None = None,
        tool_choice_override: str | None = None,
    ) -> tuple[str, dict[str, str], dict[str, Any], dict[str, str]]:
        name_map: dict[str, str] = {}
        for tool in tools:
            orig = str(tool["name"])
            enc = encode_tool_name(orig)
            name_map[enc] = orig

        base = self._config.resolved_base_url()
        resolved_model = model_id or self._config.model_id
        if tool_choice_override is None:
            tool_choice_override = self._next_tool_choice
            self._next_tool_choice = None

        if self._config.provider == LlmProviderFormat.ANTHROPIC:
            url = f"{base}/messages"
            headers = {
                "content-type": "application/json",
                "anthropic-version": "2023-06-01",
            }
            if self._config.api_key:
                headers["x-api-key"] = self._config.api_key

            anthropic_tools = [
                {
                    "name": encode_tool_name(str(t["name"])),
                    "description": str(t.get("description", "")),
                    "input_schema": sanitize_schema_for_provider(t.get("input_schema")),
                }
                for t in tools
            ]
            payload: dict[str, Any] = {
                "model": resolved_model,
                "max_tokens": self._config.max_tokens,
                "temperature": self._config.temperature,
                "system": [
                    {
                        "type": "text",
                        "text": system_prompt,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                "messages": messages,
            }
            if anthropic_tools:
                anthropic_tools[-1]["cache_control"] = {"type": "ephemeral"}
                payload["tools"] = anthropic_tools
                if tool_choice_override == "required":
                    payload["tool_choice"] = {"type": "any"}
            return url, headers, payload, name_map

        # OpenAI-compatible Chat Completions format
        url = f"{base}/chat/completions"
        headers = {"content-type": "application/json"}
        if self._config.api_key:
            headers["authorization"] = f"Bearer {self._config.api_key}"

        openai_messages = [{"role": "system", "content": system_prompt}, *messages]
        openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": encode_tool_name(str(t["name"])),
                    "description": str(t.get("description", "")),
                    "parameters": sanitize_schema_for_provider(t.get("input_schema")),
                },
            }
            for t in tools
        ]
        payload = {
            "model": resolved_model,
            "temperature": self._config.temperature,
            "max_tokens": self._config.max_tokens,
            "messages": openai_messages,
        }
        if openai_tools:
            payload["tools"] = openai_tools
            payload["tool_choice"] = tool_choice_override or "auto"
        return url, headers, payload, name_map

    def _parse_response(
        self,
        body: dict[str, Any],
        name_map: dict[str, str],
        latency_ms: int,
        *,
        model_id: str | None = None,
    ) -> dict[str, Any]:
        tool_calls: list[dict[str, Any]] = []
        text_parts: list[str] = []

        if self._config.provider == LlmProviderFormat.ANTHROPIC:
            for block in body.get("content", []) or []:
                btype = block.get("type")
                if btype == "text" and block.get("text"):
                    text_parts.append(str(block["text"]))
                elif btype == "tool_use":
                    raw_name = str(block.get("name", ""))
                    args = block.get("input")
                    tool_calls.append(
                        {
                            "id": str(block.get("id", "")),
                            "name": decode_tool_name(raw_name, name_map),
                            "arguments": args if isinstance(args, dict) else {},
                        }
                    )
            usage_raw = body.get("usage", {}) or {}
            in_tok = int(usage_raw.get("input_tokens", 0))
            out_tok = int(usage_raw.get("output_tokens", 0))
            cached_in_tok = int(usage_raw.get("cache_read_input_tokens", 0) or 0)
            stop_reason = str(body.get("stop_reason", ""))
        else:
            choices = body.get("choices", []) or []
            first = choices[0] if choices else {}
            msg = first.get("message", {}) or {}
            if msg.get("content"):
                text_parts.append(str(msg["content"]))
            for tc in msg.get("tool_calls", []) or []:
                fn = tc.get("function", {}) or {}
                raw_name = str(fn.get("name", ""))
                raw_args = fn.get("arguments", {})
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        parsed_args = {"_raw_arguments": raw_args}
                elif isinstance(raw_args, dict):
                    parsed_args = raw_args
                else:
                    parsed_args = {}
                tool_calls.append(
                    {
                        "id": str(tc.get("id", "")),
                        "name": decode_tool_name(raw_name, name_map),
                        "arguments": parsed_args,
                    }
                )
            usage_raw = body.get("usage", {}) or {}
            in_tok = int(usage_raw.get("prompt_tokens", usage_raw.get("input_tokens", 0)))
            out_tok = int(usage_raw.get("completion_tokens", usage_raw.get("output_tokens", 0)))
            prompt_details = usage_raw.get("prompt_tokens_details") or {}
            cached_in_tok = int(
                (prompt_details.get("cached_tokens") if isinstance(prompt_details, dict) else 0)
                or usage_raw.get("cached_tokens", 0)
                or 0
            )
            stop_reason = str(first.get("finish_reason", ""))

        resolved_model = model_id or self._config.model_id
        cost = self._compute_cost_usd(
            in_tok,
            out_tok,
            model_id=resolved_model,
            cached_input_tokens=cached_in_tok,
        )
        return {
            "text": "\n".join(text_parts),
            "tool_calls": tool_calls,
            "usage": {
                "input_tokens": in_tok,
                "cached_input_tokens": cached_in_tok,
                "output_tokens": out_tok,
                "total_tokens": in_tok + out_tok,
                "cost_usd": cost,
            },
            "model": resolved_model,
            "temperature": self._config.temperature,
            "latency_ms": latency_ms,
            "stop_reason": stop_reason,
        }

    def _log_trace(
        self,
        *,
        prompt_hash: str,
        model_id: str | None = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        latency_ms: int = 0,
        status: str = "ok",
        error: str | None = None,
    ) -> None:
        if self._trace_logger is None or not self._trace_audit_id:
            return
        self._trace_logger.log_llm_call(
            audit_id=self._trace_audit_id,
            phase=self._trace_phase,
            step_id=self._trace_step_id,
            model=model_id or self._config.model_id,
            temperature=self._config.temperature,
            prompt_hash=prompt_hash,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            latency_ms=latency_ms,
            status=status,
            error=error,
        )

    async def generate_with_tools(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Call provider API with native tool schemas, retrying transient errors & fallbacks."""
        prompt_hash = hash_prompt(
            json.dumps(
                {"system": system_prompt, "messages": messages},
                sort_keys=True,
                default=str,
            )
        )
        tool_choice_override = self._next_tool_choice
        self._next_tool_choice = None

        candidate_models: list[str] = [self._config.model_id]
        for fb in self._config.fallback_models:
            cleaned = fb.strip()
            if cleaned and cleaned not in candidate_models:
                candidate_models.append(cleaned)

        started = time.perf_counter()
        last_error: LlmClientError | None = None
        last_model = candidate_models[0]

        for active_model in candidate_models:
            last_model = active_model
            url, headers, payload, name_map = self._build_request(
                system_prompt,
                messages,
                tools,
                model_id=active_model,
                tool_choice_override=tool_choice_override,
            )
            should_try_fallback = False

            for attempt in range(self._config.max_retries + 1):
                req_headers = dict(headers)
                if attempt > 0:
                    # Force a fresh upstream connection on retries to avoid sticky 502/503 routes
                    req_headers["connection"] = "close"

                try:
                    client = self._get_http_client()
                    resp = await client.post(url, headers=req_headers, json=payload)
                except (httpx2.TransportError, httpx2.TimeoutException) as exc:
                    last_error = LlmClientError(
                        f"LLM transport error (model={active_model}, "
                        f"attempt {attempt + 1}/{self._config.max_retries + 1}): {exc}",
                        retryable=True,
                    )
                    if attempt < self._config.max_retries:
                        delay = compute_backoff_s(
                            attempt,
                            base_backoff_s=self._config.base_backoff_s,
                            max_backoff_s=self._config.max_backoff_s,
                            jitter_ratio=self._config.jitter_ratio,
                        )
                        await asyncio.sleep(delay)
                        continue
                    should_try_fallback = True
                    break

                if resp.status_code == 200:
                    latency_ms = int((time.perf_counter() - started) * 1000)
                    parsed = self._parse_response(
                        resp.json(), name_map, latency_ms, model_id=active_model
                    )
                    usage = parsed["usage"]
                    self._log_trace(
                        prompt_hash=prompt_hash,
                        model_id=active_model,
                        input_tokens=usage["input_tokens"],
                        output_tokens=usage["output_tokens"],
                        cost_usd=usage["cost_usd"],
                        latency_ms=latency_ms,
                        status="ok",
                    )
                    return parsed

                body_text = _summarize_error_body(resp.text)
                if _is_context_overflow(resp.status_code, body_text):
                    err = LlmClientError(
                        f"LLM context overflow ({resp.status_code}): {body_text}",
                        status_code=resp.status_code,
                        retryable=False,
                        context_overflow=True,
                    )
                    latency_ms = int((time.perf_counter() - started) * 1000)
                    self._log_trace(
                        prompt_hash=prompt_hash,
                        model_id=active_model,
                        latency_ms=latency_ms,
                        status="error",
                        error=str(err),
                    )
                    raise err

                quota_exhausted = _is_quota_exhausted(resp.status_code, resp.text, resp.headers)
                policy_blocked = _is_content_policy_error(resp.status_code, body_text)
                retryable = (resp.status_code in RETRYABLE_STATUS_CODES) and not quota_exhausted
                last_error = LlmClientError(
                    f"LLM API returned HTTP {resp.status_code} (model={active_model}, "
                    f"attempt {attempt + 1}/{self._config.max_retries + 1}): {body_text}",
                    status_code=resp.status_code,
                    retryable=retryable,
                )
                if retryable and attempt < self._config.max_retries:
                    delay = compute_backoff_s(
                        attempt,
                        base_backoff_s=self._config.base_backoff_s,
                        max_backoff_s=self._config.max_backoff_s,
                        jitter_ratio=self._config.jitter_ratio,
                    )
                    if resp.status_code == 429:
                        parsed_delay = parse_retry_delay_s(resp.text, resp.headers)
                        if parsed_delay is not None:
                            delay = parsed_delay
                    else:
                        retry_after = parse_retry_delay_s("", resp.headers)
                        if retry_after is not None:
                            delay = min(max(retry_after, delay), self._config.max_backoff_s)
                    await asyncio.sleep(delay)
                    continue

                should_try_fallback = retryable or policy_blocked
                break

            if not should_try_fallback:
                break

        assert last_error is not None
        latency_ms = int((time.perf_counter() - started) * 1000)
        self._log_trace(
            prompt_hash=prompt_hash,
            model_id=last_model,
            latency_ms=latency_ms,
            status="error",
            error=str(last_error),
        )
        raise last_error
