"""OpenAI-compatible chat client (OpenRouter by default) with transport retries.

Retry handling adapted from nano-rlm (PrimeIntellect-ai/nano-rlm, MIT).
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

import certifi
from openai import (
    APIConnectionError,
    APIResponseValidationError,
    APITimeoutError,
    AsyncOpenAI,
    DefaultAsyncHttpxClient,
    InternalServerError,
    RateLimitError,
)

_RETRYABLE: tuple[type[BaseException], ...] = (
    APIConnectionError,
    APITimeoutError,
    InternalServerError,
    RateLimitError,
    APIResponseValidationError,
    ConnectionResetError,
)
_RETRY_DELAYS: tuple[int, ...] = (5, 15, 30, 60)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    cache_write_tokens: int = 0
    cost: float = 0.0

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def uncached(self) -> int:
        """Tokens not served from the prompt cache (cache reads cost ~10x less)."""
        return self.total - self.cached_tokens

    def add(self, other: "Usage") -> None:
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens
        self.cached_tokens += other.cached_tokens
        self.cache_write_tokens += other.cache_write_tokens
        self.cost += other.cost


@dataclass
class Completion:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    # "stop", "tool_calls", "length", or "content_filter" when the provider refused.
    finish_reason: str | None = None
    # OpenRouter's reasoning blocks. Sent back with the turn so thinking models
    # (DeepSeek V4, Claude) keep their reasoning across tool calls.
    reasoning_details: list[dict[str, Any]] = field(default_factory=list)
    # The same reasoning as plain text, for display.
    reasoning: str = ""

    def as_message(self) -> dict[str, Any]:
        """The assistant message to append to the conversation."""
        message: dict[str, Any] = {"role": "assistant", "content": self.content or ""}
        if self.reasoning_details:
            message["reasoning_details"] = self.reasoning_details
        if self.tool_calls:
            message["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": call.raw_arguments or json.dumps(call.arguments),
                    },
                }
                for call in self.tool_calls
            ]
        return message


# Live token stream: on_delta(kind, text) with kind "reasoning", "content",
# "tool_start" (text is the tool name), "tool" (an arguments fragment), or "reset"
# (a transport retry: discard everything streamed so far for this completion).
OnDelta = Callable[[str, str], None]


class LLM(Protocol):
    model: str

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        on_delta: OnDelta | None = None,
    ) -> Completion: ...


def _parse_arguments(raw: str) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {"_invalid_json": raw}
    return parsed if isinstance(parsed, dict) else {"_invalid_json": raw}


# Prompt caching through OpenRouter (docs: features/prompt-caching). DeepSeek,
# Gemini 2.5+, Z.AI, Moonshot and Grok cache prefixes automatically. Anthropic and
# Qwen only cache at `cache_control` markers. OpenAI caches automatically, and
# GPT-5.6+ also takes explicit `prompt_cache_breakpoint` markers.
_ANTHROPIC_MARK = {"cache_control": {"type": "ephemeral"}}
_OPENAI_MARK = {"prompt_cache_breakpoint": {"mode": "explicit"}}


def _openai_explicit(model: str) -> bool:
    """GPT-5.6 and later accept explicit breakpoints."""
    match = re.match(r"openai/gpt-(\d+)(?:\.(\d+))?", model)
    return bool(match) and (int(match[1]), int(match[2] or 0)) >= (5, 6)


def _mark(message: dict[str, Any], marker: dict[str, Any]) -> dict[str, Any]:
    """Copy of `message` with `marker` on its last text block."""
    content = message.get("content")
    if isinstance(content, str):
        blocks = [{"type": "text", "text": content}]
    elif isinstance(content, list) and content:
        blocks = [dict(block) for block in content]
    else:
        return message
    blocks[-1].update(marker)
    return {**message, "content": blocks}


def _breakpoints(messages: list[dict[str, Any]], marker: dict[str, Any]) -> list[dict[str, Any]]:
    """Mark the system prompt (shared by every conversation of a role, e.g. each
    env-llm command) and the newest message with text (the growing prefix)."""
    marked = list(messages)
    if marked and marked[0].get("role") == "system":
        marked[0] = _mark(marked[0], marker)
    for i in range(len(marked) - 1, 0, -1):
        if marked[i].get("content"):
            marked[i] = _mark(marked[i], marker)
            break
    return marked


def apply_caching(
    model: str, messages: list[dict[str, Any]], extra_body: dict[str, Any], session_id: str | None
) -> list[dict[str, Any]]:
    """Add the cache markers this model's provider needs; returns the messages to send."""
    if session_id:
        # Sticky routing: keep a conversation on the provider holding its cache.
        extra_body["session_id"] = session_id
    if model.startswith("anthropic/"):
        # Top-level marker: the provider moves the breakpoint along the conversation.
        extra_body.update(_ANTHROPIC_MARK)
        if messages and messages[0].get("role") == "system":
            messages = [_mark(messages[0], _ANTHROPIC_MARK), *messages[1:]]
    elif model.startswith("qwen/"):
        messages = _breakpoints(messages, _ANTHROPIC_MARK)
    elif _openai_explicit(model):
        extra_body["prompt_cache_options"] = {"mode": "explicit", "ttl": "30m"}
        if session_id:
            extra_body["prompt_cache_key"] = session_id
        messages = _breakpoints(messages, _OPENAI_MARK)
    elif model.startswith("openai/") and session_id:
        extra_body["prompt_cache_key"] = session_id
    return messages


class OpenAIChat:
    """Chat completions against any OpenAI-compatible endpoint (OpenRouter by default).

    Prompt caching is applied per provider (see apply_caching). `reasoning_effort`
    is passed as OpenRouter's unified `reasoning.effort` (e.g. "low"); None leaves
    the model default.
    """

    def __init__(
        self,
        model: str,
        api_key: str,
        base_url: str,
        temperature: float | None = None,
        max_tokens: int | None = None,
        session_id: str | None = None,
        reasoning_effort: str | None = None,
    ) -> None:
        self.model = model
        self.reasoning_effort = reasoning_effort
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.session_id = session_id
        self._client = AsyncOpenAI(
            base_url=base_url,
            api_key=api_key,
            max_retries=2,
            http_client=DefaultAsyncHttpxClient(verify=certifi.where()),
        )

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        on_delta: OnDelta | None = None,
    ) -> Completion:
        # OpenRouter: report cost in the usage block.
        extra_body: dict[str, Any] = {"usage": {"include": True}}
        if self.reasoning_effort:
            extra_body["reasoning"] = {"effort": self.reasoning_effort}
        messages = apply_caching(self.model, messages, extra_body, self.session_id)
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "extra_body": extra_body,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if tools:
            kwargs["tools"] = tools
        if tool_choice is not None:
            kwargs["tool_choice"] = tool_choice
        if self.temperature is not None:
            kwargs["temperature"] = self.temperature
        if self.max_tokens is not None:
            kwargs["max_tokens"] = self.max_tokens

        attempts = 0

        async def once() -> Completion:
            nonlocal attempts
            attempts += 1
            if attempts > 1 and on_delta:
                on_delta("reset", "")
            stream = await self._client.chat.completions.create(**kwargs)
            return await _collect(stream, on_delta or (lambda kind, text: None))

        return await _call_with_retries(once)


def _merge_reasoning(details: list[dict[str, Any]], pieces: list[Any]) -> None:
    """Fold streamed reasoning_details pieces into whole blocks, by index."""
    for piece in pieces:
        piece = dict(piece)
        index = piece.pop("index", len(details))
        while len(details) <= index:
            details.append({})
        block = details[index]
        for key, value in piece.items():
            if key in ("text", "summary", "data", "signature") and isinstance(value, str) and key in block:
                block[key] += value
            elif value is not None:
                block[key] = value
    for i, block in enumerate(details):
        block.setdefault("index", i)


async def _collect(stream: Any, on_delta: OnDelta) -> Completion:
    content: list[str] = []
    reasoning: list[str] = []
    reasoning_details: list[dict[str, Any]] = []
    calls: dict[int, dict[str, Any]] = {}
    finish_reason: str | None = None
    usage = Usage()
    async for chunk in stream:
        if chunk.usage is not None:
            details = chunk.usage.prompt_tokens_details
            usage = Usage(
                prompt_tokens=chunk.usage.prompt_tokens or 0,
                completion_tokens=chunk.usage.completion_tokens or 0,
                cached_tokens=(getattr(details, "cached_tokens", 0) or 0) if details else 0,
                cache_write_tokens=(getattr(details, "cache_write_tokens", 0) or 0) if details else 0,
                cost=float(getattr(chunk.usage, "cost", 0.0) or 0.0),
            )
        if not chunk.choices:
            continue
        choice = chunk.choices[0]
        finish_reason = choice.finish_reason or finish_reason
        delta = choice.delta
        text = getattr(delta, "reasoning", None)
        if text:
            reasoning.append(text)
            on_delta("reasoning", text)
        pieces = getattr(delta, "reasoning_details", None)
        if pieces:
            _merge_reasoning(reasoning_details, pieces)
        if delta.content:
            content.append(delta.content)
            on_delta("content", delta.content)
        for part in delta.tool_calls or []:
            call = calls.setdefault(part.index, {"id": "", "name": "", "arguments": ""})
            if part.id:
                call["id"] = part.id
            if part.function and part.function.name:
                call["name"] += part.function.name
                on_delta("tool_start", part.function.name)
            if part.function and part.function.arguments:
                call["arguments"] += part.function.arguments
                on_delta("tool", part.function.arguments)
    tool_calls = [
        ToolCall(id=call["id"], name=call["name"], arguments=_parse_arguments(call["arguments"]),
                 raw_arguments=call["arguments"])
        for _, call in sorted(calls.items())
    ]
    return Completion(content="".join(content), tool_calls=tool_calls, usage=usage,
                      finish_reason=finish_reason, reasoning_details=reasoning_details,
                      reasoning="".join(reasoning))


async def _call_with_retries(func, /, **kwargs):
    for attempt in range(len(_RETRY_DELAYS) + 1):
        if attempt:
            await asyncio.sleep(_RETRY_DELAYS[attempt - 1])
        try:
            return await func(**kwargs)
        except _RETRYABLE:
            if attempt == len(_RETRY_DELAYS):
                raise
