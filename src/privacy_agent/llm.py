"""LLM backend (Groq). The agent only needs three methods: start / generate / add_tool_results.

ScriptedBackend replays canned turns for tests, so tests need no API key or quota.
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field

from .tools import DECLARATIONS


class LLMError(RuntimeError):
    pass


GROQ_TIMEOUT_S = 60  # a hung request fails after this, with a clear message
# Groq's free tier refuses requests over 8000 tokens (error 413). Stay well under it.
REQUEST_TOKEN_BUDGET = 6500
TOO_LARGE_MSG = ("The request was too large for the free Groq tier. Try again; the app keeps requests "
                 "smaller now.")
_SHORTENED_TAG = "[shortened]"


def estimate_tokens(messages, tools=None) -> int:
    """Rough request size: characters / 4, counting the messages and the tool specs."""
    return (len(json.dumps(messages, default=str)) + len(json.dumps(tools or [], default=str))) // 4


def _tool_name(content: str) -> str:
    m = re.search(r"tool=([A-Za-z0-9_]+)", content[:200])
    return m.group(1) if m else "tool"


def shrink_history(messages: list, tools=None, budget: int = REQUEST_TOKEN_BUDGET) -> list:
    """Shorten the oldest tool results to one line each until the request fits the budget.
    Only tool messages are touched, so the system prompt, the user's request and every FACTS
    note (a user message) always stay whole. Changes the list in place and returns it."""
    for m in messages:
        if estimate_tokens(messages, tools) <= budget:
            break
        content = m.get("content") or ""
        if m.get("role") != "tool" or content.startswith(_SHORTENED_TAG):
            continue
        m["content"] = (f"{_SHORTENED_TAG} Earlier {_tool_name(content)} result shortened to fit the request "
                        "size limit. Use the FACTS note for its numbers.")
    return messages


def _groq_client(key: str):
    from groq import Groq
    # max_retries=0: the SDK would otherwise retry a timed-out call twice (3 x 60 s); _call retries 429s itself.
    return Groq(api_key=key, timeout=GROQ_TIMEOUT_S, max_retries=0)


@dataclass
class ToolCall:
    name: str
    args: dict = field(default_factory=dict)
    id: str = ""


@dataclass
class ModelTurn:
    text: str = ""
    calls: list = field(default_factory=list)


def _openai_tools(declarations):
    """Convert our declarations to OpenAI-style tool specs (used by Groq)."""
    return [{"type": "function",
             "function": {"name": d["name"], "description": d["description"],
                          "parameters": d.get("parameters") or {"type": "object", "properties": {}}}}
            for d in declarations]


class GroqBackend:
    """Groq's OpenAI-compatible chat API with tool calling. Free tier: ~30 req/min, small token/min cap,
    so observations sent back to the model are truncated."""
    MAX_OBS_CHARS = 4000

    def __init__(self, api_key: str | None = None, model: str | None = None, declarations=None, client=None):
        if client is None:
            key = api_key or os.environ.get("GROQ_API_KEY")
            if not key:
                raise LLMError("No Groq API key. Add GROQ_API_KEY to Colab Secrets.")
            client = _groq_client(key)
        self.client = client
        # Check console.groq.com/docs/models; model names rotate. Override with GROQ_MODEL.
        self.model = model or os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b")
        self.tools = _openai_tools(declarations or DECLARATIONS)
        self.messages: list = []
        self._reasoning = True

    def start(self, system: str, user: str) -> None:
        self.messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def _kwargs(self):
        # gpt-oss burns tokens in the reasoning field; Groq's free TPM cap is small.
        return ({"reasoning_effort": os.environ.get("GROQ_REASONING_EFFORT", "low")}
                if self._reasoning else {})

    def add_user_note(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def remove_user_notes(self, prefix: str) -> None:
        """Drop earlier user notes that start with prefix (the agent's superseded FACTS notes)."""
        self.messages = [m for m in self.messages
                         if not (m.get("role") == "user" and str(m.get("content") or "").startswith(prefix))]

    def _call(self, allow_tools: bool = True):
        shrink_history(self.messages, self.tools)
        for attempt in range(3):
            try:
                return self.client.chat.completions.create(
                    model=self.model, messages=self.messages, tools=self.tools,
                    tool_choice="auto" if allow_tools else "none", temperature=0, **self._kwargs())
            except TypeError:  # model rejects reasoning_effort
                self._reasoning = False
                continue
            except Exception as e:  # noqa: BLE001
                status = getattr(e, "status_code", None)
                if (status == 429 or type(e).__name__ == "RateLimitError") and attempt < 2:
                    time.sleep(15 * (attempt + 1))
                    continue
                if "tool_use_failed" in str(e) and attempt < 2:  # malformed tool call; retry
                    continue
                if status == 413 or "request_too_large" in str(e) or "Request too large" in str(e):
                    raise LLMError(TOO_LARGE_MSG) from e
                if "Timeout" in type(e).__name__:  # groq.APITimeoutError
                    raise LLMError(f"The Groq request got no answer within {GROQ_TIMEOUT_S} seconds and was "
                                   "stopped. Check the connection and run the audit again.") from e
                if status == 429 or type(e).__name__ == "RateLimitError":
                    raise LLMError("Groq rate limit (429). Wait a minute or check console.groq.com limits.") from e
                raise LLMError(f"Groq API error ({type(e).__name__}): {e}") from e

    def generate(self, allow_tools: bool = True) -> ModelTurn:
        resp = self._call(allow_tools)
        if not getattr(resp, "choices", None):
            raise LLMError("Groq returned no choices.")
        msg = resp.choices[0].message
        tool_calls = getattr(msg, "tool_calls", None) or []
        assistant = {"role": "assistant", "content": msg.content or ""}
        if tool_calls:
            assistant["tool_calls"] = [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.function.name, "arguments": tc.function.arguments or "{}"}}
                for tc in tool_calls]
        self.messages.append(assistant)
        calls = []
        for tc in tool_calls:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append(ToolCall(tc.function.name, args if isinstance(args, dict) else {}, tc.id))
        return ModelTurn((msg.content or "").strip(), calls)

    def add_tool_results(self, results) -> None:
        for call, obs in results:
            if isinstance(obs, str):  # already marked and truncated by the agent; keep the end marker
                self.messages.append({"role": "tool", "tool_call_id": call.id, "content": obs})
                continue
            body = json.dumps(obs, default=str)
            if len(body) > self.MAX_OBS_CHARS:
                body = body[: self.MAX_OBS_CHARS] + "...(truncated)"
            self.messages.append({"role": "tool", "tool_call_id": call.id, "content": body})


def make_backend(provider: str | None = "groq", api_key: str | None = None, model: str | None = None):
    """provider: 'groq' (the only backend). The key comes from Colab Secrets via app.launch()."""
    provider = (provider or "groq").lower()
    if provider == "groq":
        return GroqBackend(api_key=api_key, model=model)
    raise LLMError(f"Unknown provider {provider!r}; use 'groq'.")


class ScriptedBackend:
    """Replays a fixed list of ModelTurn objects. For tests only; it is not an LLM."""

    def __init__(self, turns):
        self.turns, self.i, self.seen, self.system, self.user = list(turns), 0, [], "", ""

    def start(self, system: str, user: str) -> None:
        self.system, self.user = system, user

    def add_user_note(self, text: str) -> None:
        self.notes = getattr(self, "notes", []) + [text]

    def remove_user_notes(self, prefix: str) -> None:
        self.notes = [n for n in getattr(self, "notes", []) if not n.startswith(prefix)]

    def generate(self, allow_tools: bool = True) -> ModelTurn:
        self.last_allow_tools = allow_tools
        if self.i >= len(self.turns):
            raise LLMError("ScriptedBackend ran out of turns.")
        turn = self.turns[self.i]
        self.i += 1
        return turn

    def add_tool_results(self, results) -> None:
        self.seen.append(results)
