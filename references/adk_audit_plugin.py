"""
Google ADK adapter for the audit events (agent_events.py): one plugin, every run is logged the same way.

The plugin is a thin mapping from ADK callbacks to AuditLog calls. It never changes what the agent does: every hook
returns None, never raises (a failing hook logs one warning and the run goes on) and does no I/O of its own.

Wiring (the `plugins=` argument of Runner is deprecated, attach the plugin to the App):

    from google.adk.apps import App
    from google.adk.runners import Runner
    from adk_audit_plugin import AuditPlugin
    from invariants import last_reply_from, required_tool_calls

    plugin = AuditPlugin(rules=[last_reply_from("root_agent"), required_tool_calls("lookup")])
    app = App(name="my_app", root_agent=root_agent, plugins=[plugin])
    runner = Runner(app=app, session_service=session_service)
    # with `adk web` / `adk deploy` expose the same object as `app` in agent.py

    # your own code can write to plugin.audit while a run is open (the turn ends when run_async ends):
    plugin.audit.guardrail("block", rule="input_firewall")  # in a guardrail callback of an agent or a plugin
    async for event in runner.run_async(user_id=user_id, session_id=session_id, new_message=message):
        if event.is_final_response() and event.content:
            plugin.audit.reply_selected(event.author, chars=len(reply_text))  # in the loop that picks the reply

Callback -> event:
  before_run / after_run          turn_start (session_id, invocation_id, app, input_chars) / turn_end + rules
  on_run_error                    error(where="run", "nested_run" for an AgentTool run) and turn_end:
                                  ADK does NOT call after_run after a failed run
  before_agent / after_agent      agent_start / agent_end (duration_ms); on_agent_error: agent_end status=error
  before_model / after_model      llm_request (model) / llm_response (latency_ms, input_tokens, output_tokens,
                                  finish_reason, status); on_model_error: llm_response status=error
  before_tool / after_tool        tool_call (args_shape) / tool_result (status, duration_ms, result_shape);
                                  on_tool_error: tool_result status=error, error_type
  on_event                        final_response for a final text (agent, chars); state_change for a state_delta (keys)

Things that are good to know:
- Metadata only by default. The user text, tool arguments and results, and model texts are logged only with
  AUDIT_CONTENT=redacted (and then masked and truncated by the core); input_chars and chars are always logged.
- Nested runs. AgentTool starts a new Runner for its sub-agent and reuses the plugins of the parent
  (include_plugins=True, the default; keep it). before_run/after_run fire again for that run, the core joins it to the
  outer turn, so a turn has one turn_start and one turn_end however many agents are nested. With
  include_plugins=False the sub-agent is invisible: no agent, model or tool events from inside it.
- Register the plugin first. A plugin that returns a value from a before_* callback (a cache, a guard) stops the
  later plugins, which then never see that call.
- A call whose "end" hook never fires (a plugin short-circuited it, ADK stopped the invocation; ADK 2.5 does not call
  after_agent for the parent of a transfer_to_agent) is closed at the end of its run with status="incomplete", so that
  every *_start has a matching *_end. An unknown tool name is reported by ADK without before_tool: the plugin writes
  the tool_call itself, then the failed tool_result.
- Failed runs need a google-adk with on_run_error_callback and on_agent_error_callback (2.5.0 has them, 2.3.0 does not).
  Without them ADK never reports a failed run: its turn stays open and is ended (turn_end with abandoned=true) when the
  next run starts, see the last point.
- Consume the event stream of Runner.run_async to the end, or close it with contextlib.aclosing(). With google-adk
  2.5.0 a stream that is closed early never reaches after_run on the classic runtime (a root agent that is not an
  LlmAgent): the plugin ends that turn (turn_end with abandoned=true) when the next run starts in the same task.
  google-adk 2.11.0 calls after_run itself in that case: the turn ends normally, without the mark. On the LlmAgent runtime a stream
  that is dropped without being closed is finished later by the garbage collector, in a copy of the context: its
  turn_end is written, and the core marks the turn as ended, so the next run in the same task starts a new turn.
"""
from __future__ import annotations

import contextvars
import json
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Iterable, Optional

from google.adk.plugins.base_plugin import BasePlugin

try:  # imported as part of a package (the folder was copied into a project)
    from .agent_events import AuditLog, content_mode
    from .invariants import Rule
    from .redaction import sanitize, shape
except ImportError:  # plain module: references/ is on sys.path
    from agent_events import AuditLog, content_mode
    from invariants import Rule
    from redaction import sanitize, shape

if TYPE_CHECKING:
    from google.adk.agents.base_agent import BaseAgent
    from google.adk.agents.callback_context import CallbackContext
    from google.adk.agents.invocation_context import InvocationContext
    from google.adk.events.event import Event
    from google.adk.models.llm_request import LlmRequest
    from google.adk.models.llm_response import LlmResponse
    from google.adk.tools.base_tool import BaseTool
    from google.adk.tools.tool_context import ToolContext
    from google.genai import types

__all__ = ["AuditPlugin"]

_log = logging.getLogger(__name__)

# kind of a call -> (event that closes it, field with its name, field with its duration)
_END = {
    "agent": ("agent_end", "agent", "duration_ms"),
    "llm": ("llm_response", "model", "latency_ms"),
    "tool": ("tool_result", "tool", "duration_ms"),
}


@dataclass
class _Open:
    """A call that has started and is waiting for its end hook."""
    started: float
    name: str
    agent: Optional[str]


def _text_chars(content: Optional[types.Content]) -> int:
    """Length of the non-thought text of a message (0 for none)."""
    parts = (content.parts if content is not None else None) or []
    return sum(len(p.text) for p in parts if p.text and not p.thought)


def _render(content: Optional[types.Content]) -> Optional[str]:
    """Text of a message for AUDIT_CONTENT=redacted; the core masks and truncates it."""
    parts = (content.parts if content is not None else None) or []
    lines = []
    for p in parts:
        if p.text and not p.thought:
            lines.append(p.text)
        elif p.function_call:
            lines.append(f"{p.function_call.name}({_dump(p.function_call.args)})")
        elif p.function_response:
            lines.append(f"{p.function_response.name} -> {_dump(p.function_response.response)}")
    return "\n".join(lines) or None


def _dump(value: Any) -> str:
    return json.dumps(sanitize(value), ensure_ascii=False, default=str)


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 1)


class AuditPlugin(BasePlugin):
    """Writes the audit events of one ADK app. `self.audit` is the AuditLog it writes to (share it, see the docstring)."""

    def __init__(self, rules: Iterable[Rule] = (), audit: Optional[AuditLog] = None, name: str = "agent_audit"):
        super().__init__(name)
        rules = list(rules)
        if audit is not None and rules:
            raise ValueError("pass the rules to the AuditLog you share, or omit `audit`")
        self.audit = audit if audit is not None else AuditLog(rules=rules)
        self._runs: dict[str, bool] = {}  # invocation_id -> True when this run owns the turn, False when nested
        self._stack: contextvars.ContextVar = contextvars.ContextVar(f"adk_audit_runs_{id(self):x}", default=())
        self._open: dict[tuple, _Open] = {}  # (kind, invocation_id, call id) -> started call
        self._warned: set[str] = set()

    # ---- bookkeeping -------------------------------------------------------------------------------------
    @contextmanager
    def _guard(self, hook: str):
        """A hook must never break the run: swallow the error, warn once per hook type."""
        try:
            yield
        except Exception:  # noqa: BLE001
            if hook not in self._warned:
                self._warned.add(hook)
                _log.warning("audit plugin: %s failed, its event is skipped (shown once per hook)", hook, exc_info=True)

    def _begin(self, kind: str, invocation_id: str, ident: Any, name: str, agent: Optional[str]) -> None:
        key = (kind, invocation_id, ident)
        if key in self._open:  # the previous call with this key never got its end hook
            self._end(kind, invocation_id, ident, "incomplete")
        self._open[key] = _Open(time.perf_counter(), name, agent)

    def _end(self, kind: str, invocation_id: str, ident: Any, status: str, **fields: Any) -> bool:
        """Close a started call with its end event. Returns False when nothing was open (the end is not logged)."""
        call = self._open.pop((kind, invocation_id, ident), None)
        if call is None:
            return False
        event, name_field, time_field = _END[kind]
        fields.update(agent=call.agent, status=status)
        fields[name_field] = call.name
        fields[time_field] = _ms(call.started)
        self.audit.emit(event, **fields)
        return True

    def _in_tool_call(self, invocation_id: str) -> bool:
        return any(k[0] == "tool" and k[1] == invocation_id for k in self._open)

    def _finish_run(self, invocation_id: str, error: Optional[BaseException] = None, **turn_fields: Any) -> None:
        """End the turn of this run exactly once, whichever of after_run / on_run_error ADK calls."""
        stack = self._stack.get()
        if invocation_id not in stack:  # not started in this context, or already ended
            return
        self._stack.set(tuple(i for i in stack if i != invocation_id))
        owner = self._runs.pop(invocation_id, None)
        if owner is None:  # ended by a callback that ran in another context (see _close_stale_runs)
            return
        for key in [k for k in self._open if k[1] == invocation_id]:
            self._end(key[0], key[1], key[2], "incomplete")
        if error is not None:
            self.audit.error("run" if owner else "nested_run", error)
        self.audit.exit_turn(**turn_fields)

    def _close_stale_runs(self) -> None:
        """End the turns of runs that ADK never ended: their event stream was closed early or dropped.

        Such a turn is still active in this context, so the run that starts now would join it. A run that waits for a
        nested run is inside a tool call (AgentTool); a run that is not, can only be one that ADK has left behind.
        """
        stack = self._stack.get()
        if stack and not self._in_tool_call(stack[-1]):
            for invocation_id in reversed(stack):
                self._finish_run(invocation_id, abandoned=True)

    # ---- run -----------------------------------------------------------------------------------------------
    async def before_run_callback(self, *, invocation_context: InvocationContext) -> None:
        with self._guard("before_run"):
            ic = invocation_context
            self._close_stale_runs()
            fields: dict = {}
            if content_mode() == "redacted":
                fields["content"] = _render(ic.user_content)
            owner = self.audit.enter_turn(
                session_id=ic.session.id, invocation_id=ic.invocation_id, app=ic.app_name,
                input_chars=_text_chars(ic.user_content), **fields)
            self._runs[ic.invocation_id] = owner
            self._stack.set(self._stack.get() + (ic.invocation_id,))
        return None

    async def after_run_callback(self, *, invocation_context: InvocationContext) -> None:
        with self._guard("after_run"):
            self._finish_run(invocation_context.invocation_id)
        return None

    async def on_run_error_callback(self, *, invocation_context: InvocationContext, error: Exception) -> None:
        with self._guard("on_run_error"):
            self._finish_run(invocation_context.invocation_id, error)
        return None

    # ---- agent ---------------------------------------------------------------------------------------------
    async def before_agent_callback(self, *, agent: BaseAgent, callback_context: CallbackContext) -> None:
        with self._guard("before_agent"):
            self._begin("agent", callback_context.invocation_id, agent.name, agent.name, agent.name)
            self.audit.emit("agent_start", agent=agent.name)
        return None

    async def after_agent_callback(self, *, agent: BaseAgent, callback_context: CallbackContext) -> None:
        with self._guard("after_agent"):
            self._end("agent", callback_context.invocation_id, agent.name, "ok")
        return None

    async def on_agent_error_callback(self, *, agent: BaseAgent, callback_context: CallbackContext,
                                      error: Exception) -> None:
        with self._guard("on_agent_error"):
            self._end("agent", callback_context.invocation_id, agent.name, "error", error_type=type(error).__name__)
        return None

    # ---- model ---------------------------------------------------------------------------------------------
    async def before_model_callback(self, *, callback_context: CallbackContext, llm_request: LlmRequest) -> None:
        with self._guard("before_model"):
            agent, model = callback_context.agent_name, llm_request.model or "unknown"
            self._begin("llm", callback_context.invocation_id, agent, model, agent)
            content = _render(llm_request.contents[-1]) if llm_request.contents and content_mode() == "redacted" else None
            self.audit.emit("llm_request", agent=agent, model=model, content=content)
        return None

    async def after_model_callback(self, *, callback_context: CallbackContext, llm_response: LlmResponse) -> None:
        with self._guard("after_model"):
            if llm_response.partial:  # a streamed chunk: the call ends with the final, non-partial response
                return None
            usage = llm_response.usage_metadata
            reason = llm_response.finish_reason
            self._end(
                "llm", callback_context.invocation_id, callback_context.agent_name,
                "error" if llm_response.error_code else "ok",
                error_code=llm_response.error_code or None,
                input_tokens=usage.prompt_token_count if usage else None,
                output_tokens=usage.candidates_token_count if usage else None,
                finish_reason=(getattr(reason, "name", None) or str(reason)) if reason is not None else None,
                content=_render(llm_response.content) if content_mode() == "redacted" else None)
        return None

    async def on_model_error_callback(self, *, callback_context: CallbackContext, llm_request: LlmRequest,
                                      error: Exception) -> None:
        with self._guard("on_model_error"):
            self._end("llm", callback_context.invocation_id, callback_context.agent_name, "error",
                      error_type=type(error).__name__)
        return None

    # ---- tool ----------------------------------------------------------------------------------------------
    @staticmethod
    def _call_id(tool_context: ToolContext) -> Any:
        return tool_context.function_call_id or id(tool_context)

    def _tool_call(self, tool: BaseTool, tool_args: dict, tool_context: ToolContext) -> None:
        agent = tool_context.agent_name
        self._begin("tool", tool_context.invocation_id, self._call_id(tool_context), tool.name, agent)
        self.audit.emit("tool_call", agent=agent, tool=tool.name, args_shape=shape(tool_args),
                        content=_dump(tool_args) if content_mode() == "redacted" else None)

    async def before_tool_callback(self, *, tool: BaseTool, tool_args: dict[str, Any],
                                   tool_context: ToolContext) -> None:
        with self._guard("before_tool"):
            self._tool_call(tool, tool_args, tool_context)
        return None

    async def after_tool_callback(self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext,
                                  result: dict[str, Any]) -> None:
        with self._guard("after_tool"):
            self._end("tool", tool_context.invocation_id, self._call_id(tool_context), "ok",
                      result_shape=shape(result),
                      content=_dump(result) if content_mode() == "redacted" else None)
        return None

    async def on_tool_error_callback(self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext,
                                     error: Exception) -> None:
        with self._guard("on_tool_error"):
            if ("tool", tool_context.invocation_id, self._call_id(tool_context)) not in self._open:
                self._tool_call(tool, tool_args, tool_context)  # ADK reports an unknown tool name with no before_tool
            self._end("tool", tool_context.invocation_id, self._call_id(tool_context), "error",
                      error_type=type(error).__name__)
        return None

    # ---- events --------------------------------------------------------------------------------------------
    async def on_event_callback(self, *, invocation_context: InvocationContext, event: Event) -> None:
        with self._guard("on_event"):
            chars = _text_chars(event.content)
            if chars and event.is_final_response():
                self.audit.final_response(event.author, chars)
            if event.actions and event.actions.state_delta:
                self.audit.state_change(event.actions.state_delta)
        return None
