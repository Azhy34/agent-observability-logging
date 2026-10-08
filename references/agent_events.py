"""
Audit events: a deterministic record of everything that happens inside an agent system.

The principle: the code around the model writes the log, not the model. A hook of your framework (or a few explicit
calls in a hand-written agent loop) emits one event for every step, in a fixed schema, on every run. Then the log can
be trusted to say what actually ran, and invariants (invariants.py) can check it at the end of each turn.

Event types (field `event`):
  turn_start, turn_end          one user request, from input to the end of processing (turn_end carries a summary)
  guardrail                     action = allow | block, rule
  agent_start, agent_end        an agent (or node) ran; agent_end has duration_ms, status
  llm_request, llm_response     a model call: model, input_tokens, output_tokens, finish_reason, latency_ms, status
  tool_call, tool_result        a tool call: tool, args_shape / result_shape, duration_ms, status, error_type
  state_change                  names of the shared-state keys that were written (never the values)
  final_response                an agent produced a final text for the turn (author, chars)
  reply_selected                what your app actually sent to the user: agent, chars
  error                         where, error_type
  invariant_violation           rule, detail (written by exit_turn when a rule from invariants.py fails)

Common fields: event, seq (1, 2, 3 ... per turn), turn_id, session_id, agent. Trace ids are added by the formatter
(json_logging.py) from the active OpenTelemetry span. Events go through the standard `logging` logger "agent.audit",
so redaction, JSON profiles and trace correlation apply automatically.

Privacy by default: only metadata is logged (names, sizes, durations, shapes). Texts are logged only with
AUDIT_CONTENT=redacted, and then still pass through the redaction in json_logging.py, truncated.

Use without any framework:
    audit = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search")])
    with audit.turn(session_id="s-1", input_chars=len(text)):
        with audit.agent("planner"):
            with audit.tool("search", args={"q": q}) as call:
                call.set_result(search(q))
"""
import contextvars
import itertools
import logging
import os
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

try:  # imported as part of a package (the folder was copied into a project)
    from .invariants import Rule, evaluate
    from .redaction import sanitize, shape
except ImportError:  # plain module: references/ is on sys.path
    from invariants import Rule, evaluate
    from redaction import sanitize, shape

AUDIT_LOGGER = "agent.audit"
EVENT_TYPES = (
    "turn_start", "turn_end", "guardrail", "agent_start", "agent_end", "llm_request", "llm_response",
    "tool_call", "tool_result", "state_change", "final_response", "reply_selected", "error", "invariant_violation",
)
_SEVERITY = {"error": logging.ERROR, "invariant_violation": logging.ERROR}
# names that logging.LogRecord already uses: they cannot be passed through `extra`
_RECORD_ATTRS = set(logging.LogRecord("n", logging.INFO, "p", 1, "m", None, None).__dict__) | {"message", "asctime"}
CONTENT_MAX = 1000


def content_mode() -> str:
    """AUDIT_CONTENT: 'none' (default, metadata only) or 'redacted' (texts included, masked and truncated)."""
    return "redacted" if os.getenv("AUDIT_CONTENT", "none").strip().lower() == "redacted" else "none"


@dataclass
class TurnState:
    turn_id: str
    session_id: Optional[str]
    started: float = field(default_factory=time.perf_counter)
    seq: Any = field(default_factory=lambda: itertools.count(1))
    events: list = field(default_factory=list)
    depth: int = 0  # nested runs inside the turn (an agent used as a tool starts its own run)
    ended: bool = False  # set by exit_turn: a copy of this state may linger in another context (see exit_turn)


_turn: contextvars.ContextVar = contextvars.ContextVar("audit_turn", default=None)
_agent: contextvars.ContextVar = contextvars.ContextVar("audit_agent", default=None)


class _Call:
    """Handle yielded by AuditLog.tool() / AuditLog.llm(): attach what is known after the call."""

    def __init__(self):
        self.fields: dict = {}

    def set_result(self, value: Any) -> None:
        self.fields["result_shape"] = shape(value)

    def set_usage(self, input_tokens: Optional[int] = None, output_tokens: Optional[int] = None,
                  finish_reason: Optional[str] = None) -> None:
        self.fields.update(input_tokens=input_tokens, output_tokens=output_tokens, finish_reason=finish_reason)


class AuditLog:
    def __init__(self, rules: Iterable[Rule] = (), logger_name: str = AUDIT_LOGGER):
        self.rules = list(rules)
        self._logger = logging.getLogger(logger_name)
        self._logger.setLevel(logging.INFO)  # audit events must not depend on the root level

    # ---- low level -------------------------------------------------------------------------------------
    def emit(self, event: str, **fields: Any) -> dict:
        """Write one event. Fields with value None are dropped; `content` is kept only if AUDIT_CONTENT=redacted."""
        turn: Optional[TurnState] = _turn.get()
        if turn is not None and turn.ended:
            turn = None
        record: dict = {"event": event}
        if turn is not None:
            record.update(seq=next(turn.seq), turn_id=turn.turn_id, session_id=turn.session_id)
        agent = fields.pop("agent", None) or _agent.get()
        if agent:
            record["agent"] = agent
        content = fields.pop("content", None)
        if content is not None and content_mode() == "redacted":
            record["content"] = sanitize(content if isinstance(content, str) else str(content), max_str=CONTENT_MAX)
        for key, value in fields.items():
            if value is not None:
                record[key + "_" if key in _RECORD_ATTRS else key] = value
        if turn is not None:
            turn.events.append(record)
        self._logger.log(_SEVERITY.get(event, logging.INFO), event, extra=dict(record))
        return record

    # ---- turn lifecycle ---------------------------------------------------------------------------------
    def enter_turn(self, session_id: Optional[str] = None, **fields: Any) -> bool:
        """Start a turn. Returns False when a turn is already active (a nested run): it joins the outer turn."""
        current: Optional[TurnState] = _turn.get()
        if current is not None and not current.ended:
            current.depth += 1
            return False
        _turn.set(TurnState(turn_id=uuid.uuid4().hex[:16], session_id=session_id))
        self.emit("turn_start", **fields)
        return True

    def exit_turn(self, **fields: Any) -> list:
        """End a turn: run the rules, write `invariant_violation` events, then `turn_end` with a summary.

        For a nested run it only decrements the depth. Returns the violations ([] when everything holds).
        """
        turn: Optional[TurnState] = _turn.get()
        if turn is None or turn.ended:  # idempotent: also when a lingering copy of an ended turn is seen
            return []
        if turn.depth > 0:
            turn.depth -= 1
            return []
        violations = evaluate(self.rules, list(turn.events))
        for violation in violations:
            self.emit("invariant_violation", **violation)
        events = turn.events
        agents: list = []
        for e in events:
            if e.get("event") == "agent_start" and e.get("agent") not in agents:
                agents.append(e.get("agent"))
        self.emit(
            "turn_end",
            duration_ms=round((time.perf_counter() - turn.started) * 1000, 1),
            agents=agents,
            llm_calls=sum(1 for e in events if e["event"] == "llm_request"),
            tool_calls=sum(1 for e in events if e["event"] == "tool_call"),
            errors=sum(1 for e in events if e["event"] == "error"),
            violations=len(violations),
            **fields,
        )
        turn.ended = True  # a framework may run the end hook in a copy of the context; the caller's copy must not be reused
        _turn.set(None)
        _agent.set(None)
        return violations

    # ---- context managers (hand-written agent loops) ---------------------------------------------------
    @contextmanager
    def turn(self, session_id: Optional[str] = None, **fields: Any):
        self.enter_turn(session_id, **fields)
        try:
            yield
        except Exception as exc:
            self.error("turn", exc)
            raise
        finally:
            self.exit_turn()

    @contextmanager
    def agent(self, name: str):
        token = _agent.set(name)
        started = time.perf_counter()
        self.emit("agent_start", agent=name)
        status, error_type = "ok", None
        try:
            yield
        except Exception as exc:
            status, error_type = "error", type(exc).__name__
            raise
        finally:
            self.emit("agent_end", agent=name, status=status, error_type=error_type,
                      duration_ms=round((time.perf_counter() - started) * 1000, 1))
            _agent.reset(token)

    @contextmanager
    def tool(self, name: str, args: Any = None, content: Any = None):
        call, started = _Call(), time.perf_counter()
        self.emit("tool_call", tool=name, args_shape=shape(args) if args is not None else None, content=content)
        status, error_type = "ok", None
        try:
            yield call
        except Exception as exc:
            status, error_type = "error", type(exc).__name__
            raise
        finally:
            self.emit("tool_result", tool=name, status=status, error_type=error_type,
                      duration_ms=round((time.perf_counter() - started) * 1000, 1), **call.fields)

    @contextmanager
    def llm(self, model: str, content: Any = None):
        call, started = _Call(), time.perf_counter()
        self.emit("llm_request", model=model, content=content)
        status, error_type = "ok", None
        try:
            yield call
        except Exception as exc:
            status, error_type = "error", type(exc).__name__
            raise
        finally:
            self.emit("llm_response", model=model, status=status, error_type=error_type,
                      latency_ms=round((time.perf_counter() - started) * 1000, 1), **call.fields)

    # ---- single events ---------------------------------------------------------------------------------
    def guardrail(self, action: str, rule: Optional[str] = None, **fields: Any) -> dict:
        """action: 'allow' or 'block'. Call it from your guardrail code; rules in invariants.py read it."""
        return self.emit("guardrail", action=action, rule=rule, **fields)

    def state_change(self, keys: Iterable[str], agent: Optional[str] = None) -> dict:
        return self.emit("state_change", keys=sorted(str(k) for k in keys), agent=agent)

    def final_response(self, agent: str, chars: int) -> dict:
        return self.emit("final_response", agent=agent, chars=chars)

    def reply_selected(self, agent: Optional[str], chars: int = 0) -> dict:
        """Call it where your app picks the text it sends to the user. agent=None means: nothing was sent."""
        return self.emit("reply_selected", selected_agent=agent, chars=chars)

    def error(self, where: str, exc: BaseException) -> dict:
        return self.emit("error", where=where, error_type=type(exc).__name__)
