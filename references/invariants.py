"""
Invariants: rules that code checks against the events of one turn.

An LLM may skip a step, ask a question it was told not to ask, or let the wrong agent answer. A prompt cannot guarantee
otherwise; the audit log can show it. A rule gets the list of event dicts of the turn (see agent_events.py) and returns
None when the invariant holds, or a short description of the violation. AuditLog.exit_turn() runs the rules and writes
one `invariant_violation` event (severity ERROR) per violation. A rule that raises is reported as a violation, it never
breaks the turn.

Write your own rule in one line:
    lambda events: None if any(e["event"] == "tool_call" for e in events) else "no tool was called"
Built-in rules cover the common cases.
"""
from typing import Callable, Iterable, Optional

Rule = Callable[[list], Optional[str]]


def _named(name: str, rule: Rule) -> Rule:
    rule.rule_name = name  # type: ignore[attr-defined]
    return rule


def _tool_names(events: list) -> list:
    return [e.get("tool") for e in events if e.get("event") == "tool_call"]


def _blocked(events: list) -> bool:
    return any(e.get("event") == "guardrail" and e.get("action") == "block" for e in events)


def last_reply_from(agent: str, *, also_allow: Iterable[str] = ()) -> Rule:
    """The last non-empty `final_response` of the turn must come from `agent` (or from `also_allow`).

    Turns blocked by a guardrail event (`action="block"`) are exempt: nobody should have answered.
    """
    allowed = {agent, *also_allow}

    def rule(events: list) -> Optional[str]:
        if _blocked(events):
            return None
        replies = [e for e in events if e.get("event") == "final_response" and (e.get("chars") or 0) > 0]
        if not replies:
            if any(e.get("event") == "error" for e in events):
                return None  # the failure is already recorded as an error event
            return "the turn ended without a final response"
        author = replies[-1].get("agent")
        return None if author in allowed else f"last final response came from {author!r}, expected {agent!r}"

    return _named(f"last_reply_from({agent})", rule)


def required_tool_calls(*tools: str, when: Optional[Callable[[list], bool]] = None) -> Rule:
    """Every tool in `tools` must be called at least once in the turn (only when `when(events)` is true, if given)."""

    def rule(events: list) -> Optional[str]:
        if _blocked(events) or (when is not None and not when(events)):
            return None
        called = set(_tool_names(events))
        missing = [t for t in tools if t not in called]
        return f"required tool(s) not called: {', '.join(missing)}" if missing else None

    return _named(f"required_tool_calls({', '.join(tools)})", rule)


def tool_order(first: str, then: str) -> Rule:
    """If both tools are called, the first call of `first` must precede the first call of `then`."""

    def rule(events: list) -> Optional[str]:
        names = _tool_names(events)
        if first in names and then in names and names.index(then) < names.index(first):
            return f"{then!r} was called before {first!r}"
        return None

    return _named(f"tool_order({first} -> {then})", rule)


def max_llm_calls(limit: int) -> Rule:
    """Runaway-loop guard: at most `limit` model calls in one turn."""

    def rule(events: list) -> Optional[str]:
        n = sum(1 for e in events if e.get("event") == "llm_request")
        return f"{n} model calls, limit {limit}" if n > limit else None

    return _named(f"max_llm_calls({limit})", rule)


def max_tool_calls(limit: int) -> Rule:
    """Runaway-loop guard: at most `limit` tool calls in one turn."""

    def rule(events: list) -> Optional[str]:
        n = len(_tool_names(events))
        return f"{n} tool calls, limit {limit}" if n > limit else None

    return _named(f"max_tool_calls({limit})", rule)


def evaluate(rules: Iterable[Rule], events: list) -> list:
    """Run the rules; returns [{"rule": name, "detail": text}] for every violation."""
    violations = []
    for rule in rules:
        name = getattr(rule, "rule_name", getattr(rule, "__name__", "rule"))
        try:
            detail = rule(events)
        except Exception as exc:  # noqa: BLE001 - a broken rule must not break the turn
            detail = f"rule raised {type(exc).__name__}"
        if detail:
            violations.append({"rule": name, "detail": detail})
    return violations
