#!/usr/bin/env python3
"""
Turn timeline: reads the audit events (references/agent_events.py) from a JSON log and prints one block per turn.

Each block has a header (turn id, session, duration, number of agents / model calls / tool calls / violations) and one
line per event in `seq` order, with the offset in ms from the first event, the agent, the tool or model, the status,
the duration and, for violations, the rule and what was wrong. Use it to answer "what did the agent do in this turn?"
without reading raw JSON.

Input (file arguments or stdin): JSON lines, as written by references/json_logging.py in either profile (both carry
`time`). Lines that are not JSON, and records that are not audit events, are ignored. A record is an audit event when
its logger is "agent.audit" or its `event` is one of the event types of agent_events.py.

Usage:
  python scripts/turn_timeline.py app.log
  docker logs my-agent 2>&1 | python scripts/turn_timeline.py --fail-on-violation
  Options: --turn <id>  only this turn (a prefix of the id is enough)
           --fail-on-violation  exit 1 when a shown turn has an invariant_violation
Exit: 0 ok, 1 violations found with --fail-on-violation, 2 no audit events in the input or the log cannot be read.
"""
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable, Optional

AUDIT_LOGGER = "agent.audit"
# the same list as EVENT_TYPES in references/agent_events.py (repeated here: this script needs no other file)
EVENT_TYPES = (
    "turn_start", "turn_end", "guardrail", "agent_start", "agent_end", "llm_request", "llm_response",
    "tool_call", "tool_result", "state_change", "final_response", "reply_selected", "error", "invariant_violation",
)
NO_TURN = "(no turn)"


def parse(lines: Iterable[str]) -> list:
    """Audit events found in the lines, in input order."""
    records = []
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and (rec.get("logger") == AUDIT_LOGGER or rec.get("event") in EVENT_TYPES):
            records.append(rec)
    return records


def _when(rec: dict) -> Optional[float]:
    """Timestamp of a record in seconds, None when `time` is missing or not ISO 8601."""
    try:
        return datetime.fromisoformat(str(rec["time"]).replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError):
        return None


def group_turns(records: list, turn: Optional[str] = None) -> list:
    """[(turn_id, [events in seq order])] in order of appearance; events without a turn go last."""
    turns: dict = {}
    for rec in records:
        turns.setdefault(rec.get("turn_id") or NO_TURN, []).append(rec)
    if turn:
        turns = {tid: evs for tid, evs in turns.items() if tid.startswith(turn)}
    ordered = []
    for tid, events in turns.items():
        events = sorted(enumerate(events), key=lambda pair: (pair[1].get("seq") if isinstance(pair[1].get("seq"), int)
                                                              else float("inf"), pair[0]))
        ordered.append((tid, [rec for _, rec in events]))
    ordered.sort(key=lambda pair: pair[0] == NO_TURN)  # stable: the real turns keep their order
    return ordered


def _ms(value) -> str:
    return f"{value:.1f}ms" if isinstance(value, (int, float)) else ""


def _subject(rec: dict) -> str:
    """The tool or the model the event is about."""
    return str(rec.get("tool") or rec.get("model") or "")


def _detail(rec: dict) -> str:
    """The rest of what matters for the event type, as short key=value text."""
    event = rec.get("event")
    parts = []
    if event == "invariant_violation":
        return f"{rec.get('rule')}: {rec.get('detail')}"
    if event == "turn_start":
        parts = [("app", rec.get("app")), ("input_chars", rec.get("input_chars"))]
    elif event == "turn_end":
        parts = [("llm", rec.get("llm_calls")), ("tools", rec.get("tool_calls")), ("errors", rec.get("errors")),
                 ("violations", rec.get("violations")), ("abandoned", rec.get("abandoned"))]
    elif event == "tool_call":
        parts = [("args", ",".join((rec.get("args_shape") or {}).get("keys") or []) or None)]
    elif event == "llm_response":
        parts = [("in", rec.get("input_tokens")), ("out", rec.get("output_tokens")),
                 ("finish", rec.get("finish_reason")), ("code", rec.get("error_code"))]
    elif event == "state_change":
        parts = [("keys", ",".join(rec.get("keys") or []))]
    elif event == "final_response":
        parts = [("chars", rec.get("chars"))]
    elif event == "reply_selected":
        parts = [("agent", rec.get("selected_agent")), ("chars", rec.get("chars"))]
    elif event == "guardrail":
        parts = [("action", rec.get("action")), ("rule", rec.get("rule"))]
    elif event == "error":
        parts = [("where", rec.get("where")), ("error_type", rec.get("error_type"))]
    if rec.get("error_type") and event != "error":
        parts.append(("error_type", rec.get("error_type")))
    return " ".join(f"{k}={v}" for k, v in parts if v not in (None, ""))


def _header(tid: str, events: list) -> str:
    starts = [e for e in events if e.get("event") == "turn_start"]
    ends = [e for e in events if e.get("event") == "turn_end"]
    if tid == NO_TURN:
        return f"{NO_TURN}: {len(events)} event(s) outside any turn"
    agents = []
    for e in events:
        if e.get("event") == "agent_start" and e.get("agent") not in agents:
            agents.append(e.get("agent"))
    violations = max([sum(1 for e in events if e.get("event") == "invariant_violation")]
                     + [e.get("violations") or 0 for e in ends])
    session = next((e.get("session_id") for e in events if e.get("session_id")), None)
    if ends:
        duration = _ms(ends[-1].get("duration_ms"))
    else:  # a turn that never ended (crash, or the log was cut): measure what is there
        times = [t for t in map(_when, events) if t is not None]
        duration = f"{(max(times) - min(times)) * 1000:.1f}ms, no turn_end" if times else "no turn_end"
    note = "" if starts else " (no turn_start in the input)"
    return (f"turn {tid}  session={session}  duration={duration}  agents={len(agents)}"
            f"  llm={sum(1 for e in events if e.get('event') == 'llm_request')}"
            f"  tools={sum(1 for e in events if e.get('event') == 'tool_call')}  violations={violations}{note}")


def format_turns(turns: list) -> str:
    if not turns:
        return "no audit events found"
    blocks = []
    for tid, events in turns:
        first = next((t for t in map(_when, events) if t is not None), None)
        agent_w = max([len(str(e.get("agent") or "")) for e in events] + [5])
        subject_w = max([len(_subject(e)) for e in events] + [4])
        lines = [_header(tid, events)]
        for rec in events:
            at = _when(rec)
            offset = f"+{(at - first) * 1000:.1f}ms" if at is not None and first is not None else "?"
            event = str(rec.get("event"))
            mark = "!!" if event in ("invariant_violation", "error") else "  "
            duration = _ms(rec.get("duration_ms") if rec.get("duration_ms") is not None else rec.get("latency_ms"))
            lines.append(
                f" {mark}{offset:>10}  {event:<18} {str(rec.get('agent') or ''):<{agent_w}} {_subject(rec):<{subject_w}}"
                f"  {str(rec.get('status') or ''):<10}{duration:>10}  {_detail(rec)}".rstrip())
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def render(lines: Iterable[str], turn: Optional[str] = None) -> str:
    """Timeline text for the audit events in `lines` (JSON lines); `turn`: only the turn with this id (prefix)."""
    return format_turns(group_turns(parse(lines), turn))


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Print the audit events of each turn as a timeline.")
    ap.add_argument("files", nargs="*", help="JSON log files (default: stdin)")
    ap.add_argument("--turn", help="show only this turn id (a prefix is enough)")
    ap.add_argument("--fail-on-violation", action="store_true", help="exit 1 when a shown turn has an invariant_violation")
    args = ap.parse_args(argv)
    try:
        if args.files:
            lines = [line for f in args.files for line in Path(f).read_text(encoding="utf-8", errors="replace").splitlines()]
        else:
            lines = sys.stdin.read().splitlines()
    except OSError as exc:
        print(f"cannot read the log: {exc}", file=sys.stderr)
        return 2
    turns = group_turns(parse(lines), args.turn)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a console that cannot show a character must not stop the output
    print(format_turns(turns))
    if not turns:
        return 2
    violated = any(e.get("event") == "invariant_violation" for _, events in turns for e in events)
    return 1 if args.fail_on_violation and violated else 0


if __name__ == "__main__":
    sys.exit(main())
