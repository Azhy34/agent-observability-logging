#!/usr/bin/env python3
"""
Self-test of the audit core (no network, no cloud, no agent framework). Exit 0 = PASS, 1 = FAIL.

Checks that events are complete and ordered, metadata-only by default, masked when content is enabled,
that invariants fire on bad turns and stay quiet on good ones, and that both log profiles carry the trace ids.

Usage: python scripts/check_audit.py      (needs opentelemetry-sdk for the trace-correlation checks)
"""
import io
import json
import logging
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "references"))

from agent_events import AuditLog  # noqa: E402
from invariants import last_reply_from, max_llm_calls, max_tool_calls, required_tool_calls, tool_order  # noqa: E402
import json_logging  # noqa: E402

GOOGLE_KEY = "AIzaSyD" + "Q" * 32
SECRET_ARG = "Pg-Canary-Pass-42"
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}{(' - ' + str(detail)) if detail else ''}")


def capture(profile="generic"):
    """Root handler writing JSON lines into a buffer; returns (buffer, parse)."""
    buf = io.StringIO()
    root = json_logging.setup_logging(service_name="audit-test", json_mode=True, profile=profile, register_env=False)
    root.handlers[0].stream = buf
    return buf, lambda: [json.loads(l) for l in buf.getvalue().splitlines() if l.strip()]


def good_turn(audit, *, reply_agent="writer", with_search=True):
    with audit.turn(session_id="s-1", input_chars=42):
        with audit.agent("planner"):
            with audit.llm("model-x", content="user asks about a trip") as call:
                call.set_usage(input_tokens=10, output_tokens=5, finish_reason="stop")
            if with_search:
                with audit.tool("search", args={"query": "alpha", "api_key": GOOGLE_KEY, "note": SECRET_ARG},
                                content=f"query alpha key={GOOGLE_KEY}") as call:
                    call.set_result([{"name": "x", "token": SECRET_ARG}])
        with audit.agent(reply_agent):
            audit.final_response(reply_agent, 120)


def main() -> int:
    os.environ.pop("AUDIT_CONTENT", None)

    # 1. completeness, order, summary -----------------------------------------------------------------
    buf, parse = capture()
    audit = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search"), tool_order("search", "write"),
                            max_llm_calls(5), max_tool_calls(5)])
    good_turn(audit)
    events = [e for e in parse() if e.get("logger") == "agent.audit"]
    kinds = [e["event"] for e in events]
    check("good turn: expected event sequence",
          kinds == ["turn_start", "agent_start", "llm_request", "llm_response", "tool_call", "tool_result", "agent_end",
                    "agent_start", "final_response", "agent_end", "turn_end"], kinds)
    check("seq is 1..n without gaps", [e["seq"] for e in events] == list(range(1, len(events) + 1)))
    check("one turn_id on every event", len({e["turn_id"] for e in events}) == 1)
    check("agent field is filled automatically inside agent()", events[4]["agent"] == "planner" and events[8]["agent"] == "writer")
    end = events[-1]
    check("turn_end summary", end["agents"] == ["planner", "writer"] and end["tool_calls"] == 1
          and end["llm_calls"] == 1 and end["violations"] == 0, {k: end.get(k) for k in ("agents", "tool_calls", "llm_calls", "violations")})
    check("tool_result has duration and status", events[5]["status"] == "ok" and events[5]["duration_ms"] >= 0)
    check("llm_response carries usage", events[3]["input_tokens"] == 10 and events[3]["finish_reason"] == "stop")

    # 2. privacy by default and masking when content is enabled ---------------------------------------
    text = buf.getvalue()
    check("metadata only by default: no argument values, no content",
          SECRET_ARG not in text and GOOGLE_KEY not in text and "user asks about a trip" not in text)
    check("argument shape is logged instead of values", events[4]["args_shape"]["keys"] == ["api_key", "note", "query"])
    buf2, parse2 = capture()
    os.environ["AUDIT_CONTENT"] = "redacted"
    try:
        good_turn(AuditLog())
    finally:
        os.environ.pop("AUDIT_CONTENT", None)
    text2 = buf2.getvalue()
    check("AUDIT_CONTENT=redacted includes content", "user asks about a trip" in text2)
    check("content is masked by the redaction choke point", GOOGLE_KEY not in text2 and SECRET_ARG not in text2)

    # 3. invariants fire on bad turns, stay quiet on good ones ----------------------------------------
    def violations_of(**kwargs):
        _, p = capture()
        a = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search"), tool_order("search", "write"),
                            max_llm_calls(5), max_tool_calls(5)])
        good_turn(a, **kwargs)
        return [e for e in p() if e.get("event") == "invariant_violation"]

    check("no violations on a good turn", violations_of() == [])
    wrong = violations_of(reply_agent="planner2")
    check("last_reply_from fires when the wrong agent answers", any("last_reply_from" in v["rule"] for v in wrong), [v["detail"] for v in wrong])
    skipped = violations_of(with_search=False)
    check("required_tool_calls fires when a step is skipped", any("required_tool_calls" in v["rule"] for v in skipped), [v["detail"] for v in skipped])
    check("violation event has severity ERROR", all(v["severity"] == "ERROR" for v in wrong + skipped))

    _, p = capture()
    a = AuditLog(rules=[lambda events: 1 / 0, max_llm_calls(0)])
    good_turn(a)
    broken = [e for e in p() if e.get("event") == "invariant_violation"]
    check("a rule that raises is reported, the turn still ends", len(broken) == 2 and p()[-1]["event"] == "turn_end", [v["detail"] for v in broken])

    _, p = capture()
    a = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search")])
    with a.turn(session_id="s-2"):
        a.guardrail("block", rule="input_firewall")
    check("a blocked turn is exempt from reply/tool rules",
          [e for e in p() if e.get("event") == "invariant_violation"] == [])

    # 4. errors, nesting, reserved names -----------------------------------------------------------------
    _, p = capture()
    a = AuditLog()
    try:
        with a.turn(session_id="s-3"):
            with a.tool("boom"):
                raise ValueError("secret " + GOOGLE_KEY)
    except ValueError:
        pass
    ev = p()
    result = next(e for e in ev if e.get("event") == "tool_result")
    check("tool error: status, error_type and propagation", result["status"] == "error" and result["error_type"] == "ValueError")
    check("exception text is not logged", GOOGLE_KEY not in json.dumps(ev))
    check("turn_end counts the error", ev[-1]["event"] == "turn_end" and ev[-1]["errors"] == 1)

    _, p = capture()
    a = AuditLog()
    outer = a.enter_turn("s-4")
    inner = a.enter_turn("s-4-nested")
    a.exit_turn()
    a.exit_turn()
    ev = [e for e in p() if e.get("logger") == "agent.audit"]
    check("nested run joins the outer turn", outer is True and inner is False
          and [e["event"] for e in ev] == ["turn_start", "turn_end"])
    _, p = capture()
    a.emit("custom", name="x", message="y")
    custom = next(e for e in p() if e.get("event") == "custom")
    check("fields named like LogRecord attributes are renamed, not crashing", custom.get("name_") == "x" and custom.get("message_") == "y", custom)

    # 4b. an ended turn must not be reused (a framework may run the end hook in a copy of the context) -----------
    import contextvars
    _, p = capture()
    a = AuditLog()
    a.enter_turn("s-5")
    contextvars.copy_context().run(a.exit_turn)          # the caller's context keeps the (now ended) TurnState
    check("a lingering ended turn is not joined: the next run starts a new turn", a.enter_turn("s-6") is True)
    a.exit_turn()
    a.exit_turn()                                          # idempotent: no second turn_end
    ev = [e for e in p() if e.get("logger") == "agent.audit"]
    check("exit_turn is idempotent and turns do not mix",
          [e["event"] for e in ev] == ["turn_start", "turn_end", "turn_start", "turn_end"]
          and ev[0]["turn_id"] != ev[2]["turn_id"], [e["event"] for e in ev])
    _, p = capture()
    a = AuditLog(rules=[last_reply_from("writer")])
    with a.turn(session_id="s-7"):
        a.error("run", RuntimeError("x"))
    check("last_reply_from stays quiet when the failure is already an error event",
          [e for e in p() if e.get("event") == "invariant_violation"] == [])

    # 5. both log profiles carry the trace ids ---------------------------------------------------------
    try:
        from opentelemetry import trace
        from opentelemetry.sdk.trace import TracerProvider
    except ImportError:
        print("SKIP trace-correlation checks (opentelemetry-sdk not installed)")
    else:
        trace.set_tracer_provider(TracerProvider())
        tracer = trace.get_tracer("check-audit")
        for profile in ("generic", "gcp"):
            buf3, p = capture(profile)
            if profile == "gcp":
                root_handler = logging.getLogger().handlers[0]
                root_handler.formatter.project_id = "demo-project"
            with tracer.start_as_current_span("turn-span") as span:
                tid = f"{span.get_span_context().trace_id:032x}"
                good_turn(AuditLog())
            ev = [e for e in p() if e.get("logger") == "agent.audit"]
            key = "trace_id" if profile == "generic" else "logging.googleapis.com/trace"
            want = tid if profile == "generic" else f"projects/demo-project/traces/{tid}"
            check(f"profile {profile}: every audit event carries the trace id", all(e.get(key) == want for e in ev), key)
            if profile == "gcp":
                check("profile gcp: no generic trace fields", all("trace_id" not in e for e in ev))
            else:
                check("profile generic: no Google-specific fields",
                      all(not any(k.startswith("logging.googleapis.com") for k in e) for e in ev))

    ok = all(results)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
