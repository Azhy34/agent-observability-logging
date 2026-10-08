#!/usr/bin/env python3
"""
Quickstart: a toy travel concierge that writes the audit log. No API key, no network, no agent framework.

Two user turns. In the first one every step runs. In the second one the planner skips the budget check, as a real
LLM sometimes does even when the prompt says "always check the budget", and a rule over the log catches it.

Usage (needs: pip install -r references/requirements.txt):
  python examples/quickstart.py | python scripts/turn_timeline.py
  python examples/quickstart.py | python scripts/validate_log_line.py --require-trace
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "references"))

from opentelemetry import trace  # noqa: E402

from agent_events import AuditLog  # noqa: E402
from invariants import last_reply_from, max_llm_calls, required_tool_calls  # noqa: E402
from json_logging import setup_logging  # noqa: E402
from otel_setup import setup_tracing  # noqa: E402

setup_logging(service_name="travel-concierge", json_mode=True)  # JSON lines on stdout, as in production
setup_tracing("travel-concierge", profile="none")  # spans stay in the process, log lines get their trace ids
tracer = trace.get_tracer("quickstart")


def searched_hotels(events: list) -> bool:
    return any(e.get("tool") == "search_hotels" for e in events)


audit = AuditLog(rules=[
    last_reply_from("writer"),                                   # only the writer answers the user
    required_tool_calls("check_budget", when=searched_hotels),   # hotels were found: the budget must be checked
    max_llm_calls(6),                                            # runaway-loop guard
])


# Fake tools: a real agent calls APIs here. The audit log records only the shape of arguments and results.
def search_hotels(city: str, nights: int) -> list:
    time.sleep(0.03)
    return [{"id": "h1", "price_eur": 120}, {"id": "h2", "price_eur": 95}, {"id": "h3", "price_eur": 210}]


def check_budget(hotels: list, nights: int, budget_eur: int) -> list:
    time.sleep(0.01)
    return [h["id"] for h in hotels if h["price_eur"] * nights <= budget_eur]


def fake_llm(model: str, seconds: float, input_tokens: int, output_tokens: int) -> None:
    with audit.llm(model) as call:
        time.sleep(seconds)
        call.set_usage(input_tokens=input_tokens, output_tokens=output_tokens, finish_reason="STOP")


def handle(user_text: str, session_id: str, skip_budget_check: bool = False) -> str:
    with tracer.start_as_current_span("turn"), audit.turn(session_id=session_id, input_chars=len(user_text)):
        with audit.agent("planner"):
            fake_llm("fake-llm", 0.12, input_tokens=812, output_tokens=64)
            with audit.tool("search_hotels", args={"city": "Munich", "nights": 2}) as call:
                hotels = search_hotels("Munich", nights=2)
                call.set_result(hotels)
            if not skip_budget_check:  # the step an LLM planner sometimes skips
                with audit.tool("check_budget", args={"nights": 2, "budget_eur": 300}) as call:
                    call.set_result(check_budget(hotels, nights=2, budget_eur=300))
        with audit.agent("writer"):
            fake_llm("fake-llm", 0.2, input_tokens=1430, output_tokens=210)
            answer = "Two hotels fit your budget for 2 nights in Munich: ..."
            audit.final_response("writer", len(answer))
        audit.reply_selected("writer", len(answer))  # what the app really sends to the user
    return answer


handle("Hotel in Munich for 2 nights, up to 300 euro", session_id="s-1")
handle("Same for my friend, please be quick", session_id="s-2", skip_budget_check=True)

if sys.stdout.isatty():
    print("\nTip: pipe this output into the timeline: python examples/quickstart.py | python scripts/turn_timeline.py",
          file=sys.stderr)
