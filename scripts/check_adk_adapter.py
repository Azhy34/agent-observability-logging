#!/usr/bin/env python3
"""
Self-test of the Google ADK adapter (references/adk_audit_plugin.py). No network, no credentials, no model:
a scripted fake model drives a real ADK runner with a root agent, a function tool, and a sub-agent used as a tool
(AgentTool, which starts a nested run). Exit 0 = PASS, 1 = FAIL. Without google-adk installed: SKIP, exit 0.

The audit log is compared with sources that do not depend on the plugin: the OpenTelemetry spans that ADK itself
creates (invoke_agent / execute_tool) and the number of calls the fake model counted. Also checks: nested runs stay in
one turn, metadata-only by default and masked with AUDIT_CONTENT=redacted, invariants, failures (a tool, a tool inside
the nested run, an unknown tool, a model that raises or returns an error code), streaming, two runs at the same time,
ParallelAgent branches, a stream closed early, a plugin that fails inside, both import styles, both log profiles, the
timeline script, and that the plugin changes nothing about what the agent does.

Usage: python scripts/check_adk_adapter.py      (needs google-adk and opentelemetry-sdk)
The checks of failed runs need google-adk with on_run_error_callback (2.5.0 has it, 2.3.0 does not): SKIP otherwise.
"""
import asyncio
import importlib
import importlib.metadata
import importlib.util
import io
import json
import logging
import os
import sys
import warnings
from collections import Counter
from contextlib import aclosing
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "references"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

if importlib.util.find_spec("google.adk") is None:
    print("SKIP ADK adapter checks (google-adk not installed)")
    sys.exit(0)

warnings.filterwarnings("ignore", message=r"\[EXPERIMENTAL\]")  # ADK feature flags, not related to the adapter

from opentelemetry import trace  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402

# ADK emits its spans through the global provider: install ours before the first run
SPANS = InMemorySpanExporter()
_provider = TracerProvider()
_provider.add_span_processor(SimpleSpanProcessor(SPANS))
trace.set_tracer_provider(_provider)

from google.adk.agents import BaseAgent, LlmAgent, ParallelAgent  # noqa: E402
from google.adk.agents.run_config import RunConfig, StreamingMode  # noqa: E402
from google.adk.apps import App  # noqa: E402
from google.adk.events.event import Event  # noqa: E402
from google.adk.models.base_llm import BaseLlm  # noqa: E402
from google.adk.models.llm_response import LlmResponse  # noqa: E402
from google.adk.plugins.base_plugin import BasePlugin  # noqa: E402
from google.adk.runners import Runner  # noqa: E402
from google.adk.sessions import InMemorySessionService  # noqa: E402
from google.adk.tools.agent_tool import AgentTool  # noqa: E402
from google.adk.tools.tool_context import ToolContext  # noqa: E402
from google.genai import types  # noqa: E402

import agent_events  # noqa: E402
import json_logging  # noqa: E402
import turn_timeline  # noqa: E402
from adk_audit_plugin import AuditPlugin  # noqa: E402
from agent_events import AuditLog  # noqa: E402
from invariants import last_reply_from, required_tool_calls  # noqa: E402

APP, USER = "audit_test", "tester"
GOOGLE_KEY = "AIzaSyD" + "Q" * 32
CITY = "Canary-Place-7731"
CITY_ARG = f"{CITY} key={GOOGLE_KEY}"
USER_TEXT = f"Plan a Roman holiday for me, my key is {GOOGLE_KEY}"
ROOT_ANSWER = "root answer canary 4471"
HELPER_ANSWER = "helper answer canary 9928"
HELPER_REQUEST = "double the number three"
ADK_VERSION = importlib.metadata.version("google-adk")
RUN_ERRORS = hasattr(BasePlugin, "on_run_error_callback")  # google-adk 2.3.0 has no run/agent error callbacks, 2.5.0 has
results = []
LEDGER: list = []  # one entry per call of the fake model: the third, independent count of model calls


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name}{(' - ' + str(detail)) if detail else ''}")


def check_if_run_errors(name, ok, detail=""):
    """check() for what needs on_run_error_callback: without it ADK never tells the plugin that a run failed, so the
    turn of a failed run stays open until the next run starts (that case is checked everywhere)."""
    if RUN_ERRORS:
        check(name, ok, detail)
    else:
        print(f"SKIP {name} (google-adk {ADK_VERSION} has no on_run_error_callback)")


# ---- the system under test -------------------------------------------------------------------------------------
def say(text):
    return ("say", text)


def call(name, **args):
    return ("call", name, args)


def calls(*several):
    """Several function calls in one model response (parallel tool calls): each item is call(...)."""
    return ("calls", [(c[1], c[2]) for c in several])


# what each agent answers, by what it has just seen: the user message or the response of a tool
SCRIPT_HELPER = {"user": call("compute", x=3), "compute": say(HELPER_ANSWER)}
SCRIPT_ROOT = {"user": call("lookup", city=CITY_ARG), "lookup": call("helper", request=HELPER_REQUEST),
        "helper": say(ROOT_ANSWER)}
SCRIPT_ROOT_PARALLEL = {"user": calls(call("lookup", city=CITY_ARG), call("helper", request=HELPER_REQUEST)),
                        "helper": say(ROOT_ANSWER)}
SCRIPT_ROOT_SKIPS_LOOKUP = {"user": call("helper", request=HELPER_REQUEST), "helper": say(ROOT_ANSWER)}


class ScriptedModel(BaseLlm):
    """Fake model: no network. Answers from `script`, reports usage and counts its own calls in LEDGER."""
    model: str = "fake"
    agent_name: str
    script: dict
    delay: float = 0.0

    async def generate_content_async(self, llm_request, stream=False):
        seen = "user"
        for part in llm_request.contents[-1].parts or []:
            if part.function_response:
                seen = part.function_response.name
        step = self.script[seen]
        entry = {"agent": self.agent_name, "in": 100 + len(LEDGER), "out": 10 + len(LEDGER),
                 "task": id(asyncio.current_task())}
        LEDGER.append(entry)
        if self.delay:
            await asyncio.sleep(self.delay)  # lets two runs interleave
        if step[0] == "raise":
            raise RuntimeError(f"model is down {GOOGLE_KEY}")
        if step[0] == "error":  # a response that carries an error code instead of content
            yield LlmResponse(error_code=step[1], error_message=f"refused {GOOGLE_KEY}")
            return
        if step[0] == "calls":
            parts = [types.Part.from_function_call(name=n, args=a) for n, a in step[1]]
            yield LlmResponse(
                content=types.Content(role="model", parts=parts), finish_reason=types.FinishReason.STOP,
                usage_metadata=types.GenerateContentResponseUsageMetadata(
                    prompt_token_count=entry["in"], candidates_token_count=entry["out"]))
            return
        if step[0] == "call":
            part = types.Part.from_function_call(name=step[1], args=step[2])
        else:
            part = types.Part(text=step[1])
            if stream:  # SSE: partial chunks first, then the complete response
                yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=step[1][:5])]), partial=True)
        yield LlmResponse(
            content=types.Content(role="model", parts=[part]), finish_reason=types.FinishReason.STOP,
            usage_metadata=types.GenerateContentResponseUsageMetadata(
                prompt_token_count=entry["in"], candidates_token_count=entry["out"]))


def make_tools(fail=None):
    def lookup(city: str, tool_context: ToolContext) -> dict:
        """Looks a city up and remembers it."""
        if fail == "lookup":
            raise ValueError(f"lookup failed for {city}")
        tool_context.state["last_city"] = city
        return {"city": city, "population": 2800000}

    def compute(x: int) -> dict:
        """Doubles a number."""
        if fail == "compute":
            raise ValueError("compute failed")
        return {"y": x * 2}

    return lookup, compute


def build_root(script=SCRIPT_ROOT, *, skip_summarization=False, fail=None, delay=0.0):
    lookup, compute = make_tools(fail)
    helper = LlmAgent(name="helper", model=ScriptedModel(agent_name="helper", script=SCRIPT_HELPER, delay=delay),
                      description="Doubles a number.", instruction="You are helper.", tools=[compute])
    return LlmAgent(name="root", model=ScriptedModel(agent_name="root", script=script, delay=delay),
                    instruction="You are root.",
                    tools=[lookup, AgentTool(agent=helper, skip_summarization=skip_summarization)])


def build_transfer():
    """The root hands the conversation over to `helper` (transfer_to_agent), which then writes the answer."""
    helper = LlmAgent(name="helper", model=ScriptedModel(
        agent_name="helper", script={"user": say(HELPER_ANSWER), "transfer_to_agent": say(HELPER_ANSWER)}),
        description="Answers questions.", instruction="You are helper.")
    return LlmAgent(name="root", model=ScriptedModel(
        agent_name="root", script={"user": call("transfer_to_agent", agent_name="helper")}),
        instruction="You are root.", sub_agents=[helper])


class TwoEvents(BaseAgent):
    """A root agent that is not an LlmAgent (the classic runtime): yields two events, no model."""

    async def _run_async_impl(self, ctx):
        for i in range(2):
            yield Event(invocation_id=ctx.invocation_id, author=self.name,
                        content=types.Content(role="model", parts=[types.Part(text=f"part {i}")]))


def build_parallel(delay=0.01):
    lookup, _ = make_tools()
    a = LlmAgent(name="branch_a", model=ScriptedModel(agent_name="branch_a", script={"user": say("a done")}, delay=delay),
                 instruction="You are a.")
    b = LlmAgent(name="branch_b", model=ScriptedModel(agent_name="branch_b", delay=delay, script={
        "user": call("lookup", city=CITY), "lookup": say("b done")}), instruction="You are b.", tools=[lookup])
    return ParallelAgent(name="fanout", sub_agents=[a, b])


# ---- running a scenario ------------------------------------------------------------------------------------------
def capture(profile="generic"):
    """Root handler writing JSON lines into a buffer; returns the buffer."""
    buf = io.StringIO()
    root = json_logging.setup_logging(service_name="adk-adapter-test", json_mode=True, profile=profile, register_env=False)
    root.handlers[0].stream = buf
    if profile == "gcp":
        root.handlers[0].formatter.project_id = "demo-project"
    return buf


class Run:
    """What one scenario left behind."""

    def __init__(self, buf, errors, replies):
        self.log = buf.getvalue()
        self.lines = [line for line in self.log.splitlines() if line.strip()]
        self.records = [json.loads(line) for line in self.lines]
        self.events = [r for r in self.records if r.get("logger") == "agent.audit"]
        self.audit_text = "\n".join(line for line, r in zip(self.lines, self.records) if r.get("logger") == "agent.audit")
        self.errors = errors
        self.replies = replies  # [(author, text)] of the final responses the caller of the runner received
        self.spans = list(SPANS.get_finished_spans())
        self.model_calls = list(LEDGER)

    def of(self, *kinds):
        return [e for e in self.events if e["event"] in kinds]

    def first(self, kind, **match):
        """The first event of this kind (with these field values); {} when there is none, so a missing event is a FAIL."""
        return next((e for e in self.events if e["event"] == kind and all(e.get(k) == v for k, v in match.items())), {})

    @property
    def last(self):
        return self.events[-1] if self.events else {}

    def turns(self):
        return list(dict.fromkeys(e["turn_id"] for e in self.events if "turn_id" in e))  # in order of appearance

    def by_turn(self, turn_id):
        return [e for e in self.events if e.get("turn_id") == turn_id]


def run(root, plugin=None, *, sessions=("s1",), texts=None, profile="generic", content=False, run_config=None,
        sequential=False, abandon_first=False, select_reply=False):
    """Run `root` once per session through a real Runner, at the same time (sequential=True: one after the other in
    this task). plugin=False: no plugin at all. abandon_first: close the event stream of the first run after one event.
    select_reply: the caller reports the final text it picked with audit.reply_selected, inside the loop over the events."""
    LEDGER.clear()
    SPANS.clear()
    buf = capture(profile)
    if content:
        os.environ["AUDIT_CONTENT"] = "redacted"
    try:
        async def go():
            service = InMemorySessionService()
            plugins = [] if plugin is False else [plugin or AuditPlugin()]
            audit = plugins[0].audit if plugins else None
            runner = Runner(app=App(name=APP, root_agent=root, plugins=plugins), session_service=service)
            replies = []

            async def one(session_id, text, abandon):
                await service.create_session(app_name=APP, user_id=USER, session_id=session_id)
                message = types.Content(role="user", parts=[types.Part(text=text)])
                async with aclosing(runner.run_async(user_id=USER, session_id=session_id, new_message=message,
                                                     run_config=run_config)) as stream:
                    async for event in stream:
                        if event.is_final_response() and event.content and event.content.parts:
                            said = "".join(p.text or "" for p in event.content.parts if not p.thought)
                            if said:
                                replies.append((event.author, said))
                                if select_reply and audit:
                                    audit.reply_selected(event.author, chars=len(said))
                        if abandon:
                            break

            texts_ = texts or [USER_TEXT] * len(sessions)
            jobs = [(s_, t_, abandon_first and i == 0) for i, (s_, t_) in enumerate(zip(sessions, texts_))]
            if sequential:
                outcome = []
                for job in jobs:
                    try:
                        outcome.append(await one(*job))
                    except Exception as exc:  # noqa: BLE001
                        outcome.append(exc)
            else:
                outcome = await asyncio.gather(*(one(*job) for job in jobs), return_exceptions=True)
            await runner.close()
            return [o for o in outcome if isinstance(o, BaseException)], replies

        errors, replies = asyncio.run(go())
    finally:
        os.environ.pop("AUDIT_CONTENT", None)
    return Run(buf, errors, replies)


def signature(events):
    return [(e["event"], e.get("agent"), e.get("tool")) for e in events]


def unmatched(events, start, end, key):
    """Starts without an end and ends without a start (matched in order, by key)."""
    waiting, problems = Counter(), []
    for e in events:
        if e["event"] == start:
            waiting[key(e)] += 1
        elif e["event"] == end:
            if waiting[key(e)] <= 0:
                problems.append(("end without start", key(e)))
            else:
                waiting[key(e)] -= 1
    return problems + [("start without end", k) for k, n in waiting.items() if n > 0]


def one_start_one_end(run_, turn_id):
    events = run_.by_turn(turn_id)
    return sum(e["event"] == "turn_start" for e in events) == 1 and sum(e["event"] == "turn_end" for e in events) == 1


def paired(events):
    return (unmatched(events, "agent_start", "agent_end", lambda e: e.get("agent"))
            + unmatched(events, "llm_request", "llm_response", lambda e: (e.get("agent"), e.get("model")))
            + unmatched(events, "tool_call", "tool_result", lambda e: (e.get("agent"), e.get("tool"))))


def span_names(spans, prefix):
    """Names after the prefix of the ADK spans `<prefix> <name>`; the aggregate '(merged)' span is not a tool call."""
    return sorted(s.name[len(prefix) + 1:] for s in spans if s.name.startswith(prefix + " ") and "(merged" not in s.name)


MAIN_FLOW = [
    ("turn_start", None, None),
    ("agent_start", "root", None),
    ("llm_request", "root", None), ("llm_response", "root", None),
    ("tool_call", "root", "lookup"), ("tool_result", "root", "lookup"),
    ("state_change", None, None),  # the tool wrote `last_city`: only the key is logged
    ("llm_request", "root", None), ("llm_response", "root", None),
    ("tool_call", "root", "helper"),
    ("agent_start", "helper", None),  # the nested run: same turn, no second turn_start
    ("llm_request", "helper", None), ("llm_response", "helper", None),
    ("tool_call", "helper", "compute"), ("tool_result", "helper", "compute"),
    ("llm_request", "helper", None), ("llm_response", "helper", None),
    ("final_response", "helper", None),
    ("agent_end", "helper", None),
    ("tool_result", "root", "helper"),
    ("llm_request", "root", None), ("llm_response", "root", None),
    ("final_response", "root", None),
    ("agent_end", "root", None),
    ("turn_end", None, None),
]
RULES = [last_reply_from("root"), required_tool_calls("lookup", "helper", "compute")]


def main() -> int:
    os.environ.pop("AUDIT_CONTENT", None)

    # 1. the main flow: completeness against sources that do not depend on the plugin ---------------------------------
    main_run = run(build_root(), AuditPlugin(rules=RULES))
    ev = main_run.events
    check("the run itself succeeds", main_run.errors == [] and (("root", ROOT_ANSWER) in main_run.replies), main_run.errors)
    check("exactly one turn_start and one turn_end (the nested run joins the turn)",
          len(main_run.of("turn_start")) == 1 and len(main_run.of("turn_end")) == 1 and main_run.last.get("event") == "turn_end",
          Counter(e["event"] for e in ev if e["event"].startswith("turn")))
    check("one turn_id on every event, seq strictly increasing from 1",
          len(main_run.turns()) == 1 and all("turn_id" in e for e in ev)
          and [e["seq"] for e in ev] == list(range(1, len(ev) + 1)))
    check("event order follows the flow, the nested agent sits inside the tool call that started it",
          signature(ev) == MAIN_FLOW,
          "" if signature(ev) == MAIN_FLOW else ([s for s in signature(ev) if s not in MAIN_FLOW] or "same events, other order"))
    tools_logged = sorted(e["tool"] for e in main_run.of("tool_call"))
    check("tool_call events == ADK execute_tool spans (lookup, helper = the AgentTool call, compute)",
          tools_logged == span_names(main_run.spans, "execute_tool") == ["compute", "helper", "lookup"],
          f"{tools_logged} vs spans {span_names(main_run.spans, 'execute_tool')}")
    agents_logged = sorted(e["agent"] for e in main_run.of("agent_start"))
    check("agent_start events == ADK invoke_agent spans",
          agents_logged == span_names(main_run.spans, "invoke_agent") == ["helper", "root"],
          f"{agents_logged} vs spans {span_names(main_run.spans, 'invoke_agent')}")
    gen_spans = sum(1 for s in main_run.spans if s.name.startswith("generate_content"))
    check("llm_request events == calls counted by the fake model (== ADK generate_content spans)",
          len(main_run.of("llm_request")) == len(main_run.model_calls) == gen_spans == 5,
          f"log {len(main_run.of('llm_request'))}, fake {len(main_run.model_calls)}, spans {gen_spans}")
    check("every start has its end: agent, llm, tool", paired(ev) == [], paired(ev))
    check("tool_result / llm_response / agent_end carry duration or latency",
          all(isinstance(e.get("duration_ms"), (int, float)) and e["duration_ms"] >= 0
              for e in main_run.of("tool_result", "agent_end"))
          and all(isinstance(e.get("latency_ms"), (int, float)) and e["latency_ms"] >= 0
                  for e in main_run.of("llm_response")))
    usage_logged = Counter((e["input_tokens"], e["output_tokens"]) for e in main_run.of("llm_response"))
    usage_fake = Counter((c["in"], c["out"]) for c in main_run.model_calls)
    check("llm_response carries the token counts the fake model reported", usage_logged == usage_fake, dict(usage_logged))
    check("llm_response carries finish_reason and status ok",
          all(e.get("finish_reason") == "STOP" and e.get("status") == "ok" for e in main_run.of("llm_response")))
    check("tool_result status ok and result_shape",
          all(e["status"] == "ok" and "type" in e["result_shape"] for e in main_run.of("tool_result")))
    start = main_run.first("turn_start")
    check("turn_start has session, invocation, app and input_chars (not the text)",
          start.get("session_id") == "s1" and start.get("app") == APP and start.get("input_chars") == len(USER_TEXT)
          and start.get("invocation_id"),
          {k: start.get(k) for k in ("session_id", "app", "input_chars")})
    check("final_response chars; state_change has the key names only",
          [(e["agent"], e["chars"]) for e in main_run.of("final_response")] ==
          [("helper", len(HELPER_ANSWER)), ("root", len(ROOT_ANSWER))]
          and [e["keys"] for e in main_run.of("state_change")] == [["last_city"]],
          [e.get("keys") for e in main_run.of("state_change")])
    end = main_run.first("turn_end")
    check("turn_end summary",
          end.get("agents") == ["root", "helper"] and end.get("llm_calls") == 5 and end.get("tool_calls") == 3
          and end.get("errors") == 0 and end.get("violations") == 0,
          {k: end.get(k) for k in ("agents", "llm_calls", "tool_calls", "violations")})
    trace_ids = {e.get("trace_id") for e in ev}
    span_trace_ids = {f"{s.context.trace_id:032x}" for s in main_run.spans}
    check("audit events carry the trace id of the ADK spans", len(trace_ids) == 1 and trace_ids == span_trace_ids, trace_ids)

    # 2. metadata only by default, masked when content is on -------------------------------------------------------------
    audit_text = "\n".join(main_run.lines[i] for i, r in enumerate(main_run.records) if r.get("logger") == "agent.audit")
    leaked = [s for s in ("Roman holiday", CITY, GOOGLE_KEY, ROOT_ANSWER, HELPER_ANSWER, HELPER_REQUEST) if s in audit_text]
    check("metadata only by default: no user text, argument values or answers in the audit log",
          not leaked and not any("content" in e for e in ev), leaked)
    lookup_call = main_run.first("tool_call", tool="lookup")
    helper_call = main_run.first("tool_call", tool="helper")
    check("args_shape is logged instead of the values",
          lookup_call.get("args_shape", {}).get("keys") == ["city"]
          and helper_call.get("args_shape", {}).get("keys") == ["request"],
          lookup_call.get("args_shape"))
    shown = run(build_root(), AuditPlugin(), content=True)
    shown_events = shown.events
    check("AUDIT_CONTENT=redacted adds the texts: user message, tool arguments, model answers",
          "Roman holiday" in shown.first("turn_start").get("content", "")
          and CITY in shown.first("tool_call", tool="lookup").get("content", "")
          and any(ROOT_ANSWER in e.get("content", "") for e in shown_events if e["event"] == "llm_response")
          and any(HELPER_REQUEST in e.get("content", "") for e in shown_events if e["event"] == "llm_request"))
    check("the Google API key in the message and in the tool arguments is masked, everywhere in the log",
          GOOGLE_KEY not in shown.log and "[REDACTED_GOOGLE_API_KEY]" in shown.first("turn_start").get("content", "")
          and "[REDACTED_GOOGLE_API_KEY]" in shown.first("tool_call", tool="lookup").get("content", ""))

    # 3. invariants ---------------------------------------------------------------------------------------------------------
    check("good flow: no invariant_violation", not main_run.of("invariant_violation"))
    wrong = run(build_transfer(), AuditPlugin(rules=RULES))
    found = wrong.of("invariant_violation")
    check("last_reply_from fires when the sub-agent, not the root, writes the last final response",
          [(e["agent"], e["chars"]) for e in wrong.of("final_response")] == [("helper", len(HELPER_ANSWER))]
          and any("last_reply_from(root)" in v["rule"] and "helper" in v["detail"] for v in found),
          [(v["rule"], v["detail"]) for v in found])
    check("the violations are written before turn_end and counted in it",
          [e["event"] for e in wrong.events[-2:]] == ["invariant_violation", "turn_end"]
          and wrong.last.get("violations") == len(found) and all(v["severity"] == "ERROR" for v in found))
    check("after transfer_to_agent every start still has its end", paired(wrong.events) == [],
          [e["status"] for e in wrong.of("agent_end")])
    skipped = run(build_root(SCRIPT_ROOT_SKIPS_LOOKUP), AuditPlugin(rules=[required_tool_calls("lookup")]))
    found = skipped.of("invariant_violation")
    check("required_tool_calls fires when the model skips a step",
          len(found) == 1 and "required_tool_calls(lookup)" in found[0]["rule"] and "lookup" in found[0]["detail"],
          [(v["rule"], v["detail"]) for v in found])

    # 4. errors: a failing tool, and a failing tool inside the nested run -----------------------------------------------
    failed = run(build_root(fail="lookup"), AuditPlugin(rules=RULES))
    fe = failed.events
    result = failed.first("tool_result", tool="lookup")
    check("a tool exception: ADK re-raises it to the caller of the runner",
          len(failed.errors) == 1 and isinstance(failed.errors[0], ValueError), [type(x).__name__ for x in failed.errors])
    check("tool_result has status=error and error_type",
          result.get("status") == "error" and result.get("error_type") == "ValueError",
          {k: result.get(k) for k in ("tool", "status", "error_type")})
    check_if_run_errors("the failure reaches agent_end and an error event (run)",
          any(e["agent"] == "root" and e["status"] == "error" and e["error_type"] == "ValueError" for e in failed.of("agent_end"))
          and [(e["where"], e["error_type"]) for e in failed.of("error")] == [("run", "ValueError")],
          [(e["where"], e["error_type"]) for e in failed.of("error")])
    check_if_run_errors("turn_end is still written, once, last, with the error counted",
          len(failed.of("turn_end")) == 1 and failed.last.get("event") == "turn_end" and failed.last.get("errors") == 1,
          {k: failed.last.get(k) for k in ("errors", "violations")})
    check_if_run_errors("after a failed run every start still has its end", paired(fe) == [], paired(fe))
    check("the exception text (it contained the key) is not in the audit log",
          GOOGLE_KEY not in failed.audit_text and "lookup failed" not in failed.audit_text)
    nested = run(build_root(fail="compute"), AuditPlugin())
    ne = nested.events
    check_if_run_errors("a failure inside the nested run: one turn_start, one turn_end, nested_run + run errors",
          len(nested.of("turn_start")) == 1 and len(nested.of("turn_end")) == 1 and nested.last.get("event") == "turn_end"
          and [e["where"] for e in nested.of("error")] == ["nested_run", "run"], [e["where"] for e in nested.of("error")])
    check_if_run_errors("the failing call is closed at every level: compute, helper (the AgentTool call), both agents",
          paired(ne) == [] and {(e["tool"], e["status"]) for e in nested.of("tool_result")}
          == {("lookup", "ok"), ("compute", "error"), ("helper", "error")}
          and {(e["agent"], e["status"]) for e in nested.of("agent_end")} == {("helper", "error"), ("root", "error")},
          {(e["tool"], e["status"]) for e in nested.of("tool_result")})
    after_error = run(build_root(), AuditPlugin(rules=RULES))
    check("the next run after a failed one is a new, clean turn",
          len(after_error.turns()) == 1 and signature(after_error.events) == MAIN_FLOW)

    # 4b. other failures: an unknown tool, a model that raises, a model that answers with an error code ------------------
    ghost = run(build_root({"user": call("ghost", x=1)}), AuditPlugin())
    ghost_calls = [(e["event"], e.get("status")) for e in ghost.events if e.get("tool") == "ghost"]
    check_if_run_errors("an unknown tool (ADK reports it with no before_tool): call and error result are both logged",
          len(ghost.errors) == 1 and ghost_calls == [("tool_call", None), ("tool_result", "error")] and paired(ghost.events) == []
          and ghost.last.get("event") == "turn_end", ghost_calls)
    down = run(build_root({"user": ("raise",)}), AuditPlugin())
    response = down.of("llm_response")
    check_if_run_errors("a model exception: llm_response status=error + error_type, the turn ends, no exception text in the log",
          len(down.errors) == 1 and len(response) == 1 and response[0]["status"] == "error"
          and response[0]["error_type"] == "RuntimeError" and paired(down.events) == [] and down.last.get("event") == "turn_end"
          and "model is down" not in down.audit_text and GOOGLE_KEY not in down.audit_text,
          [type(x).__name__ for x in down.errors])
    refused = run(build_root({"user": ("error", "SAFETY")}), AuditPlugin())
    response = refused.of("llm_response")
    check("a response with an error code: llm_response status=error + error_code, the message is not logged",
          len(response) == 1 and response[0]["status"] == "error" and response[0].get("error_code") == "SAFETY"
          and "refused" not in refused.audit_text and refused.last.get("event") == "turn_end",
          {k: response[0].get(k) for k in ("status", "error_code")})
    streamed = run(build_root(), AuditPlugin(rules=RULES), run_config=RunConfig(streaming_mode=StreamingMode.SSE))
    check("streaming (SSE): partial chunks are not logged as model calls, one request/response per call",
          streamed.errors == [] and signature(streamed.events) == MAIN_FLOW and len(streamed.model_calls) == 5
          and streamed.replies[-1] == ("root", ROOT_ANSWER), len(streamed.of("llm_response")))
    gone = run(TwoEvents(name="echo"), AuditPlugin(), sessions=("s1", "s2"), sequential=True, abandon_first=True)
    first, second = (gone.turns() + [None, None])[:2]
    ends = {e["turn_id"]: e for e in gone.of("turn_end")}
    check("a stream closed early (classic runtime): its turn is ended when the next run starts, which gets its own turn",
          gone.errors == [] and len(gone.turns()) == 2 and paired(gone.events) == []
          and all(one_start_one_end(gone, t) for t in gone.turns()), Counter(e["event"] for e in gone.events))
    # google-adk 2.5.0 never calls after_run for a stream closed early on the classic runtime: the plugin ends that turn at the
    # next run and marks it abandoned=true. google-adk 2.11.0 calls after_run itself: the turn ends normally, no mark.
    check("the early-closed turn is ended (marked abandoned where ADK never calls after_run) and its open agent is closed as "
          "incomplete; the next turn is normal",
          first in ends and ends[first].get("abandoned") in (True, None) and "abandoned" not in ends.get(second, {"abandoned": 1})
          and any(e["agent"] == "echo" and e["status"] == "incomplete" for e in gone.by_turn(first) if e["event"] == "agent_end")
          and [e["seq"] for e in gone.by_turn(second)] == list(range(1, len(gone.by_turn(second)) + 1)))

    picked = run(build_root(), AuditPlugin(), select_reply=True)
    selected = picked.of("reply_selected")
    check("reply_selected written by the app inside the event loop belongs to the open turn, before turn_end",
          len(selected) == 1 and selected[0]["turn_id"] == picked.turns()[0] and selected[0]["selected_agent"] == "root"
          and selected[0]["chars"] == len(ROOT_ANSWER) and picked.last.get("event") == "turn_end", selected)

    # 5. two runs at the same time -----------------------------------------------------------------------------------------
    both = run(build_root(delay=0.01), AuditPlugin(rules=RULES), sessions=("s-one", "s-two"),
               texts=["first " + USER_TEXT, "second " + USER_TEXT])
    turns = both.turns()
    check("two concurrent runs: two distinct turn_ids, one turn_start and one turn_end each",
          both.errors == [] and len(turns) == 2 and all(one_start_one_end(both, t) for t in turns))
    check("each turn has the complete event sequence of one run, own seq 1..n, own session",
          all(signature(both.by_turn(t)) == MAIN_FLOW
              and [e["seq"] for e in both.by_turn(t)] == list(range(1, len(MAIN_FLOW) + 1)) for t in turns)
          and sorted(both.by_turn(t)[0]["session_id"] for t in turns if both.by_turn(t)) == ["s-one", "s-two"]
          and all(len({e["session_id"] for e in both.by_turn(t)}) == 1 for t in turns))
    order = [e["turn_id"] for e in both.events]
    switches = sum(1 for a, b in zip(order, order[1:]) if a != b)
    check("the test really interleaved the two runs in the log", switches >= 4, f"{switches} switches between turns")
    check("per-turn totals: 2 x (5 model calls, 3 tool calls), no violations",
          len(both.of("llm_request")) == len(both.model_calls) == 10 and len(both.of("tool_call")) == 6
          and not both.of("invariant_violation"))

    # 6. ParallelAgent: branches run in their own tasks ---------------------------------------------------------------------
    par = run(build_parallel(), AuditPlugin())
    pe = par.events
    names = {e["agent"] for e in par.of("agent_start")}
    check("ParallelAgent: all three agents start and end under one turn_id",
          par.errors == [] and len(par.turns()) == 1 and names == {"fanout", "branch_a", "branch_b"}
          and {e["agent"] for e in par.of("agent_end")} == names and paired(pe) == [] and len(par.of("turn_end")) == 1)
    check("ParallelAgent: events of a branch carry that branch as agent",
          [(e["agent"], e["tool"]) for e in par.of("tool_call")] == [("branch_b", "lookup")]
          and {e["agent"] for e in par.of("llm_request")} == {"branch_a", "branch_b"})
    check("the branches ran in separate tasks (the turn is visible through the copied context)",
          len({c["task"] for c in par.model_calls}) == 2, len({c["task"] for c in par.model_calls}))
    check("ParallelAgent events == ADK spans", span_names(par.spans, "invoke_agent") == sorted(names)
          and span_names(par.spans, "execute_tool") == ["lookup"])

    # 6b. parallel tool calls in one model response: ADK adds an aggregate "(merged tools)" span ----------------------------
    pc = run(build_root(script=SCRIPT_ROOT_PARALLEL), AuditPlugin(rules=RULES))
    merged = [s for s in pc.spans if s.name.startswith("execute_tool") and "(merged" in s.name]
    pc_tools = sorted(e["tool"] for e in pc.of("tool_call"))
    check("parallel tool calls: every call is logged exactly once (lookup, helper, compute)",
          pc.errors == [] and pc_tools == ["compute", "helper", "lookup"] and paired(pc.events) == [], pc_tools)
    check("parallel tool calls: tool_call events == ADK execute_tool spans, not counting the aggregate '(merged tools)' span",
          pc_tools == span_names(pc.spans, "execute_tool"), f"{pc_tools} vs {span_names(pc.spans, 'execute_tool')}")
    check("parallel tool calls: ADK really adds one aggregate span (it is not a tool call, so it is excluded above)",
          len(merged) == 1, [s.name for s in merged])
    check("parallel tool calls: one turn, both calls overlap in time",
          len(pc.turns()) == 1 and len(pc.of("turn_end")) == 1
          and [e["tool"] for e in pc.events if e["event"] == "tool_call"][:2] == ["lookup", "helper"])

    # 7. the plugin must not change anything, and must survive its own failures ---------------------------------------------
    bare = run(build_root(), plugin=False)
    check("the agent behaves the same with and without the plugin (replies, model calls)",
          bare.replies == main_run.replies and len(bare.model_calls) == len(main_run.model_calls) and not bare.events,
          bare.replies)

    class BrokenAudit(AuditLog):
        def emit(self, event, **fields):
            raise RuntimeError("audit sink is down")

    broken = run(build_root(), AuditPlugin(audit=BrokenAudit()))
    warned = [r["message"] for r in broken.records if r.get("logger") == "adk_audit_plugin" and r["severity"] == "WARNING"]
    hooks = [m.split(": ")[1].split(" failed")[0] for m in warned]
    check("a failing audit sink never breaks the run", broken.errors == [] and broken.replies == main_run.replies, broken.errors)
    check("one warning per hook type, not one per call",
          warned and len(hooks) == len(set(hooks)) and "before_tool" in hooks, hooks)

    shared = AuditLog(rules=[])
    plugin = AuditPlugin(audit=shared)
    check("`audit` is shared as given; rules and audit cannot be mixed",
          plugin.audit is shared and _raises(lambda: AuditPlugin(rules=RULES, audit=shared), ValueError))
    check("a hook given a context it cannot read returns None instead of raising",
          asyncio.run(_returns_none(plugin, "before_run_callback")) and asyncio.run(_returns_none(plugin, "after_run_callback")))

    # 8. package import style ---------------------------------------------------------------------------------------------------
    sys.path.insert(0, str(REPO))
    try:
        packaged = importlib.import_module("references.adk_audit_plugin")
        pkg_run = run(build_root(), packaged.AuditPlugin(rules=RULES))
        check("imported as a package (references.adk_audit_plugin): same events", signature(pkg_run.events) == MAIN_FLOW)
    except ImportError as exc:
        check("imported as a package (references.adk_audit_plugin): same events", False, exc)
    finally:
        sys.path.remove(str(REPO))

    # 9. both log profiles, and the timeline script ---------------------------------------------------------------------------
    gcp = run(build_root(), AuditPlugin(rules=RULES), profile="gcp")
    check("profile gcp: same events, trace field of the gcp profile",
          signature(gcp.events) == MAIN_FLOW and all("logging.googleapis.com/trace" in e for e in gcp.events)
          and all("trace_id" not in e for e in gcp.events))
    check("turn_timeline knows every event type of the core", turn_timeline.EVENT_TYPES == agent_events.EVENT_TYPES)
    text = turn_timeline.render(main_run.lines)
    turn_id = (main_run.turns() or [""])[0]
    check("timeline: one block, header with the turn id and counts, the tool names in the lines",
          text.count("turn ") == 1 and turn_id in text and all(t in text for t in ("lookup", "helper", "compute"))
          and "agents=2  llm=5  tools=3  violations=0" in text, text.splitlines()[:1])
    check("timeline: one line per event, in seq order, offsets from the first event",
          len(text.splitlines()) == len(MAIN_FLOW) + 1 and text.splitlines()[1].split()[0] == "+0.0ms"
          and [l.split()[1] for l in text.splitlines()[1:]] == [s[0] for s in MAIN_FLOW], text.count("\n") + 1)
    check("timeline: the gcp profile renders the same events",
          [l.split()[1] for l in turn_timeline.render(gcp.lines).splitlines()[1:]]
          == [l.split()[1] for l in text.splitlines()[1:]])
    bad_text = turn_timeline.render(wrong.lines)
    check("timeline: a violation shows the rule and the detail",
          "last_reply_from(root): last final response came from 'helper', expected 'root'" in bad_text
          and f"violations={len(wrong.of('invariant_violation'))}" in bad_text, [l for l in bad_text.splitlines() if "!!" in l])
    check("timeline: concurrent turns are separate blocks, --turn picks one (by prefix)",
          turn_timeline.render(both.lines).count("\nturn ") + 1 == 2
          and turn_timeline.render(both.lines, turn=turns[0][:6]).count("turn ") == 1
          and turns[1] not in turn_timeline.render(both.lines, turn=turns[0][:6]))
    check("timeline: lines that are not audit events are ignored",
          turn_timeline.render(["not json", '{"severity": "INFO", "message": "x"}', "{broken"] + main_run.lines) == text)
    check("timeline CLI: exit code follows --fail-on-violation",
          _cli(main_run.lines, ["--fail-on-violation"]) == 0 and _cli(wrong.lines, ["--fail-on-violation"]) == 1
          and _cli(wrong.lines, []) == 0 and _cli(["nothing here"], []) == 2)

    ok = all(results)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def _raises(fn, exc_type) -> bool:
    try:
        fn()
    except exc_type:
        return True
    return False


async def _returns_none(plugin, hook) -> bool:
    """Call a run hook with a context that lacks everything: it must swallow the error and return None."""
    return await getattr(plugin, hook)(invocation_context=object()) is None


def _cli(lines, argv) -> int:
    """Run turn_timeline.main on `lines` as if they came from stdin; its output is not shown."""
    real_stdin, real_stdout = sys.stdin, sys.stdout
    sys.stdin, sys.stdout = io.StringIO("\n".join(lines)), io.StringIO()
    try:
        return turn_timeline.main(argv)
    finally:
        sys.stdin, sys.stdout = real_stdin, real_stdout


if __name__ == "__main__":
    logging.getLogger("google_adk").setLevel(logging.WARNING)
    try:
        code = main()
    except Exception:  # noqa: BLE001 - a crash is a failure with a stack trace, not a silent pass
        import traceback
        traceback.print_exc()
        print("FAIL the check script crashed")
        print("RESULT: FAIL")
        code = 1
    sys.exit(code)
