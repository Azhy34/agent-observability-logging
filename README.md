# agent-observability-logging

**Log everything that happens inside your agent system, from deterministic code.**

An [Agent Skill](https://docs.claude.com/en/docs/claude-code/skills) and a set of plain Python modules that give an
AI-agent system a trustworthy record of what it actually did.

An LLM is probabilistic. It may skip a step, ask a question it was told not to ask, or let the wrong agent answer. A prompt
cannot guarantee otherwise, but a log can show it, if the log is written by code and not by the model. So:

- **Hooks write the log.** One event for every user turn, guardrail decision, agent run, model call, tool call, state
  change, final reply and error. Same schema, same order, every run.
- **Invariants check the log.** Rules like "the publisher answers last" or "the verification tool ran" are evaluated at the
  end of each turn. A broken rule becomes an `invariant_violation` event you can alert on.
- **Private by default.** Only metadata is logged: names, sizes, shapes, durations, token counts. Secrets and PII are
  masked at one choke point before they reach a log line or a span.
- **Backend-neutral.** JSON lines plus OpenTelemetry trace ids. Profiles for generic JSON pipelines (Loki, ELK, Datadog,
  CloudWatch), OTLP backends and Google Cloud Logging / Trace.

It is not an observability backend and not a tracing system: tracing is OpenTelemetry's job. This repo is the audit
layer on top of it.

## Install

As a skill (Claude Code and other agents that read `SKILL.md`):

```bash
git clone https://github.com/Azhy34/agent-observability-logging ~/.claude/skills/agent-observability-logging
```

As plain Python: copy `references/` into your project. It works as a folder on `sys.path` or as a sub-package
(for example `myapp/observability/`).

```bash
pip install -r references/requirements.txt     # Python 3.10+
```

## Quick start

Any Python agent code:

```python
from json_logging import setup_logging
from agent_events import AuditLog
from invariants import last_reply_from, required_tool_calls

setup_logging(service_name="my-agent")
audit = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search")])

with audit.turn(session_id="s-1", input_chars=len(user_text)):
    with audit.agent("planner"):
        with audit.tool("search", args={"q": q}) as call:        # args are logged as a shape, never as values
            call.set_result(search(q))
    with audit.agent("writer"):
        audit.final_response("writer", len(answer))
```

Google ADK:

```python
from adk_audit_plugin import AuditPlugin

app = App(name="my_app", root_agent=root_agent, plugins=[AuditPlugin(rules=[last_reply_from("writer")])])
runner = Runner(app=app, session_service=session_service)
```

Every line is one event (generic profile shown):

```json
{"severity": "INFO", "message": "tool_result", "time": "2026-10-08T12:47:10.089090+00:00", "logger": "agent.audit", "service": "my-agent",
 "event": "tool_result", "seq": 6, "turn_id": "d4d9726b143c4c41", "session_id": "s-1", "agent": "planner", "tool": "search",
 "status": "ok", "duration_ms": 0.2, "result_shape": {"type": "list", "len": 3, "item_keys": ["id"]},
 "trace_id": "12fe6f22c8feedcf9e6990fdef6eb7bb", "span_id": "db7e3d9ba5ae1167", "trace_flags": "03"}
```

`python scripts/turn_timeline.py < app.log` prints each turn as a timeline: who ran, in which order, which tools, how long,
and which invariants failed. Here the rule `required_tool_calls("search", "verify_result")` caught a skipped step:

```text
turn d4d9726b143c4c41  session=s-1  duration=2.2ms  agents=2  llm=1  tools=1  violations=1
       +0.0ms  turn_start                                                 input_chars=48
       +0.0ms  agent_start        planner
       +0.0ms  llm_request        planner my-model
       +4.1ms  llm_response       planner my-model  ok             0.2ms  in=812 out=64 finish=STOP
       +4.1ms  tool_call          planner search                          args=q
       +4.5ms  tool_result        planner search    ok             0.2ms
       +4.5ms  agent_end          planner           ok             1.0ms
       +4.5ms  agent_start        writer
       +4.5ms  final_response     writer                                  chars=420
       +4.5ms  agent_end          writer            ok             0.3ms
 !!    +4.5ms  invariant_violation                                         required_tool_calls(search, verify_result): required tool(s) not called: verify_result
       +4.5ms  turn_end                                            2.2ms  llm=1 tools=1 errors=0 violations=1
```

See `SKILL.md` for the full guide and `references/adapters.md` for other frameworks.

## What is verified, and where

| Area | Status |
| --- | --- |
| Audit core (events, order, privacy defaults, invariants, both log profiles) | `scripts/check_audit.py`, run in CI on Python 3.10 and 3.12 |
| Redaction in logs and spans | `scripts/check_redaction.py` (canary secrets in every leak channel), run in CI |
| Google ADK adapter | `scripts/check_adk_adapter.py` (68 checks, passes on google-adk 2.5.0 and 2.11.0, both run in CI): a real ADK runner with a fake model; the number of events is compared with ADK's own spans and with the model call count. Also run live against a multi-agent ADK app (real model calls, local sandbox, 3 runs, 39 of 39 checks): tool calls, agents and model calls matched ADK's spans, no prompt text or secret reached the log |
| OTLP export | `scripts/check_otlp_profile.py`: a real OTLP exporter against a local receiver; secrets are masked before serialization |
| Google Cloud profile | Run live on a small Cloud Run service (FastAPI + uvicorn): project id from the metadata server, log lines nested under request logs, traces present in Cloud Trace, canary keys masked in logs and spans. One service, a handful of requests: evidence that the pattern works, not a benchmark. The audit events and the ADK plugin were not part of that run |
| `scripts/create_gcp_logs_metric.sh`, `scripts/vegeta_stress_test.sh` | Mocked `gcloud` and refusal logic only. **Not run against a real project** |
| LangGraph, OpenAI Agents SDK and other frameworks | Hook table in `references/adapters.md` only. **Not implemented, not tested** |
| GKE, Cloud Functions, languages other than Python | **Not tested** |

## Limits

- Python 3.10+. The reference code is Python; the idea (hooks write the log, rules check it) is not.
- Redaction is pattern and key-name based: a safety net, not a guarantee. Keep secrets out of URLs and tool results.
- On Google Cloud, the platform's own request log and the Cloud Run platform span keep the raw URL and cannot be masked
  by the app: send keys in headers (details in `references/gcp-profile.md`).
- Invariants need rules you write for your system. The skill ships a few generic ones.

## Layout

```text
SKILL.md                  the skill (frontmatter + guide)
references/               agent_events.py, invariants.py, adk_audit_plugin.py, redaction.py, json_logging.py,
                          otel_setup.py, tracer_tool_decorator.py, w3c_context_propagator.py,
                          adapters.md, gcp-profile.md, requirements.txt
scripts/                  check_audit.py, check_redaction.py, check_adk_adapter.py, check_otlp_profile.py,
                          validate_log_line.py, turn_timeline.py, create_gcp_logs_metric.sh, vegeta_stress_test.sh
```

## License

[MIT](LICENSE)
