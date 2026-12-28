# Mask secrets in Python logs and trace your AI agents

**Stop API keys, tokens and passwords from leaking into your logs, and see every step your AI agent takes.**

**Use this when:**

- your Telegram bot token, API key or webhook URL shows up in Python logs
- a traceback or a failed request prints a password or a secret URL
- your OpenTelemetry traces contain keys, prompts or personal data
- you can't tell which step your AI agent skipped, or which agent answered
- you need logging and tracing for Google ADK agents, or an audit log for your own agent loop

**What you get:** one `setup_logging()` call that masks secrets and personal data in log lines, tracebacks and uncaught
exceptions, and an audit log with one JSON event per model call, tool call and reply. Plain Python modules, also usable
as an [Agent Skill](https://docs.claude.com/en/docs/claude-code/skills). The logging part works without any agent.

Jump to: [mask secrets in Python logs](#mask-secrets-in-python-logs) ·
[try it in 60 seconds](#try-it-in-60-seconds) · [Google ADK and other agents](#add-it-to-your-agent) · [FAQ](#faq)

[![ci](https://github.com/Azhy34/agent-observability-logging/actions/workflows/ci.yml/badge.svg)](https://github.com/Azhy34/agent-observability-logging/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![google-adk tested](https://img.shields.io/badge/google--adk%20tested-2.5.0%20%7C%20latest-4285F4)

## Mask secrets in Python logs

Some APIs want the secret inside the URL. When a request fails, the HTTP library puts that URL into the error text, and
an ordinary `logger.warning(f"send failed: {exc}")` writes the secret to disk. Keeping the token in an environment
variable or a secret manager does not prevent this: the leak happens after the program has read it.

```text
before  send failed: HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: /bot<YOUR REAL TOKEN>/sendMessage
after   send failed: HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: /bot[REDACTED_TELEGRAM_BOT_TOKEN]/sendMessage
```

```python
from json_logging import setup_logging
from redaction import register_secret_values

setup_logging(service_name="my-bot")      # masks your logs, library logs, tracebacks and uncaught exceptions
register_secret_values(BOT_TOKEN=token)   # only for secrets that are not in an environment variable
```

| Where the secret travels | Example | Masked |
| --- | --- | --- |
| URL path | Telegram bot token, Slack webhook, Discord webhook | yes, by pattern |
| Query string | `?key=`, `?token=`, `?api_key=` | yes, by parameter name |
| Connection string | `postgresql://user:PASSWORD@host/db` | yes |
| Header text in a log line | `Authorization: Bearer ...` | yes |
| Anywhere in the text | keys of OpenAI, Anthropic, Google, AWS, GitHub, GitLab, Stripe, Slack, Hugging Face, Groq, xAI, OpenRouter, Replicate, SendGrid, Shopify, Meta, npm, PyPI | yes, by format |
| JSON inside a string | `"{\"password\": \"...\"}"` in a tool result | yes, by key name |
| Your own format | an opaque key | yes, if it is in an env variable named like `*_KEY`, `*_TOKEN`, `*SECRET*`, or registered |
| `print()`, platform and proxy request logs | Cloud Run request log, nginx access log | no, see [Limits](#limits) |

The same bug has been reported elsewhere, for example in the OpenClaw advisory
[Telegram bot token exposure via logs](https://github.com/openclaw/openclaw/security/advisories/GHSA-chf7-jq6g-qrwv).

## What an agent audit log looks like

The prompt said "always check the budget". The log shows the planner did not, and a rule flags it:

```text
turn 8d02c2d885cb4472  session=s-2  duration=354.8ms  agents=2  llm=2  tools=1  violations=1
       +0.0ms  turn_start                                                      input_chars=35
       +0.0ms  agent_start        planner
       +0.0ms  llm_request        planner fake-llm
     +121.1ms  llm_response       planner fake-llm       ok           120.7ms  in=812 out=64 finish=STOP
     +121.1ms  tool_call          planner search_hotels                        args=city,nights
     +152.0ms  tool_result        planner search_hotels  ok            30.5ms
     +152.0ms  agent_end          planner                ok           152.7ms
     +153.2ms  agent_start        writer
     +153.2ms  llm_request        writer  fake-llm
     +353.9ms  llm_response       writer  fake-llm       ok           200.2ms  in=1430 out=210 finish=STOP
     +353.9ms  final_response     writer                                       chars=54
     +353.9ms  agent_end          writer                 ok           201.0ms
     +353.9ms  reply_selected                                                  agent=writer chars=54
 !!  +353.9ms  invariant_violation                                              required_tool_calls(check_budget): required tool(s) not called: check_budget
     +354.9ms  turn_end                                               354.8ms  llm=2 tools=1 errors=0 violations=1
```

This is the real output of [`examples/quickstart.py`](examples/quickstart.py) piped into `scripts/turn_timeline.py`.
Every line is a JSON event written by code, not by the model.

## Why this exists

It started in a travel concierge built on Google ADK: a planner, a guide, a hotelier and a formatter agent that reply
in Telegram. The logic was in place and replies came back, but something kept going wrong and nobody could say what.
The first traced and audited runs showed:

- The planner called the formatter as a tool only "when it remembered". The order now lives in code (a
  `SequentialAgent`), and a rule like `last_reply_from("formatter")` checks it on every turn.
- Telegram replies contained text from other agents. Now one reply selector decides what is sent, and the
  `reply_selected` event records that choice.
- A tool put the Google Maps API key into a photo URL. It ended up in 1 httpx log line and 11 places in spans,
  including the Gemini request and response. After the fix: 0.
- Only 1 of 5 traces reached Cloud Trace: the sampler obeyed Cloud Run's "not sampled" flag. Now 8 of 8.

An LLM is probabilistic. It may skip a step, ask a question it was told not to ask, or let the wrong agent answer. A
prompt cannot guarantee otherwise, but a log can show it, if the log is written by code. **Prompts ask; the log proves.**

## Try it in 60 seconds

No API key, no network, no agent framework:

```bash
git clone https://github.com/Azhy34/agent-observability-logging
cd agent-observability-logging
pip install -r references/requirements.txt          # Python 3.10+, OpenTelemetry API and SDK
python examples/quickstart.py | python scripts/turn_timeline.py
```

You get two turns: the first one clean, the second one with the skipped budget check shown above.

## Add it to your agent

Copy `references/` into your project. It works as a folder on `sys.path` or as a sub-package (for example
`myapp/observability/`).

**Any Python agent loop**

```python
from agent_events import AuditLog
from invariants import last_reply_from, required_tool_calls
from json_logging import setup_logging
from otel_setup import setup_tracing

setup_logging(service_name="my-agent")    # JSON on Cloud Run and containers, readable text locally
setup_tracing("my-agent")                 # log lines get the trace id of the active span
audit = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search")])

with audit.turn(session_id=session_id, input_chars=len(user_text)):
    with audit.agent("planner"):
        with audit.llm("my-model") as call:
            reply = model.generate(prompt)
            call.set_usage(input_tokens=reply.in_tokens, output_tokens=reply.out_tokens)
        with audit.tool("search", args={"q": q}) as call:       # args are logged as a shape, never as values
            call.set_result(search(q))
    with audit.agent("writer"):
        answer = write(...)
        audit.final_response("writer", len(answer))
    audit.reply_selected("writer", len(answer))                  # what your app really sends to the user
```

**Google ADK**

```python
from google.adk.apps import App
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from adk_audit_plugin import AuditPlugin
from invariants import last_reply_from, required_tool_calls

plugin = AuditPlugin(rules=[last_reply_from("writer"), required_tool_calls("check_budget")])
app = App(name="my_app", root_agent=root_agent, plugins=[plugin])
runner = Runner(app=app, session_service=InMemorySessionService())
```

Sub-agents used as tools (`AgentTool`) join the same turn. In production also call `apply_prod_privacy_defaults()`
from `otel_setup.py`: ADK writes prompts and tool results into spans by default.

**Other frameworks** (LangGraph, OpenAI Agents SDK, custom loops): map their hooks to the same events. The hook table
and the adapter contract are in [`references/adapters.md`](references/adapters.md). Not implemented here yet.

**Rules** are plain functions over the events of a turn. Built in: `last_reply_from`, `required_tool_calls`,
`tool_order`, `max_llm_calls`, `max_tool_calls`. Your own rule is one line:

```python
lambda events: None if any(e["event"] == "state_change" for e in events) else "nothing was saved"
```

A broken rule becomes an `invariant_violation` event (severity ERROR) that you can alert on. It never breaks the turn.

## How it fits with tracing and LLM platforms

| Layer | Examples | What it gives you |
| --- | --- | --- |
| Tracing | OpenTelemetry, Cloud Trace, Jaeger | Spans: timing and nesting of calls |
| LLM observability platforms | Langfuse, LangSmith, Arize Phoenix | A UI and storage for traces, prompts, costs and evals |
| **This repo** | `AuditLog`, `AuditPlugin` | One event per step, written by code in a fixed schema; rules checked at the end of every turn, in your process; JSON lines to stdout, no backend; metadata only by default |

It sits next to them, not instead of them. Every event carries the OpenTelemetry trace id, so you can line the audit
log up with the trace in the backend you already use. Use it when you need a record you can assert on: in CI, in
alerts, in an audit.

## Use it as an Agent Skill

```bash
git clone https://github.com/Azhy34/agent-observability-logging ~/.claude/skills/agent-observability-logging
```

Then ask your coding agent to use the `agent-observability-logging` skill. [`SKILL.md`](SKILL.md) is the full guide:
the event table, setup per profile, the leak channels and a ready prompt for a coding agent.

## What is recorded, and what is not

- **Events:** user turn, guardrail decision, agent run, model call, tool call, state change, final reply, reply sent,
  error, invariant violation. Each has `seq`, `turn_id`, `session_id`, `agent` and the trace ids.
  Full table in [`SKILL.md`](SKILL.md#what-is-recorded).
- **Metadata by default:** names, sizes, shapes, durations, token counts. Texts only with `AUDIT_CONTENT=redacted`.
- **Redaction at one choke point** for logs and spans: API keys and tokens of common providers, JWT, passwords in
  URLs, tokens in URL paths (bot APIs, Slack and Discord webhooks), emails, phone numbers, card numbers, IBAN. Library
  logs (httpx), server access lines (uvicorn, gunicorn) and uncaught exceptions go through the same formatter.
- **Never put a key into a URL or a tool result.** The skill keeps it out of logs and spans, but not out of what the
  model sees, and Cloud Run's own request log keeps the raw URL. Send keys in headers.

## What is verified, and where

| Area | Status |
| --- | --- |
| Audit core (events, order, privacy defaults, invariants, both log profiles) | `scripts/check_audit.py`, run in CI on Python 3.10 and 3.12 |
| Redaction in logs and spans | `scripts/check_redaction.py` (canary secrets in every leak channel), run in CI |
| Quickstart | `examples/quickstart.py`, run in CI: its output must pass `validate_log_line.py --require-trace` and contain exactly 1 violation |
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
- Not masked: `print()`, `sys.exit("text")`, and crashes of `multiprocessing` children that did not call
  `setup_logging()` themselves.
- Invariants need rules you write for your system. The skill ships a few generic ones.
- Not a pip package yet: you copy `references/` into your project.

## Layout

```text
SKILL.md                  the skill (frontmatter + guide)
examples/                 quickstart.py: a toy travel concierge, no API key needed
references/               agent_events.py, invariants.py, adk_audit_plugin.py, redaction.py, json_logging.py,
                          otel_setup.py, tracer_tool_decorator.py, w3c_context_propagator.py,
                          adapters.md, gcp-profile.md, requirements.txt
scripts/                  check_audit.py, check_redaction.py, check_adk_adapter.py, check_otlp_profile.py,
                          validate_log_line.py, turn_timeline.py, create_gcp_logs_metric.sh, vegeta_stress_test.sh
```

## FAQ

**How do I stop API keys from appearing in Python logs?**
Call `setup_logging()` once at startup, so that every log line goes through one filter. In error handlers log
`type(exc).__name__` and not the text of the exception. Send keys in headers when the API allows it.

**My token was already in a log. What now?**
Revoke it and issue a new one. Deleting the log lines is not enough, because you don't know who has read them.

**Does Google ADK write prompts and tool results into traces?**
By default yes, in the versions tested here. Call `apply_prod_privacy_defaults()` in production. Spans exported through
`setup_tracing()` are masked as well.

**How do I trace a multi-agent system?**
`setup_tracing()` sends spans to Cloud Trace or to any OTLP backend, and the audit log adds one event per step with the
same trace id. `scripts/turn_timeline.py` prints the timeline of a turn.

**Can I use only the logging part, without agents?**
Yes. Copy `references/json_logging.py`, `references/redaction.py` and `references/otel_setup.py` into your project.

**Do I need Google Cloud?**
No. The default output is plain JSON lines for Loki, ELK, Datadog or CloudWatch. Google Cloud is an optional profile.

## Contributing and security

Adapters for other frameworks are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Found a secret that gets past the
redaction? Please report it privately, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
