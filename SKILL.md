---
name: agent-observability-logging
description: >-
  Deterministic audit logging for AI agent systems. Every event inside the system (user turn, guardrail decision,
  agent run, model call, tool call, state change, final reply, error) is written by code hooks, never by prompts, in
  one schema, with trace correlation, secret and PII redaction, and invariant checks that flag when the LLM skipped a
  step. Use when adding, reviewing or debugging logging, observability, tracing, monitoring or an audit trail for
  agents, multi-agent systems, tool-calling LLM apps, Google ADK, LangGraph, OpenAI Agents SDK or custom agent loops;
  when you must know what an agent actually did; when API keys, bot tokens or personal data leak into Python logs,
  tracebacks or spans and must be masked (log redaction); when
  you need OpenTelemetry/OTLP, Google Cloud Logging or Cloud Trace output; or when a prompt rule (call the
  verification step, only one agent answers, never ask questions) must be verified instead of trusted.
---

# Agent Observability & Audit Logging

> **Log everything that happens inside your system, from deterministic code.**
> An LLM is probabilistic, so the record of what it did must not be. Hooks of the framework write one event for every
> step, in a fixed schema, on every run. Code then checks the record against rules. Prompts ask; the log proves.

**Requirements:** Python 3.10+, `opentelemetry-api` and `opentelemetry-sdk` (see `references/requirements.txt`).
Implemented and tested: the core (any Python agent code) and a Google ADK adapter. Other frameworks: hook table only,
not tested. Output profiles: generic JSON, Google Cloud Logging, OTLP.

## The five ideas

1. **Code writes the log, not the model.** The audit trail comes from framework hooks or explicit calls in your loop.
2. **One schema.** The same event types, fields and order on every run, so logs can be queried, replayed and compared.
3. **Invariants.** At the end of each turn, rules run over the recorded events: "the publisher answered last", "the
   verification step was called", "no more than 8 model calls". A violation becomes an `invariant_violation` event.
4. **Metadata by default.** Names, sizes, shapes, durations, token counts. Texts only with `AUDIT_CONTENT=redacted`.
   Everything passes one redaction choke point; secrets and PII are masked before they reach a log or a span.
5. **Backend-neutral.** JSON lines to stdout plus OpenTelemetry trace ids. Profiles map them to Google Cloud or to any
   JSON pipeline and OTLP backend.

## What is recorded

| Event | When | Main fields |
| --- | --- | --- |
| `turn_start`, `turn_end` | one user request | `input_chars`; summary: `duration_ms`, `agents`, `llm_calls`, `tool_calls`, `errors`, `violations` |
| `guardrail` | an input or output check decided | `action` (allow/block), `rule` |
| `agent_start`, `agent_end` | an agent or node ran | `agent`, `duration_ms`, `status` |
| `llm_request`, `llm_response` | a model call | `model`, `input_tokens`, `output_tokens`, `finish_reason`, `latency_ms`, `status` |
| `tool_call`, `tool_result` | a tool call | `tool`, `args_shape`, `result_shape`, `duration_ms`, `status`, `error_type` |
| `state_change` | shared state written | `keys` (names only) |
| `final_response` | an agent produced a final text | `agent`, `chars` |
| `reply_selected` | your app picked what to send to the user | `selected_agent`, `chars` |
| `error` | something failed | `where`, `error_type` |
| `invariant_violation` | a rule failed | `rule`, `detail` (severity ERROR) |

Every event also has `seq` (1, 2, 3 ... within the turn), `turn_id`, `session_id`, `agent`, and the trace ids of the
active OpenTelemetry span. `scripts/turn_timeline.py` turns a log into a readable per-turn timeline.

## Adopt it in three levels (details: [references/adapters.md](references/adapters.md))

**1. Any Python agent code**
```python
from agent_events import AuditLog
from invariants import last_reply_from, required_tool_calls

audit = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search")])
with audit.turn(session_id="s-1", input_chars=len(text)):
    with audit.agent("planner"):
        with audit.tool("search", args={"q": q}) as call:
            call.set_result(search(q))
    with audit.agent("writer"):
        audit.final_response("writer", len(answer))
```

**2. Google ADK**
```python
from adk_audit_plugin import AuditPlugin
app = App(name="my_app", root_agent=root, plugins=[AuditPlugin(rules=[last_reply_from("publisher")])])
runner = Runner(app=app, session_service=session_service)
```
Keep `AgentTool(include_plugins=True)` (the default in the tested version): sub-agents then join the same turn.
For production also call `apply_prod_privacy_defaults()` (ADK writes prompts and tool results into spans by default).

**3. Another framework**: map its hooks to the same events; see the hook table and the adapter contract in
[references/adapters.md](references/adapters.md). Not implemented here.

## Invariants: verify, do not trust

A prompt can say "always verify the result" or "only the writer answers", and the model may still skip a step, ask a
question it was told not to ask, or let the wrong agent reply. A prompt cannot prevent that. A rule over the recorded
events detects it every time:

```python
from invariants import last_reply_from, required_tool_calls, tool_order, max_llm_calls, max_tool_calls

rules = [
    last_reply_from("writer"),                                    # the last final text must come from the writer
    required_tool_calls("verify_result",                          # if search ran, verification must run too
                        when=lambda ev: any(e.get("tool") == "search" for e in ev)),
    tool_order("search", "verify_result"),
    max_llm_calls(12), max_tool_calls(20),                        # runaway-loop guards
    lambda ev: None if any(e["event"] == "state_change" for e in ev) else "nothing was saved",   # your own rule
]
```
A rule is any callable `events -> None | "what is wrong"`. Call `audit.guardrail("block", rule="input_firewall")` from your
guardrail code: blocked turns are exempt from the "someone must answer" rules. A rule that raises is reported as a
violation; it never breaks the turn. Alert on `event="invariant_violation"` in your log backend.

## Setup

```python
from json_logging import setup_logging
from otel_setup import setup_tracing

setup_logging(service_name="my-agent")     # JSON on Cloud Run / containers, readable text locally
setup_tracing("my-agent")                  # TracerProvider; exporter by profile (see below)
```

- **Log profile** (`profile=` or `LOG_PROFILE`): `generic` (`severity`, `message`, `time`, `trace_id`, `span_id`,
  `trace_flags`; fits Loki, ELK, Datadog, CloudWatch) or `gcp` (Cloud Logging special fields). Default: `gcp` on Cloud
  Run (`K_SERVICE`), otherwise `generic`.
- **Trace profile** (`setup_tracing(profile=)`): `gcp` (Cloud Trace), `otlp` (any OTLP/HTTP backend; endpoint and
  headers from the standard `OTEL_EXPORTER_OTLP_*` variables), `none`, or `auto` (the default: gcp when a project id is
  known, otlp when an endpoint is configured, otherwise spans stay in the process). Every exporter is wrapped so that
  spans are redacted before export.
- **Without OpenTelemetry configured** spans are no-ops and logs carry no trace ids: always call `setup_tracing()`
  (except for ADK CLI deployments with `--trace_to_cloud`, which configure their own provider).
- uvicorn / gunicorn install their own handlers with `propagate=False` before your module loads, so a root-logger setup
  never sees their access lines. `setup_logging()` re-routes them through the root formatter.
- Google Cloud details (project id on Cloud Run, sampling, platform records, metrics, load tests):
  [references/gcp-profile.md](references/gcp-profile.md).

## Privacy and redaction ([references/redaction.py](references/redaction.py))

**Leak channels and what closes each of them:**

| Channel | Example | Control |
| --- | --- | --- |
| Your own logs | a key inside an exception message, user data in `extra` | the whole payload goes through `sanitize()` in the formatter |
| Audit events | tool arguments, prompts | metadata only by default (`shape()` of values), `AUDIT_CONTENT=redacted` is opt-in and still masked |
| Library and server logs | httpx: `HTTP Request: GET ...&key=AIza...`; uvicorn access line | same formatter on the root logger, httpx at WARNING, server loggers re-routed |
| Spans (framework) | ADK stores tool results and prompts in `gcp.vertex.agent.*` | `apply_prod_privacy_defaults()` |
| Spans (auto-instrumentation) | `http.url` / `url.query` with `?key=...`, `exception.message` | `RedactingSpanExporter` around every exporter `setup_tracing()` installs |
| Spans (the parts around the attributes) | a URL in an event name, `process.command_args` in the resource | the same exporter masks event names and resource attributes |
| Secrets in the URL path | a network error with `url: /bot<token>/sendMessage`, Slack and Discord webhook URLs | patterns that match inside a path and after percent-escapes (`%3A`, `%3D`) |
| Crashes, past every logger | the interpreter prints an uncaught exception to stderr; `logging` prints the raw arguments of a badly formatted call | `setup_logging()` installs exception hooks and a handler whose failure report has no values |
| Unknown formats | keys with no recognizable prefix | `register_env_secrets()`: exact values of `*_KEY` / `*_TOKEN` / `*SECRET*` env vars, also percent-encoded; `register_secret_values()` for secrets from a secret manager or a file |

**Masked:** PEM private keys, JWT, Google API keys, Google OAuth tokens, Telegram bot tokens, OpenAI/Anthropic keys,
GitHub, GitLab, npm and PyPI tokens, AWS access keys, Google OAuth client secrets, Stripe, SendGrid, Shopify and Meta
keys, Hugging Face, Groq, xAI, OpenRouter, Replicate and Logfire keys, Slack tokens, Slack and Discord webhook URLs, `Authorization: Bearer|Basic`, passwords in URLs, secrets in query
strings, `key=value` pairs; PII: email, phone numbers with `+`, card numbers (Luhn-checked), IBAN. Values under keys
such as `api_key`, `token`, `password`, `authorization`, `cookie` are masked whatever their type, and `key: value` pairs
are also found in JSON stored inside a JSON string. Base64 data URIs become `[BASE64:image/png, N bytes]`. Unknown objects
(sessions, tool contexts, API clients) become `<TypeName>`: `str(obj)` is never called.
`LOG_PII_MODE=hash` + `LOG_HASH_SALT` pseudonymizes instead of masking (without a salt it falls back to masking).

**Never put a key into a URL or into a tool result.** Whatever a tool returns goes into the model context, the session
state and, unless disabled, the spans. The skill keeps such values out of logs and spans; it cannot remove them from what
the model sees. Send keys in headers, and resolve key-bearing URLs on the backend before returning them.

**Every new external API, webhook or SDK: three checks.** Do not rely on a pattern for each vendor.
1. *Where does the credential travel?* Header, body, query string or URL path. Some APIs require it in the path, so a
   plain connection error contains it. Register its value (env var name or `register_secret_values()`).
2. *What does a failure print?* HTTP libraries put the full URL into `ConnectionError` and timeout messages. Log
   `type(exc).__name__` and the HTTP status, or pass the text through `redact_text(str(exc))`.
3. *Prove it with a canary.* In a test, make the call fail with a fake credential and assert that the value is in none
   of: the log, stdout, stderr, exported spans.

If a real token has already reached a log, revoke it: deleting the log lines is not enough.

For tools outside ADK, `@trace_tool` ([references/tracer_tool_decorator.py](references/tracer_tool_decorator.py)) creates
one OpenTelemetry span per call (GenAI semantic conventions, sync and async, arguments and result as shapes only).
Do not use it on ADK tools: ADK already creates `execute_tool` spans and the decorator would duplicate them.

## Verification

```bash
python scripts/check_audit.py          # audit core: events, order, privacy, invariants, both log profiles
python scripts/check_redaction.py      # canary secrets in every leak channel
python scripts/check_adk_adapter.py    # ADK plugin vs ADK's own spans (needs google-adk, no network)
python scripts/check_otlp_profile.py   # OTLP export against a local receiver (needs the OTLP exporter package)
python your_app.py | python scripts/validate_log_line.py --require-trace
python your_app.py | python scripts/turn_timeline.py --fail-on-violation
```
`check_adk_adapter.py` is the model for any adapter: it compares the number of events with an **independent source**
(ADK's own spans and the call count of a fake model), so "we log everything" is measured, not claimed.
`validate_log_line.py` flags non-JSON lines (`print()`), a placeholder project id, malformed trace ids and unmasked
secrets or PII, and never prints the values it finds.

| What | Status |
| --- | --- |
| Audit core, redaction, both log profiles | self-tests, run in CI on Python 3.10 and 3.12 |
| Google ADK adapter | offline test (68 checks) against a real ADK runner with a fake model; also run live on a multi-agent ADK app in a local sandbox (3 runs, 39 of 39 checks: events matched ADK's spans, no prompt text or secret in the log) |
| OTLP export | tested against a local receiver only |
| Google Cloud profile | run live on Cloud Run (see [references/gcp-profile.md](references/gcp-profile.md)) |
| `create_gcp_logs_metric.sh`, `vegeta_stress_test.sh` | mocked `gcloud` / refusal logic only |
| LangGraph, OpenAI Agents SDK and others, GKE, languages other than Python | not tested |

## Layout

```text
agent-observability-logging/
├── SKILL.md
├── references/                     # copy the folder into your project: flat on sys.path or as a sub-package
│   ├── agent_events.py             # AuditLog: the event schema and API (framework-neutral core)
│   ├── invariants.py               # rules over a turn's events
│   ├── adk_audit_plugin.py         # AuditPlugin for Google ADK
│   ├── redaction.py                # sanitize(), redact_text(), shape(), register_env_secrets()
│   ├── json_logging.py             # JsonFormatter + setup_logging() (profiles: generic, gcp)
│   ├── otel_setup.py               # setup_tracing() (profiles: gcp, otlp, none), RedactingSpanExporter
│   ├── tracer_tool_decorator.py    # @trace_tool for tools outside ADK
│   ├── w3c_context_propagator.py   # traceparent across queues and agent-to-agent HTTP
│   ├── adapters.md                 # levels 1-3, hook table, adapter contract
│   ├── gcp-profile.md              # everything specific to Google Cloud
│   └── requirements.txt
└── scripts/                        # self-tests, validators, timeline, GCP metric and load-test scripts
```

## Prompt for a coding agent

```text
Use the agent-observability-logging skill.
1. Copy references/ into the project and install references/requirements.txt.
2. At process start call setup_logging() and setup_tracing() (skip setup_tracing for ADK CLI deployments with --trace_to_cloud).
3. Add the audit layer: AuditPlugin for Google ADK, AuditLog context managers for a custom loop. Do not change business logic.
4. Define invariants for the rules the prompts rely on (who answers last, which tool must run, loop limits).
5. Keep AUDIT_CONTENT unset in production. Never put keys in URLs or tool results; send them in headers.
   For every external API add a test: a failed call with a fake credential must not show it in logs, stdout, stderr or spans.
6. Run scripts/check_audit.py, scripts/check_redaction.py and, for ADK, scripts/check_adk_adapter.py: all must exit 0.
7. Run the app once and pipe its output through scripts/validate_log_line.py and scripts/turn_timeline.py.
```
