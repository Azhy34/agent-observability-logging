# Adapters: connecting the audit events to an agent framework

The audit core (`agent_events.py`, `invariants.py`) does not depend on any framework. An adapter is a thin layer that
turns the hooks of a framework into `AuditLog` events. The point of using hooks: **the framework calls them on every
run, whether or not the model cooperates**, so the log is complete by construction.

| Level | Where | Status |
| --- | --- | --- |
| 1. Any Python agent code | `AuditLog` context managers: `turn()`, `agent()`, `tool()`, `llm()` | implemented, self-tested (`scripts/check_audit.py`) |
| 2. Google ADK | `adk_audit_plugin.AuditPlugin` | implemented, tested offline against a real ADK runner with a fake model (`scripts/check_adk_adapter.py`) |
| 3. Other frameworks | hook table below | **guidance only: not implemented, not tested** |

## Level 1: a hand-written loop

```python
from agent_events import AuditLog
from invariants import last_reply_from, required_tool_calls

audit = AuditLog(rules=[last_reply_from("writer"), required_tool_calls("search")])

with audit.turn(session_id=session_id, input_chars=len(user_text)):
    with audit.agent("planner"):
        with audit.llm("my-model") as call:
            reply = model.generate(prompt)
            call.set_usage(input_tokens=reply.in_tokens, output_tokens=reply.out_tokens)
        with audit.tool("search", args={"query": q}) as call:   # args are logged as a shape, never as values
            call.set_result(search(q))
    with audit.agent("writer"):
        text = write(...)
        audit.final_response("writer", len(text))
    audit.reply_selected("writer", len(text))                   # what your app really sends to the user
```

## Level 2: Google ADK

```python
from google.adk.apps import App
from google.adk.runners import Runner
from adk_audit_plugin import AuditPlugin
from invariants import last_reply_from, required_tool_calls

plugin = AuditPlugin(rules=[last_reply_from("publisher"), required_tool_calls("verify_result")])
app = App(name="my_app", root_agent=root_agent, plugins=[plugin])
runner = Runner(app=app, session_service=session_service)       # the `plugins=` argument of Runner is deprecated
```

- Sub-agents used as tools (`AgentTool`) run in their own runner. `include_plugins=True` (the default in the tested
  version) makes them reuse the plugin: keep it. Their events join the outer turn.
- Emit `plugin.audit.guardrail("block", rule="...")` from your own guardrail callback: rules treat a blocked turn as
  exempt from "someone must answer" checks.
- ADK ships a text `LoggingPlugin`; it logs prompts and system instructions unmasked. This plugin logs metadata only
  by default and goes through the redaction.

## Level 3: other frameworks (guidance, verify against your version)

The API names below were checked against the vendors' documentation. Nothing here was run.

| Framework | Hook surface | Likely mapping |
| --- | --- | --- |
| LangChain / LangGraph | `langchain_core.callbacks.BaseCallbackHandler`: `on_chain_start/end/error`, `on_llm_start`, `on_chat_model_start`, `on_llm_end`, `on_llm_error`, `on_tool_start`, `on_tool_end`, `on_tool_error`, `on_agent_action`, `on_agent_finish` | chain or graph-node start/end -> `agent_start/agent_end`; model callbacks -> `llm_request/llm_response`; tool callbacks -> `tool_call/tool_result`. Calls are linked by `run_id` / `parent_run_id`: key your timers by `run_id` |
| OpenAI Agents SDK | `agents.tracing.TracingProcessor`: `on_trace_start`, `on_trace_end`, `on_span_start`, `on_span_end`, registered with `add_trace_processor()` | trace start/end -> `turn_start/turn_end`; typed spans (agent, model generation, tool/function, handoff, guardrail) -> the matching events. Read the span data classes in the SDK's tracing reference |
| Anything else | look for: run start/end, agent or node start/end, before/after model call, before/after tool call, error hooks | same mapping |

## Adapter contract (what a correct adapter must do)

1. **Never raise out of a hook and never change behavior.** Wrap hook bodies, log a warning once, return `None`.
2. **Run `enter_turn` / `exit_turn` exactly once per user request**, also when the run fails. Nested runs (an agent
   used as a tool) must join the outer turn: `enter_turn()` returns `False` for them and `exit_turn()` only decrements.
3. **Key timers and pairs by the framework's call id**, not by the tool name: two calls of the same tool can overlap.
4. **Metadata only.** Names, sizes, shapes, durations, token counts. Texts go in `content=`, which the core drops
   unless `AUDIT_CONTENT=redacted`.
5. **Emit `final_response`** for every final text of an agent: invariants such as `last_reply_from` read it.
6. **Prove completeness against an independent source.** Count what the framework itself recorded (spans, or the calls
   of a fake model) and compare it with the events. `scripts/check_adk_adapter.py` is the template: the number of
   `tool_call` events must equal the number of tool spans, `agent_start` the number of agent spans, `llm_request` the
   number of model calls the fake model received. Mind aggregate spans: when a model returns several tool calls in one
   response, ADK adds one extra `execute_tool (merged ...)` span that is not a call. A live run found this; the test
   has a parallel-calls scenario for it.
