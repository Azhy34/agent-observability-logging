# Contributing

Thanks for helping. The most useful contributions right now are adapters for other agent frameworks (LangGraph,
OpenAI Agents SDK, CrewAI, custom loops) and new redaction patterns.

## Run the checks

```bash
pip install -r references/requirements.txt
python scripts/check_audit.py          # audit core
python scripts/check_redaction.py      # canary secrets in every leak channel
python examples/quickstart.py | python scripts/validate_log_line.py --require-trace
python scripts/check_adk_adapter.py    # only if you touch the ADK adapter (needs google-adk)
```

All of them must exit 0. CI runs the same commands on Python 3.10 and 3.12.

## Writing an adapter

Start from the hook table and the adapter contract in [`references/adapters.md`](references/adapters.md). An adapter
is accepted when:

1. It maps the framework's hooks to the existing events. No new event types without a discussion in an issue first.
2. It has a self-test in `scripts/` that runs the real framework with a fake model, without network, and compares the
   number of events with an **independent source** (the framework's own spans, callbacks or the fake model's call
   count). `scripts/check_adk_adapter.py` is the model to follow.
3. It logs metadata only by default: tool arguments and results as shapes, no prompt text.

## Rules for the code

- No `print()` in `references/`: it bypasses the formatter and the redaction. Use `logging`.
- Never call `str()` on unknown objects in log paths: sessions and API clients may contain secrets.
- Keep `references/` importable both flat (on `sys.path`) and as a sub-package: use the `try: from .x import ...`
  pattern of the existing modules.
- A new redaction pattern needs a canary in `scripts/check_redaction.py`: a fake value in the real format that must
  not appear in any output.
- Keep claims honest: if something is not tested, say so in the "What is verified" table of the README.

## Reporting a leak

A secret that gets past the redaction is a security issue: report it privately, see [SECURITY.md](SECURITY.md).
