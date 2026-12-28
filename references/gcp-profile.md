# Google Cloud profile

Everything specific to Google Cloud (Cloud Run, Cloud Logging, Cloud Trace). The rest of the skill is platform-neutral.
Load this file when the system runs on Google Cloud.

## Wiring

```python
from json_logging import setup_logging
from otel_setup import setup_tracing, apply_prod_privacy_defaults

setup_logging(service_name="my-agent")                 # profile "gcp" is picked automatically on Cloud Run (K_SERVICE)
setup_tracing(service_name="my-agent", profile="gcp")  # Cloud Trace exporter, spans redacted before export
apply_prod_privacy_defaults()                          # Google ADK only: keep prompts and tool results out of spans
# high traffic: setup_tracing("my-agent", sample_ratio=0.1)   # export about 10% of requests
```

- **Google ADK CLI deployments** (`adk deploy cloud_run --trace_to_cloud`, `adk web --trace_to_cloud`) configure their
  own tracer provider: skip `setup_tracing()` there and call only `apply_prod_privacy_defaults()`.
- **Project id.** `resolve_project_id()`: environment, then the metadata server, then `None`. Cloud Run does **not** set
  `GOOGLE_CLOUD_PROJECT` (only `PORT`, `K_SERVICE`, `K_REVISION`, `K_CONFIGURATION`), so on Cloud Run the id comes from
  the metadata server. No id means no trace field. Never fall back to a placeholder: a trace that points to the wrong
  project breaks correlation without any error.
- **Export.** `pip install opentelemetry-exporter-gcp-trace`, and grant `roles/cloudtrace.agent` to the service account.
  To continue the incoming Cloud Run `traceparent` in FastAPI use `opentelemetry-instrumentation-fastapi`
  (`FastAPIInstrumentor.instrument_app(app)`).
- The first export in a project that never received traces can fail with `_Trace bucket not found` for about 90 seconds
  while the default bucket is created. This is transient: retry after a couple of minutes before concluding that
  export is broken.

## Log fields (profile `gcp`)

```json
{"severity": "INFO", "message": "tool_call", "time": "2026-10-08T09:40:00.120000+00:00",
 "logger": "agent.audit", "serviceContext": {"service": "my-agent"},
 "logging.googleapis.com/sourceLocation": {"file": "agent_events.py", "line": "128", "function": "emit"},
 "event": "tool_call", "seq": 5, "turn_id": "9f2c1d0a7b3e4c55", "tool": "search_tickets",
 "logging.googleapis.com/trace": "projects/my-project/traces/4bf92f3577b34da6a3ce929d0e0e4736",
 "logging.googleapis.com/spanId": "00f067aa0ba902b7", "logging.googleapis.com/trace_sampled": true}
```

- Logs Explorer nests lines with the same `trace` under the request log of that request.
- Fields from `extra={...}` land in `jsonPayload`, so queries like `jsonPayload.event="tool_call"` work.
- Tracebacks are appended to `message`, where Error Reporting parses them.

## Sampling on Cloud Run

Cloud Run samples only a small share of requests and forwards the result in the incoming trace flags (live result:
1 request of 5 reached Cloud Trace). A plain `ParentBased` sampler obeys the "not sampled" flag, so most log lines then
carried a trace id that does not exist in Cloud Trace. `setup_tracing()` therefore uses
`ParentBased(root=ratio, remote_parent_not_sampled=ratio)`: `sample_ratio` (default `1.0`) decides for every request
Cloud Run did not sample, and requests it did sample are always kept. `respect_upstream_sampling=True` restores plain
`ParentBased` (the upstream flag wins, many requests stay invisible). **Cost:** Cloud Trace bills per span beyond the
monthly free tier, and `sample_ratio=1.0` really exports every request, so lower it for high-traffic services.

## Platform records you cannot redact

The Cloud Run request log (`httpRequest.requestUrl`) and Cloud Run's own platform span are written by the platform,
outside your process, and keep the raw URL including its query string. No code in the app can mask them. Never send
secrets in URLs: put API keys and tokens in headers (`Authorization`, `x-goog-api-key`) or the request body, not in
`?key=`. The validator skips these platform request logs for the same reason; treat any key that ever travelled in a
URL as exposed and rotate it.

## Cloud-side alarm (defense in depth)

A counter metric for leaked keys plus an alerting policy on any value > 0:

```bash
gcloud logging metrics create leaked-google-api-keys \
  --description="Unmasked Google API keys in logs" \
  --log-filter='textPayload=~"AIza[0-9A-Za-z_-]{35}" OR jsonPayload.message=~"AIza[0-9A-Za-z_-]{35}"'
```

If it fires, rotate the key in Secret Manager.

## Running outside Google Cloud (a VPS, your own Docker host)

- Do not put a key that can read logs on an exposed server. Use two service accounts: a **writer** on the server
  (`roles/logging.logWriter`, `roles/cloudtrace.agent`) and a **reader** used only from your machine or CI
  (`roles/logging.viewer`, `roles/cloudtrace.user`). A stolen writer key cannot read the log history.
- Mount the key file read-only, `chmod 600`, and keep it out of the image.
- Set `JSON_LOGGING=1` and `LOG_PROFILE=gcp`: neither is detected outside Cloud Run.
- `docker stop` sends SIGTERM, and Python then exits without flushing buffered spans. Handle SIGTERM and call
  `force_flush()` on the tracer provider.

This section is guidance, it is not covered by the self-tests.

## Logs-based metrics, dashboards and load tests

```bash
./scripts/create_gcp_logs_metric.sh "AgentLatency-Logs" "my-service"     # optional: PROJECT_ID=...
./scripts/vegeta_stress_test.sh "https://my-service-xyz.a.run.app/health" 300s 200
```

- A distribution metric can only be created with `--config-from-file` (valueType DISTRIBUTION + bucketOptions):
  `gcloud logging metrics create` has no `--value-extractor` flag. The script is idempotent (describe, then update, else
  create). It was checked against a mocked `gcloud`, not against a real project.
- The metric shows as "Not active" until matching traffic arrives: clear the Active filter in Metrics Explorer.
- Dashboard: Request Count (stacked bar), `logging/user/<metric>` (heatmap), Request Latency (line, p95), Container CPU.
- vegeta runs in a temp dir and refuses non-`/health` URLs unless you pass `--confirm-llm-cost`: 200 rps for 300 s is
  60,000 requests, which are 60,000 billed model calls on an LLM endpoint. Run it in Cloud Shell, Linux or macOS.
  Only the refusal logic was checked, not a real load run.
- Deploy with a hard ceiling: `gcloud run deploy ... --max-instances=5 --concurrency=80`.

## Validating logs read from Cloud Logging

```bash
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="my-service" AND logName=~"run.googleapis.com%2F(stdout|stderr)"' \
  --limit=200 --format=json | python scripts/validate_log_line.py --require-trace
```

In `gcloud logging read` mode:
- an entry with `textPayload` and no `jsonPayload` fails as a plain text line (`print()` or a logger that bypasses the
  formatter, for example uvicorn before it is re-routed);
- Cloud Run request logs (`run.googleapis.com%2Frequests`, including the platform's own `textPayload` on rejected
  401/403 requests), audit entries (`cloudaudit.googleapis.com`, they contain the deployer's email) and Cloud Run
  system lines (`run.googleapis.com%2Fvarlog%2Fsystem`) are platform records: skipped and counted in the summary, not
  scanned. The query above selects only app logs; they are skipped automatically if you include them anyway.
  Add `AND resource.labels.revision_name="<revision>"` to check one revision: older revisions keep their old lines;
- `--require-trace` exempts lifecycle lines that have no request context by design: loggers `uvicorn`,
  `uvicorn.error`, `gunicorn`, `gunicorn.error` and `py.warnings`. `uvicorn.access` and your own loggers are not exempt.

## Live-tested on Cloud Run

The reference modules were run in a real Cloud Run service (FastAPI + uvicorn, `FastAPIInstrumentor`, Cloud Trace
exporter) with canary keys. Verified: project id resolved from the metadata server (no `GOOGLE_CLOUD_PROJECT`);
application log lines nested under their request log in Logs Explorer through the trace field; `extra={...}` fields
queryable as `jsonPayload.<field>`; canary keys masked in access lines, application logs and span attributes; traces
present in Cloud Trace for the requests, with log trace ids that resolve. One service and a handful of requests: the
result shows that the pattern works, it is not a benchmark. The audit events and the ADK plugin were not part of that
Cloud Run run; they are covered by the offline checks listed in SKILL.md.
