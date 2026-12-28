#!/usr/bin/env python3
"""
Canary self-test of the skill (no network, no GCP). Exit 0 = PASS, 1 = FAIL.

Plants fake secrets / PII into every leak channel and checks that none reaches the output:
  log message, nested extra (dict + list), exception traceback, an httpx-style URL log with ?key=,
  @trace_tool arguments next to a ToolContext-like object, tool result, async tool, tool error,
  a uvicorn access line (uvicorn installs its own handlers with propagate=False), and a span created by a plain
  tracer (what FastAPI auto-instrumentation does: http.url / url.query with ?key=, exception events, status).
Also checks: extra fields kept, trace fields present and valid, async span duration is real, a child of a remote
"not sampled" parent (Cloud Run) is still exported, respect_upstream_sampling restores the plain ParentBased
sampler, the redacting exporter forwards force_flush/shutdown.
Secrets inside URLs (path, webhook, percent-encoded) are checked WITHOUT registering them as env secrets, because the
patterns alone must catch them. Output that bypasses log calls (uncaught exceptions in the main thread, in a thread
and in __del__, and logging's own "--- Logging error ---" dump) is checked in child processes, stdout and stderr.

Usage: python scripts/check_redaction.py      (needs opentelemetry-sdk)
Env:   SKILL_REFERENCES_DIR=<dir>  run the same checks against another copy of references/ (default: ../references)
"""
import asyncio
import io
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, os.environ.get("SKILL_REFERENCES_DIR") or str(Path(__file__).resolve().parent.parent / "references"))
os.environ.setdefault("GOOGLE_CLOUD_PROJECT", "canary-project")
os.environ["CANARY_WEBHOOK_SECRET"] = "whsec_Zq81mVx0c2Lr7Tn5"  # no known format: caught by exact-value env masking

from opentelemetry import trace  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402
from opentelemetry.trace import NonRecordingSpan, SpanContext, SpanKind, TraceFlags  # noqa: E402
from opentelemetry.trace.status import Status, StatusCode  # noqa: E402

import json_logging as gjf  # noqa: E402
import otel_setup  # noqa: E402
import redaction  # noqa: E402
from otel_setup import setup_tracing  # noqa: E402
from tracer_tool_decorator import trace_tool  # noqa: E402

CANARIES = {
    "google_api_key": "AIzaSyD" + "Q" * 32,
    "telegram_token": "123456789:" + "AAH" + "x" * 32,
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlLWNhbmFyeQ",
    "db_password": "Pg-Canary-Pass-42",
    "private_key_body": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    "openai_key": "sk-proj-" + "c" * 24,
    "webhook_secret": "whsec_Zq81mVx0c2Lr7Tn5",
    "tool_token": "tok_live_CANARY_7f6e5d4c3b2a",
    "email": "jane.canary@example.com",
    "card": "4111 1111 1111 1111",
    "phone": "+49 151 23456789",
}
PEM = f"-----BEGIN PRIVATE KEY-----\n{CANARIES['private_key_body']}\n-----END PRIVATE KEY-----"
OPAQUE_QUERY_KEY = "q7Zp-opaque-query-3Xw9"      # no known format: only the `key=` query rule can catch it
OPAQUE_HEADER = "hdr-opaque-value-8Kd2Lm4"       # no known format: only the sensitive attribute NAME can catch it
SERVER_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access", "gunicorn", "gunicorn.error", "gunicorn.access")

# Fake values in the real formats, assembled from parts so that secret scanners do not flag this file.
URL_TOKEN_TAIL = "AAFakeCanary" + "z" * 23
URL_TOKEN = "1234567890:" + URL_TOKEN_TAIL
SLACK_TAIL = "FakeCanary" + "z" * 14
DISCORD_TAIL = "FakeCanary" + "z" * 58
URL_CASES = {   # name: (text, the part that must disappear, the part that must stay readable)
    "bot token in the URL path (requests/urllib3 error)": (
        "HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: "
        f"/bot{URL_TOKEN}/sendMessage", URL_TOKEN_TAIL, "/sendMessage"),
    "bot token in a file download URL": (
        f"GET https://api.telegram.org/file/bot{URL_TOKEN}/photos/file_1.jpg", URL_TOKEN_TAIL, "/photos/file_1.jpg"),
    "percent-encoded bot token": (f"url: /bot{URL_TOKEN.replace(':', '%3A')}/getMe", URL_TOKEN_TAIL, "/getMe"),
    "lowercase percent-encoded bot token": (f"url: /bot{URL_TOKEN.replace(':', '%3a')}/getMe", URL_TOKEN_TAIL, "/getMe"),
    "Slack webhook path": (f"url: /services/T00000000/B00000000/{SLACK_TAIL} (timeout)", SLACK_TAIL, "/services/"),
    "Discord webhook path": (f"url: /api/webhooks/{'1' * 18}/{DISCORD_TAIL}?wait=true", DISCORD_TAIL, "?wait=true"),
    "API key in a percent-encoded nested URL": (
        f"/login?next=https%3A%2F%2Fapi.example.com%2Fv1%3Fkey%3D{CANARIES['google_api_key']}",
        CANARIES["google_api_key"], "/login?next="),
}
_BODY = "FakeCanary0" * 8    # 88 letters and digits
VENDOR_KEYS = {   # free text around them, no `key=` hint: only the format itself can catch these
    "GitHub fine-grained token": "github" + "_pat_" + _BODY[:22] + "_" + _BODY[:59],
    "GitLab token": "gl" + "pat-" + _BODY[:20],
    "AWS temporary key": "AS" + "IA" + "FAKECANARY012345",
    "Google OAuth client secret": "GOC" + "SPX-" + _BODY[:28],
    "Stripe live key": "sk" + "_live_" + _BODY[:24],
    "Stripe restricted key": "rk" + "_test_" + _BODY[:24],
    "Stripe webhook secret": "wh" + "sec_" + _BODY[:32],
    "Hugging Face token": "h" + "f_" + _BODY[:34],
    "Groq key": "g" + "sk_" + _BODY[:52],
    "xAI key": "x" + "ai-" + _BODY[:80],
    "OpenRouter key": "sk" + "-or-v1-" + "0123456789abcdef" * 4,
    "Replicate token": "r" + "8_" + _BODY[:37],
    "SendGrid key": "S" + "G." + _BODY[:22] + "." + _BODY[:43],
    "npm token": "np" + "m_" + _BODY[:36],
    "PyPI token": "py" + "pi-AgEIcHlwaS5vcmc" + _BODY[:60],
    "Shopify token": "shp" + "at_" + "0123456789abcdef" * 2,
    "Meta access token": "EA" + "A" + _BODY + _BODY,
    "Logfire token": "py" + "lf_v1_eu_" + _BODY[:43],
}
HARMLESS = (   # look a bit like keys: must stay readable
    "task-1234 finished", "sk_live_ prefix", "npm_config_cache=/tmp", "hf_hub_download failed", "whsec_ is the prefix",
    "input_tokens: 812", "GET /v1/xai-models/list", "commit a271a46c0de1234567890abcdef1234567890abc",
    "data:image/png;base64,", r"path C:\new\table",
)
ENV_SECRET = "p@ss/w:rd+Canary=9"    # special characters: appears percent-encoded in URLs and DSNs

# Runs in a child process: the output below is written by the interpreter, not by a log call.
CRASH_CHILD = """
import logging, sys, threading
sys.path.insert(0, sys.argv[1])
from json_logging import setup_logging
setup_logging("canary", json_mode=sys.argv[3] == "json", profile="generic")
secret = "1234567890:" + "AAFakeCanary" + "z" * 23
def send():
    raise ConnectionError(f"Max retries exceeded with url: /bot{secret}/sendMessage")
class Broken:
    def __del__(self):
        send()
if sys.argv[2] == "main":
    send()
elif sys.argv[2] == "thread":
    t = threading.Thread(target=send); t.start(); t.join()
elif sys.argv[2] == "del":
    b = Broken(); del b
elif sys.argv[2] == "bad_format":
    logging.getLogger("app").error("count %d", secret)
"""


def run_crash_child(kind: str, mode: str) -> tuple[int, str]:
    refs = os.environ.get("SKILL_REFERENCES_DIR") or str(Path(__file__).resolve().parent.parent / "references")
    env = {k: v for k, v in os.environ.items() if k not in ("LOG_PROFILE", "LOG_PII_MODE")}
    done = subprocess.run([sys.executable, "-c", CRASH_CHILD, refs, kind, mode], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=60)
    return done.returncode, done.stdout + done.stderr


class FakeToolContext:
    def __init__(self):
        self.state = {"user:email": CANARIES["email"], "api_token": CANARIES["tool_token"]}

    def __repr__(self):
        return f"FakeToolContext(state={self.state})"


@trace_tool(log_args={"city"})
def sync_tool(city: str, api_key: str, tool_context=None):
    return [{"name": "Item", "token": CANARIES["tool_token"], "link": f"https://x/item?ref=1&key={CANARIES['google_api_key']}"}]


@trace_tool(log_args={"city"}, log_result=True)
async def async_tool(city: str, tool_context=None):
    await asyncio.sleep(0.2)
    return {"city": city, "contact": CANARIES["email"], "access_token": CANARIES["tool_token"]}


@trace_tool
def failing_tool(dsn: str):
    raise ConnectionError(f"cannot connect {dsn}")


class RecordingExporter:
    """Minimal SpanExporter stand-in: remembers what the wrapper forwards."""

    def __init__(self):
        self.calls = []

    def export(self, spans):
        self.calls.append("export")
        return 0

    def force_flush(self, timeout_millis=30000):
        self.calls.append(("force_flush", timeout_millis))
        return True

    def shutdown(self):
        self.calls.append("shutdown")


def simulate_uvicorn(old_stream):
    """uvicorn configures these loggers with its own handler and propagate=False BEFORE the app module is imported."""
    for name in SERVER_LOGGERS:
        lg = logging.getLogger(name)
        lg.handlers = [logging.StreamHandler(old_stream)]  # the real one writes to sys.stderr; captured here
        lg.propagate = False
        lg.setLevel(logging.INFO)


def main() -> int:
    results = []

    def check(name, ok, detail=""):
        results.append(ok)
        print(f"{'PASS' if ok else 'FAIL'} {name}{(' - ' + detail) if detail else ''}")

    exporter = InMemorySpanExporter()
    setup_tracing("canary-service", exporter=exporter)
    old_handler_buf = io.StringIO()  # stands in for uvicorn's own stderr handler
    simulate_uvicorn(old_handler_buf)
    buf = io.StringIO()
    root = gjf.setup_logging(service_name="canary-service", json_mode=True, profile="gcp")
    root.handlers[0].stream = buf
    log = logging.getLogger("canary")
    tracer = trace.get_tracer("canary")
    google = CANARIES["google_api_key"]

    with tracer.start_as_current_span("canary.root") as root_span:
        trace_id = f"{root_span.get_span_context().trace_id:032x}"
        log.info("extra probe", extra={"session_id": "s-1", "user": {"emails": [CANARIES["email"]],
                                                                       "api_key": CANARIES["google_api_key"]}})
        log.info(f"tg {CANARIES['telegram_token']} jwt {CANARIES['jwt']} oa {CANARIES['openai_key']} "
                 f"wh {CANARIES['webhook_secret']} card {CANARIES['card']} phone {CANARIES['phone']}")
        try:
            raise RuntimeError(f"db postgresql://app:{CANARIES['db_password']}@10.0.0.5/db\n{PEM}")
        except RuntimeError:
            log.exception("connection failed")
        logging.getLogger("httpx").warning(
            f'HTTP Request: GET https://translation.googleapis.com/language/translate/v2?q=x&key={CANARIES["google_api_key"]} "HTTP/1.1 200 OK"')
        sync_tool("Alpha", api_key=CANARIES["google_api_key"], tool_context=FakeToolContext())
        asyncio.run(async_tool(city="Alpha", tool_context=FakeToolContext()))
        try:
            failing_tool(dsn=f"postgresql://app:{CANARIES['db_password']}@db/x")
        except ConnectionError:
            pass
        # uvicorn access line, formatted the way uvicorn does it (args, not an f-string)
        logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:5000", "GET",
                                                 f"/health?key={google}", "1.1", 200)

    # span made by a plain tracer: what FastAPI/httpx auto-instrumentation writes (never goes through @trace_tool)
    with tracer.start_as_current_span("GET /health", kind=SpanKind.SERVER) as http_span:
        http_span.set_attribute("http.url", f"https://svc-abc.a.run.app/health?key={google}")
        http_span.set_attribute("http.target", f"/health?key={google}")
        http_span.set_attribute("url.query", f"key={OPAQUE_QUERY_KEY}")
        http_span.set_attribute("http.request.header.authorization", OPAQUE_HEADER)
        http_span.set_attribute("demo.redirects", [f"https://svc-abc.a.run.app/r?key={google}", "https://plain.example/"])
        http_span.record_exception(ValueError(f"upstream rejected key={google}"))
        http_span.set_status(Status(StatusCode.ERROR, f"upstream rejected key={google}"))

    # child of a REMOTE parent whose sampled flag is 0: this is what Cloud Run sends for most requests
    remote_trace_id, remote_span_id = int("0af7651916cd43dd8448eb211c80319c", 16), int("b7ad6b7169203331", 16)
    remote_parent = SpanContext(trace_id=remote_trace_id, span_id=remote_span_id, is_remote=True,
                                trace_flags=TraceFlags(TraceFlags.DEFAULT))
    with tracer.start_as_current_span("canary.unsampled_remote_child",
                                      context=trace.set_span_in_context(NonRecordingSpan(remote_parent))):
        pass

    logs = buf.getvalue()
    spans = exporter.get_finished_spans()
    span_blob = json.dumps([{"name": s.name, "attrs": dict(s.attributes or {}), "status": s.status.description,
                             "events": [dict(e.attributes or {}) for e in s.events]} for s in spans],
                           ensure_ascii=False, default=str)

    for cname, value in CANARIES.items():
        variants = {value, value.replace(" ", "")}
        in_logs = any(v in logs for v in variants)
        in_spans = any(v in span_blob for v in variants)
        check(f"canary {cname} masked", not in_logs and not in_spans,
              ("in logs " if in_logs else "") + ("in spans" if in_spans else ""))

    lines = [json.loads(l) for l in logs.splitlines() if l.strip()]
    extra = next((l for l in lines if l.get("message") == "extra probe"), {})
    check("extra fields kept", extra.get("session_id") == "s-1")
    traced = [l for l in lines if l.get("logging.googleapis.com/trace") == f"projects/canary-project/traces/{trace_id}"]
    check("trace correlation on every line", len(traced) == len(lines), f"{len(traced)}/{len(lines)}")
    async_span = next((s for s in spans if s.name == "execute_tool async_tool"), None)
    dur = (async_span.end_time - async_span.start_time) / 1e6 if async_span else 0
    check("async tool span duration >= 150 ms", dur >= 150, f"{dur:.0f} ms")
    fail_span = next((s for s in spans if s.name == "execute_tool failing_tool"), None)
    check("tool error recorded", bool(fail_span and fail_span.status.status_code.name == "ERROR"))

    # --- uvicorn / gunicorn loggers must be re-routed through the root formatter ------------------------------
    access = next((l for l in lines if l.get("logger") == "uvicorn.access"), None)
    not_routed = [n for n in SERVER_LOGGERS if logging.getLogger(n).handlers or not logging.getLogger(n).propagate]
    problems = []
    if not_routed:
        problems.append("not re-routed: " + ", ".join(not_routed))
    if old_handler_buf.getvalue():
        problems.append("access line went to the server's own handler (unmasked, plain text)")
    if access is None:
        problems.append("access line missing from the JSON output")
    else:
        if google in json.dumps(access) or "[REDACTED" not in access.get("message", ""):
            problems.append("access line not masked")
        if access.get("logging.googleapis.com/trace") != f"projects/canary-project/traces/{trace_id}":
            problems.append("access line has no trace field")
    check("uvicorn/gunicorn loggers re-routed through the JSON formatter", not problems, "; ".join(problems))

    # --- auto-instrumentation span attributes ------------------------------------------------------------------
    http = next((s for s in spans if s.name == "GET /health"), None)
    problems = []
    if http is None:
        problems.append("span not exported")
    else:
        blob = json.dumps({"attrs": dict(http.attributes or {}), "status": http.status.description,
                           "events": [dict(e.attributes or {}) for e in http.events]}, default=str)
        for what, secret in (("google key", google), ("opaque url.query key", OPAQUE_QUERY_KEY),
                             ("opaque authorization header", OPAQUE_HEADER)):
            if secret in blob:
                problems.append(f"{what} leaked")
        if not str(http.attributes.get("http.url", "")).startswith("https://svc-abc.a.run.app/health?key="):
            problems.append("http.url lost its structure (host/path must stay readable)")
        if not any(e.name == "exception" for e in http.events):
            problems.append("exception event missing")
    check("auto-instrumentation span attributes, events and status masked before export", not problems,
          "; ".join(problems))

    # --- sampling: Cloud Run's "not sampled" flag must not hide the request ---------------------------------------
    child = next((s for s in spans if s.name == "canary.unsampled_remote_child"), None)
    ok = bool(child and child.context.trace_id == remote_trace_id and child.parent is not None
              and child.parent.span_id == remote_span_id)
    check("child of a remote not-sampled parent is exported (sample_ratio=1.0)", ok,
          "" if ok else "span missing: the sampler follows the upstream 'not sampled' flag")

    # respect_upstream_sampling=True must bring the old behavior back (opt-in)
    try:
        from opentelemetry.sdk.trace.sampling import Decision
        parent_ctx = trace.set_span_in_context(NonRecordingSpan(remote_parent))

        def decision(sampler):
            return sampler.should_sample(parent_ctx, 0x1234567890abcdef1234567890abcdef, "probe").decision

        default_ok = decision(otel_setup.build_sampler(1.0)) == Decision.RECORD_AND_SAMPLE
        strict_ok = decision(otel_setup.build_sampler(1.0, respect_upstream_sampling=True)) == Decision.DROP
        check("respect_upstream_sampling=True follows the upstream flag again", default_ok and strict_ok,
              f"default_samples={default_ok} strict_drops={strict_ok}")
    except Exception as exc:  # noqa: BLE001
        check("respect_upstream_sampling=True follows the upstream flag again", False, type(exc).__name__)

    # --- the redacting exporter is a transparent wrapper ------------------------------------------------------------
    try:
        recorder = RecordingExporter()
        wrapper = otel_setup.make_redacting_exporter(recorder)
        wrapper.force_flush(1234)
        wrapper.shutdown()
        forwarded = ("force_flush", 1234) in recorder.calls and "shutdown" in recorder.calls
        check("redacting exporter forwards force_flush and shutdown",
              forwarded and otel_setup.make_redacting_exporter(wrapper) is wrapper, str(recorder.calls))
    except Exception as exc:  # noqa: BLE001
        check("redacting exporter forwards force_flush and shutdown", False, type(exc).__name__)

    # --- secrets inside URLs, caught by pattern only (not registered as env secrets) ---------------------------------
    for name, (text, secret, keep) in URL_CASES.items():
        out = redaction.redact_text(text)
        problems = []
        if secret in out:
            problems.append("leaked")
        if keep not in out:
            problems.append("the URL lost its readable part")
        if not redaction.find_secrets(text):
            problems.append("the validator does not see it")
        if redaction.find_secrets(out):
            problems.append("the validator flags the masked text")
        check(f"{name} masked", not problems, "; ".join(problems))

    # --- vendor key formats in free text, without a key name next to them ----------------------------------------------
    for name, value in VENDOR_KEYS.items():
        text = f"request failed for {value} (401)"
        out = redaction.redact_text(text)
        ok = (out.startswith("request failed for [REDACTED_") and out.endswith("] (401)")
              and bool(redaction.find_secrets(text)) and not redaction.find_secrets(out))
        check(f"{name} masked by format", ok)
    changed = [t for t in HARMLESS if redaction.redact_text(t) != t]
    check("harmless look-alikes stay readable", not changed, f"changed: {changed}" if changed else "")

    # --- JSON stored inside a JSON string: the quotes are escaped, once or twice ------------------------------------------
    inner = {"password": "Canary-Pass-77", "headers": {"Authorization": "Basic Q2FuYXJ5OkZha2U="}, "city": "Alpha",
             "link": "https://x.example/a?key=opaque-Canary-Pass-88"}
    once = json.dumps({"result": json.dumps(inner)})
    twice = json.dumps({"response": once})
    problems = []
    for label, text in (("plain", json.dumps(inner)), ("escaped once", once), ("escaped twice", twice)):
        out = redaction.redact_text(text)
        if "Canary-Pass" in out or "Q2FuYXJ5" in out:
            problems.append(f"{label}: leaked")
        if "Alpha" not in out:
            problems.append(f"{label}: lost the other fields")
        if redaction.find_secrets(out):
            problems.append(f"{label}: the validator flags the masked text")
        try:
            json.loads(out)
        except ValueError:
            problems.append(f"{label}: the result is no longer valid JSON")
    check("passwords in escaped JSON masked, JSON stays valid", not problems, "; ".join(problems))

    # --- inline images ----------------------------------------------------------------------------------------------------
    out = redaction.redact_text('{"image": "data:image/png;base64,' + "iVBORw0KGgo" * 3000 + '=="}')
    check("base64 data URI replaced by its type and size",
          "iVBORw0" not in out and "[BASE64:image/png, " in out and len(out) < 100, out[:80])

    # --- span parts outside the attributes: event names and the resource ----------------------------------------------------
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    span_out = InMemorySpanExporter()
    provider = TracerProvider(resource=Resource({
        "service.name": "canary-service", "host.id": "4111111111111111",
        "process.command_args": ["app", f"--url=https://api.telegram.org/bot{URL_TOKEN}/getMe"]}))
    provider.add_span_processor(SimpleSpanProcessor(otel_setup.make_redacting_exporter(span_out)))
    with provider.get_tracer("canary").start_as_current_span("probe") as probe:
        probe.add_event(f"GET /bot{URL_TOKEN}/getMe failed")
    done = span_out.get_finished_spans()[0]
    attrs = dict(done.resource.attributes)
    problems = []
    if URL_TOKEN_TAIL in done.events[0].name:
        problems.append("event name leaked")
    if URL_TOKEN_TAIL in str(attrs):
        problems.append("resource leaked")
    if attrs.get("service.name") != "canary-service" or attrs.get("host.id") != "4111111111111111":
        problems.append("resource ids changed")
    check("span event names and resource attributes masked", not problems, "; ".join(problems))

    # --- a registered value is masked in its percent-encoded forms too ------------------------------------------------
    redaction.register_secret_values(CANARY_DB_PASSWORD=ENV_SECRET)
    forms = ("p@ss/w:rd+Canary=9", "p%40ss%2Fw%3Ard%2BCanary%3D9", "p%40ss%2fw%3ard%2bCanary%3d9",
             "p%40ss/w%3Ard%2BCanary%3D9")
    missed = [i for i, f in enumerate(forms)
              if "Canary=9" in redaction.redact_text(f"dsn {f} end") or "Canary%3" in redaction.redact_text(f"dsn {f} end")
              or "CANARY_DB_PASSWORD" not in redaction.find_secrets(f"dsn {f} end")]
    check("registered secret masked in percent-encoded forms", not missed, f"missed forms: {missed}" if missed else "")

    # --- output written past the log calls ----------------------------------------------------------------------------
    for kind, label, exit_code, marker in (
            ("main", "uncaught exception", 1, "ConnectionError"),
            ("thread", "uncaught exception in a thread", 0, "ConnectionError"),
            ("del", "exception ignored in __del__", 0, "ConnectionError"),
            ("bad_format", "logging's own error dump", 0, "TypeError")):
        for mode in ("json", "text"):
            code, out = run_crash_child(kind, mode)
            problems = []
            if URL_TOKEN_TAIL in out:
                problems.append("leaked")
            if marker not in out:
                problems.append("the error type is lost")
            if code != exit_code:
                problems.append(f"exit code {code}, expected {exit_code}")
            if mode == "json" and any(not l.startswith("{") for l in out.splitlines() if l.strip()):
                problems.append("non-JSON output")
            check(f"{label} masked ({mode})", not problems, "; ".join(problems))

    ok = all(results)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
