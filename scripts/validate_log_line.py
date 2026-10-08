#!/usr/bin/env python3
"""
Validates log output against the skill contract. Exit 0 = PASS, 1 = FAIL. Secret values are never printed.

Input (file arguments or stdin):
  - raw container stdout: one JSON object per line (what references/json_logging.py writes);
  - `gcloud logging read '<filter>' --format=json` output (a JSON array of LogEntry).

Checks: valid JSON (a non-JSON line means print() or a library writing past the formatter), severity + message,
trace field format (gcp profile: projects/<id>/traces/<32 hex>, spanId 16 hex; generic profile: trace_id 32 hex, span_id 16 hex),
no `gcp-project-default`,
no unmasked secrets / PII (same detectors as references/redaction.py).

gcloud mode specifics:
  - an entry with `textPayload` and no `jsonPayload` FAILS as a plain text line: Cloud Run wraps every raw stdout/
    stderr line (print(), a server or library logger that bypasses the formatter) into textPayload, so it has
    neither the JSON structure nor the redaction;
  - Cloud Run request logs (logName ending in run.googleapis.com%2Frequests) are written by the platform, not by
    the app: some have only `httpRequest`, rejected requests (401/403) also carry a platform `textPayload`. They are
    skipped (and counted in the summary), so they are NOT scanned: their `httpRequest.requestUrl` keeps the raw
    URL. Never put secrets in URLs, use headers.
  - Other platform and audit entries are skipped and counted the same way, NOT scanned: logName containing
    cloudaudit.googleapis.com (audit logs, they carry the deployer's email) or run.googleapis.com%2Fvarlog%2Fsystem
    (Cloud Run system lines such as probe results and instance starts). They are not app log lines.
  - To validate only app logs, select them in the query (see Usage); skipping is a safety net.

--require-trace: every record needs logging.googleapis.com/trace (or trace_id in the generic profile), EXCEPT lifecycle records that have no request
context by design: loggers uvicorn, uvicorn.error, gunicorn, gunicorn.error and py.warnings (server startup and
shutdown lines, warnings.warn output). The logger name is read from jsonPayload.logger (gcloud) or "logger" (stdout).
uvicorn.access and application loggers are NOT exempt.

Usage:
  python scripts/validate_log_line.py app.log
  gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="my-service" AND logName=~"run.googleapis.com%2F(stdout|stderr)"' --limit=200 --format=json | python scripts/validate_log_line.py
  Options: --require-trace  --allow-pii
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "references"))
from redaction import find_secrets, register_env_secrets  # noqa: E402

SEVERITIES = {"DEFAULT", "DEBUG", "INFO", "NOTICE", "WARNING", "WARN", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"}
TRACE_RE = re.compile(r"^projects/[a-z][a-z0-9\-]{4,28}[a-z0-9]/traces/[0-9a-f]{32}$")
SPAN_RE = re.compile(r"^[0-9a-f]{16}$")
GENERIC_TRACE_RE = re.compile(r"^[0-9a-f]{32}$")
PII_LABELS = {"EMAIL", "CARD"}
# lifecycle loggers: no request context, so --require-trace does not apply to them
TRACE_EXEMPT_LOGGERS = {"uvicorn", "uvicorn.error", "gunicorn", "gunicorn.error", "py.warnings"}
PLAIN_TEXT = "plain text line (print() or a logger bypassing the formatter)"
# logName substrings of entries the app does not write: audit logs and Cloud Run system lines (URL-encoded or not)
_PLATFORM_LOG_MARKERS = ("cloudaudit.googleapis.com", "varlog%2Fsystem", "varlog/system")


def _is_cloud_run_request_log(entry: dict) -> bool:
    """The `requests` log is written by the platform only (stdout/stderr lines never land there). Some of its
    entries have no payload, others carry a platform textPayload, e.g. the explanation of a rejected 401/403."""
    return entry.get("logName", "").endswith(("run.googleapis.com%2Frequests", "run.googleapis.com/requests"))


def _is_platform_or_audit_log(entry: dict) -> bool:
    """Audit logs and Cloud Run system lines: written by Google, not by the app."""
    log_name = entry.get("logName", "")
    return any(marker in log_name for marker in _PLATFORM_LOG_MARKERS)


def iter_records(text: str, skipped: dict | None = None):
    """Yields (label, record_dict | None, raw_text).

    Cloud Run request logs and platform/audit entries are counted in `skipped` ({"request": n, "platform": n}),
    not yielded, so they are never scanned.
    """
    stripped = text.lstrip()
    if stripped.startswith("["):  # gcloud logging read --format=json
        for i, entry in enumerate(json.loads(stripped)):
            kind = "request" if _is_cloud_run_request_log(entry) \
                else "platform" if _is_platform_or_audit_log(entry) else None
            if kind:
                if skipped is not None:
                    skipped[kind] = skipped.get(kind, 0) + 1
                continue
            payload = entry.get("jsonPayload")
            rec = {
                "severity": entry.get("severity", "DEFAULT"),
                "logging.googleapis.com/trace": entry.get("trace"),
                "logging.googleapis.com/spanId": entry.get("spanId"),
            }
            if payload is None and entry.get("textPayload") is not None:
                rec["_plain_text"] = True  # no jsonPayload: the line never went through the formatter
            else:
                payload = payload or {}
                rec["message"] = payload.get("message")
                rec["logger"] = payload.get("logger")
            yield f"entry {i} ({entry.get('insertId', '?')})", rec, json.dumps(entry, ensure_ascii=False)
        return
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            yield f"line {n}", rec if isinstance(rec, dict) else None, line
        except json.JSONDecodeError:
            yield f"line {n}", None, line


def check(rec, raw, require_trace, allow_pii):
    problems = []
    if rec is None:
        return ["not a JSON object (print()? a library writing to stderr past the formatter?)"]
    if rec.get("_plain_text"):
        problems.append(PLAIN_TEXT)  # structure checks make no sense here, the secret scan below still runs
    else:
        if str(rec.get("severity", "")).upper() not in SEVERITIES:
            problems.append("missing/invalid severity")
        if rec.get("message") in (None, ""):
            problems.append("missing message")
        tr = rec.get("logging.googleapis.com/trace")
        if tr:
            if "gcp-project-default" in tr:
                problems.append("trace points to placeholder project gcp-project-default")
            elif not TRACE_RE.match(tr):
                problems.append("trace not in format projects/<id>/traces/<32hex>")
            span = rec.get("logging.googleapis.com/spanId")
            if span and not SPAN_RE.match(span):
                problems.append("spanId is not 16 hex chars")
        elif rec.get("trace_id"):  # generic profile
            if not GENERIC_TRACE_RE.match(str(rec["trace_id"])):
                problems.append("trace_id is not 32 hex chars")
            if rec.get("span_id") and not SPAN_RE.match(str(rec["span_id"])):
                problems.append("span_id is not 16 hex chars")
        elif require_trace and rec.get("logger") not in TRACE_EXEMPT_LOGGERS:
            problems.append("no trace field (logging.googleapis.com/trace or trace_id)")
    labels = [l for l in find_secrets(raw) if not (allow_pii and l in PII_LABELS)]
    if labels:
        problems.append("unmasked: " + ", ".join(labels))
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--require-trace", action="store_true")
    ap.add_argument("--allow-pii", action="store_true")
    args = ap.parse_args()
    register_env_secrets()  # exact values of *_KEY / *_TOKEN / *SECRET* env vars count as leaks too
    text = "".join(Path(f).read_text(encoding="utf-8", errors="replace") for f in args.files) if args.files \
        else sys.stdin.read()
    total, failed, skipped = 0, 0, {}
    for label, rec, raw in iter_records(text, skipped):
        total += 1
        problems = check(rec, raw, args.require_trace, args.allow_pii)
        if problems:
            failed += 1
            print(f"FAIL {label}: " + "; ".join(problems))
    parts = []
    if skipped.get("request"):
        parts.append(f"{skipped['request']} Cloud Run request log entries")
    if skipped.get("platform"):
        parts.append(f"{skipped['platform']} platform/audit entries")
    note = f" ({', '.join(parts)} skipped)" if parts else ""
    if failed:
        print(f"FAIL: {failed}/{total} records violate the logging contract{note}")
        return 1
    print(f"PASS: {total} records{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
