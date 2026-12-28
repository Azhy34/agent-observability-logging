"""
Structured JSON logging with trace correlation and one redaction choke point.

Every record (own code AND third-party libraries such as httpx) goes through JsonFormatter.format():
the whole payload (message + extra + traceback) is masked by redaction.sanitize() in one call,
then the trace fields are added. Nothing is printed around it.
uvicorn/gunicorn loggers (propagate=False by default) are re-routed to the root handler by setup_logging().
Uncaught exceptions and logging's own error dump normally go to stderr unmasked: they are routed here as well.

Two output profiles, same content:
  generic  severity, message, time, logger, service, trace_id, span_id, trace_flags
           (OpenTelemetry log data model names: works with Loki, ELK, Datadog, CloudWatch, any JSON log pipeline)
  gcp      Google Cloud Logging special fields (logging.googleapis.com/trace, spanId, sourceLocation, serviceContext):
           Logs Explorer nests the lines under the request log and Error Reporting parses the stack trace.
Profile: argument > LOG_PROFILE env > "gcp" when running on Cloud Run/GAE (K_SERVICE, GAE_ENV), otherwise "generic".
"""
import json
import logging
import os
import sys
import threading
from datetime import datetime, timezone

try:  # imported as part of a package (the folder was copied into a project)
    from .otel_setup import resolve_project_id
    from .redaction import redact_text, register_env_secrets, sanitize, type_name
except ImportError:  # plain module: references/ is on sys.path
    from otel_setup import resolve_project_id
    from redaction import redact_text, register_env_secrets, sanitize, type_name

try:
    from opentelemetry import trace
    OTEL_AVAILABLE = True
except ImportError:
    OTEL_AVAILABLE = False

PROFILES = ("generic", "gcp")
DEFAULT_SERVICE = os.getenv("K_SERVICE", "app")
NOISY_LOGGERS = ("httpx", "httpcore", "urllib3", "hpack")  # httpx logs full URLs (with ?key=...) at INFO
# Servers install their own handlers (propagate=False) BEFORE the app module is imported, so records of these
# loggers never reach the root logger. Access lines contain the request URL, i.e. `?key=...` query secrets.
SERVER_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access", "gunicorn", "gunicorn.error", "gunicorn.access")

_RESERVED = {
    "args", "asctime", "created", "exc_info", "exc_text", "filename", "funcName", "levelname", "levelno",
    "lineno", "message", "module", "msecs", "msg", "name", "pathname", "process", "processName",
    "relativeCreated", "stack_info", "taskName", "thread", "threadName",
}


def detect_profile() -> str:
    """LOG_PROFILE env > gcp on Cloud Run / App Engine > generic."""
    requested = os.getenv("LOG_PROFILE", "").strip().lower()
    if requested in PROFILES:
        return requested
    return "gcp" if (os.getenv("K_SERVICE") or os.getenv("GAE_ENV")) else "generic"


def _gcp_trace_fields(project_id: str | None) -> dict:
    if not (OTEL_AVAILABLE and project_id):
        return {}  # a wrong project id silently breaks correlation, so no id -> no trace field
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return {}
    return {
        "logging.googleapis.com/trace": f"projects/{project_id}/traces/{ctx.trace_id:032x}",
        "logging.googleapis.com/spanId": f"{ctx.span_id:016x}",
        "logging.googleapis.com/trace_sampled": bool(ctx.trace_flags.sampled),
    }


def _generic_trace_fields() -> dict:
    if not OTEL_AVAILABLE:
        return {}
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return {}
    return {"trace_id": f"{ctx.trace_id:032x}", "span_id": f"{ctx.span_id:016x}",
            "trace_flags": f"{int(ctx.trace_flags):02x}"}


class JsonFormatter(logging.Formatter):
    """JSON line per record: severity, message, time, extra fields, trace correlation (profile-specific names)."""

    def __init__(self, profile: str | None = None, project_id: str | None = None,
                 service_name: str = DEFAULT_SERVICE, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.profile = profile if profile in PROFILES else detect_profile()
        self.project_id = (project_id or resolve_project_id()) if self.profile == "gcp" else None
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        if record.exc_info:
            # Error Reporting parses the stack trace from the message field
            message = f"{message}\n{self.formatException(record.exc_info)}"
        if record.stack_info:
            message = f"{message}\n{self.formatStack(record.stack_info)}"

        payload = {
            "severity": record.levelname,
            "message": message,
            "time": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "logger": record.name,
        }
        if self.profile == "gcp":
            payload["serviceContext"] = {"service": self.service_name}
            payload["logging.googleapis.com/sourceLocation"] = {
                "file": record.pathname, "line": str(record.lineno), "function": record.funcName,
            }
        else:
            payload["service"] = self.service_name
        for key, value in record.__dict__.items():  # extra={...}
            if key not in _RESERVED and not key.startswith("_") and key not in payload:
                payload[key] = value

        payload = sanitize(payload, max_str=20000)  # the single choke point
        payload.update(_gcp_trace_fields(self.project_id) if self.profile == "gcp" else _generic_trace_fields())
        return json.dumps(payload, ensure_ascii=False, default=type_name)


class LocalTextFormatter(logging.Formatter):
    """Human-readable lines for local runs, masked the same way."""

    def format(self, record: logging.LogRecord) -> str:
        line = f"{self.formatTime(record)} [{record.levelname}] {record.name}: {record.getMessage()}"
        extras = {k: v for k, v in record.__dict__.items() if k not in _RESERVED and not k.startswith("_")}
        if extras:
            line += " | " + json.dumps(sanitize(extras), ensure_ascii=False, default=type_name)
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return redact_text(line, 20000)


class SafeStreamHandler(logging.StreamHandler):
    """StreamHandler whose failure report has no values in it.

    The standard handleError() prints the raw message, its arguments and the traceback to stderr, so a wrong
    placeholder such as log.info("%d", token) would write the token there."""

    def handleError(self, record: logging.LogRecord) -> None:  # noqa: N802 (stdlib name)
        if not logging.raiseExceptions:
            return
        exc_type = sys.exc_info()[0]
        try:
            report = logging.LogRecord(
                "logging", logging.ERROR, record.pathname, record.lineno,
                "log record dropped: %s while formatting or writing it (%s:%s)",
                (exc_type.__name__ if exc_type else "error", record.filename, record.lineno), None, record.funcName)
            self.stream.write(self.format(report) + self.terminator)
            self.flush()
        except Exception:  # noqa: BLE001 (closed stream, broken formatter: nothing safe is left to print)
            pass


def install_excepthooks() -> None:
    """Send uncaught exceptions through the root logger, i.e. through the redaction.

    The interpreter prints them to stderr itself, past every logger, and the text of a network error often contains
    the full URL. Covers the main thread, threading.Thread and exceptions ignored in __del__ and callbacks.
    The exit code stays 1. Not covered: sys.exit("text"), print(), multiprocessing children (call setup_logging()
    in each child) and hooks that another library installs later and that print on their own.
    """
    log = logging.getLogger("uncaught")

    def main_hook(exc_type, exc, tb):
        if issubclass(exc_type, KeyboardInterrupt):
            log.warning("interrupted")
        else:
            log.critical("uncaught exception", exc_info=(exc_type, exc, tb))

    def thread_hook(args):
        if args.exc_type is not SystemExit:  # the standard hook ignores it too
            log.critical("uncaught exception in a thread", exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    def unraisable_hook(args):
        log.error("exception ignored by the interpreter", exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    sys.excepthook = main_hook
    threading.excepthook = thread_hook
    sys.unraisablehook = unraisable_hook


def setup_logging(service_name: str = DEFAULT_SERVICE, level: int = logging.INFO,
                  json_mode: bool | None = None, profile: str | None = None,
                  register_env: bool = True, capture_uncaught: bool = True) -> logging.Logger:
    """Install the formatter on the root logger (stdout), so library logs are masked too.

    json_mode=None -> JSON on Cloud Run/GKE/containers with JSON_LOGGING=1 (K_SERVICE / KUBERNETES_SERVICE_HOST /
    JSON_LOGGING), readable text locally. profile: see the module docstring.
    register_env=True -> values of env vars named like *_KEY/*_TOKEN/*SECRET*/*PASSWORD* are masked by exact match,
    which also covers keys with no recognizable format (RapidAPI, Exa, webhook secrets).
    capture_uncaught=True -> install_excepthooks(). It replaces the current hooks: call setup_logging() before an
    error tracker that adds its own hook, or pass False and make sure that tracker masks secrets.

    uvicorn and gunicorn: they configure the "uvicorn", "uvicorn.error", "uvicorn.access" (and gunicorn.*) loggers
    with their own plain-text handlers and propagate=False before your module is imported, so a root-logger-only
    setup never sees them (live result on Cloud Run: plain-text access lines, no trace field, `GET /health?key=...`
    unmasked). This function therefore removes their handlers and sets propagate=True, which re-routes those
    records through the root handler: JSON, trace correlation and redaction. Call it at app import time
    (`uvicorn main:app`, the server has already configured its loggers by then). With a programmatic
    `uvicorn.run(app)` pass `log_config=None`, otherwise uvicorn re-applies its own logging config afterwards.
    To keep access lines out of the logs entirely, run uvicorn with `--no-access-log`.
    """
    if json_mode is None:
        json_mode = bool(os.getenv("K_SERVICE") or os.getenv("KUBERNETES_SERVICE_HOST")
                         or os.getenv("JSON_LOGGING", "").lower() in ("1", "true", "yes"))
    if register_env:
        register_env_secrets()
    handler = SafeStreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter(profile=profile, service_name=service_name) if json_mode else LocalTextFormatter())
    root = logging.getLogger()
    root.setLevel(level)
    root.handlers = [handler]
    for name in NOISY_LOGGERS:
        logging.getLogger(name).setLevel(max(level, logging.WARNING))
    for name in SERVER_LOGGERS:  # re-route server loggers through the root formatter (see docstring)
        server_logger = logging.getLogger(name)
        server_logger.handlers = []
        server_logger.propagate = True
    logging.captureWarnings(True)  # warnings.warn(...) becomes a JSON record instead of a raw stderr line
    if capture_uncaught:
        install_excepthooks()
    return root
