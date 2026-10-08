#!/usr/bin/env python3
"""
Checks the OTLP trace profile against a local receiver (no cloud account, no network beyond 127.0.0.1).
Exit 0 = PASS (or SKIP when the exporter package is missing), 1 = FAIL.

It starts a tiny HTTP server, points the standard OTEL_EXPORTER_OTLP_ENDPOINT variable at it, calls
setup_tracing(profile="otlp"), records a span whose http.url carries a canary key, and checks what arrives:
the request reaches /v1/traces, the service name is in the payload, and the canary key is NOT (it was masked by the
redacting exporter wrapper before the real OTLP exporter serialized the span).

Usage: pip install opentelemetry-sdk opentelemetry-exporter-otlp-proto-http && python scripts/check_otlp_profile.py
"""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "references"))

try:
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter  # noqa: F401
except ImportError:
    print("SKIP OTLP profile check (opentelemetry-exporter-otlp-proto-http not installed)")
    sys.exit(0)

from opentelemetry import trace  # noqa: E402

from otel_setup import RedactingSpanExporter, setup_tracing  # noqa: E402

GOOGLE_KEY = "AIzaSyD" + "Q" * 32
received = []


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        received.append((self.path, self.rfile.read(length)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):  # keep the output clean
        pass


def main() -> int:
    results = []

    def check(name, ok, detail=""):
        results.append(bool(ok))
        print(f"{'PASS' if ok else 'FAIL'} {name}{(' - ' + str(detail)) if detail else ''}")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ["OTEL_EXPORTER_OTLP_ENDPOINT"] = f"http://127.0.0.1:{server.server_address[1]}"
    os.environ["NO_PROXY"] = "127.0.0.1"

    provider = setup_tracing("otlp-check-service", profile="otlp")
    processors = getattr(provider._active_span_processor, "_span_processors", ())  # SDK internal, used only to inspect
    exporters = [getattr(p, "span_exporter", None) for p in processors]
    check("the OTLP exporter is installed behind the redacting wrapper",
          any(isinstance(e, RedactingSpanExporter) and isinstance(e._inner, OTLPSpanExporter) for e in exporters))

    with trace.get_tracer("otlp-check").start_as_current_span("checkout") as span:
        span.set_attribute("http.url", f"https://api.example.com/v1/items?id=7&key={GOOGLE_KEY}")
        span.set_attribute("order.id", "o-123")
    provider.force_flush()
    server.shutdown()

    check("a request reached /v1/traces", any(path == "/v1/traces" for path, _ in received), [p for p, _ in received])
    body = b"".join(b for _, b in received)
    check("the payload carries the service name and the span", b"otlp-check-service" in body and b"checkout" in body)
    check("the canary key was masked before export", GOOGLE_KEY.encode() not in body and b"REDACTED" in body)
    check("non-secret attributes survive", b"o-123" in body)

    ok = all(results)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
