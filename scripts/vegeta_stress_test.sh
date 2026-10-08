#!/usr/bin/env bash
# ==============================================================================
# Vegeta HTTP load test for Cloud Run (lab GSP092).
# Runs in a temp dir: nothing (tarball, results.bin) is left in the current directory.
#
# Cost guard: 200 rps x 300 s = 60 000 requests. If the endpoint calls an LLM, that is
# 60 000 billed model calls (Cloud Run free tier does not cover Gemini). Only /health and
# /healthz run without confirmation; anything else needs --confirm-llm-cost.
#
# Usage: ./vegeta_stress_test.sh <SERVICE_URL> [DURATION=300s] [RATE=200] [--confirm-llm-cost]
# Runs on Linux / macOS / Cloud Shell. On Windows use Cloud Shell or WSL.
# ==============================================================================
set -euo pipefail

CONFIRM=0
POSITIONAL=()
for arg in "$@"; do
    case "$arg" in
        --confirm-llm-cost) CONFIRM=1 ;;
        *) POSITIONAL+=("$arg") ;;
    esac
done
SERVICE_URL="${POSITIONAL[0]:-}"
DURATION="${POSITIONAL[1]:-300s}"
RATE="${POSITIONAL[2]:-200}"

if [ -z "$SERVICE_URL" ]; then
    echo "Usage: $0 <SERVICE_URL> [DURATION=300s] [RATE=200] [--confirm-llm-cost]"
    exit 1
fi

case "${SERVICE_URL%/}" in
    */health|*/healthz) ;;
    *)
        if [ "$CONFIRM" -ne 1 ]; then
            echo "REFUSED: $SERVICE_URL is not a /health endpoint."
            echo "If it calls an LLM, every request is billed. Target /health, a mock-LLM revision,"
            echo "or re-run with --confirm-llm-cost if you accept the cost."
            exit 2
        fi ;;
esac

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

VEGETA="$(command -v vegeta || true)"
if [ -z "$VEGETA" ]; then
    case "$(uname -s)" in
        Linux) OS=linux ;;
        Darwin) OS=darwin ;;
        *) echo "Unsupported OS $(uname -s): run in Cloud Shell, Linux or macOS"; exit 1 ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        i386|i686) ARCH=386 ;;
        *) echo "Unsupported architecture $(uname -m)"; exit 1 ;;
    esac
    TARBALL="vegeta_12.12.0_${OS}_${ARCH}.tar.gz"
    echo "Downloading $TARBALL into $WORK_DIR"
    (cd "$WORK_DIR" && curl -fsSLO "https://github.com/tsenart/vegeta/releases/download/v12.12.0/$TARBALL" \
        && tar -xzf "$TARBALL" vegeta)
    VEGETA="$WORK_DIR/vegeta"
fi

echo "=================================================="
echo "Vegeta attack: $SERVICE_URL | duration $DURATION | rate $RATE req/s"
echo "=================================================="
echo "GET $SERVICE_URL" | "$VEGETA" attack -duration="$DURATION" -rate="$RATE" > "$WORK_DIR/results.bin"

echo "== Report =="
"$VEGETA" report "$WORK_DIR/results.bin"
echo "== Latency histogram =="
"$VEGETA" report -type="hist[0,100ms,250ms,500ms,1s,2s,3s]" "$WORK_DIR/results.bin"
