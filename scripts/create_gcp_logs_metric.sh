#!/usr/bin/env bash
# ==============================================================================
# Creates (or updates) a DISTRIBUTION logs-based metric of Cloud Run request latency
# from httpRequest.latency (lab GSP092). Idempotent.
#
# gcloud has no --value-extractor flag: a distribution metric is created only from a
# LogMetric file (--config-from-file) with valueType DISTRIBUTION and bucketOptions.
# Docs: https://cloud.google.com/logging/docs/logs-based-metrics/distribution-metrics
#
# Usage: ./create_gcp_logs_metric.sh [METRIC_NAME] [CLOUD_RUN_SERVICE]   (PROJECT_ID=... optional)
# ==============================================================================
set -euo pipefail

METRIC_NAME="${1:-AgentServiceLatency-Logs}"
SERVICE_NAME="${2:-helloworld}"
PROJECT_ARGS=()
[ -n "${PROJECT_ID:-}" ] && PROJECT_ARGS=(--project="$PROJECT_ID")

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CFG="$TMP_DIR/logmetric.yaml"

cat > "$CFG" <<EOF
description: Cloud Run request latency of ${SERVICE_NAME} in seconds (httpRequest.latency)
filter: |
  resource.type="cloud_run_revision"
  resource.labels.service_name="${SERVICE_NAME}"
  httpRequest.latency:*
valueExtractor: REGEXP_EXTRACT(httpRequest.latency, "([0-9.]+)s")
bucketOptions:
  exponentialBuckets:
    numFiniteBuckets: 64
    growthFactor: 1.4
    scale: 0.001
metricDescriptor:
  metricKind: DELTA
  valueType: DISTRIBUTION
  unit: s
EOF

if gcloud logging metrics describe "$METRIC_NAME" ${PROJECT_ARGS[@]+"${PROJECT_ARGS[@]}"} >/dev/null 2>&1; then
    echo "Metric $METRIC_NAME exists -> update"
    gcloud logging metrics update "$METRIC_NAME" --config-from-file="$CFG" ${PROJECT_ARGS[@]+"${PROJECT_ARGS[@]}"}
else
    echo "Creating DISTRIBUTION metric $METRIC_NAME for service $SERVICE_NAME"
    gcloud logging metrics create "$METRIC_NAME" --config-from-file="$CFG" ${PROJECT_ARGS[@]+"${PROJECT_ARGS[@]}"}
fi

echo "Done. Metrics Explorer: Cloud Run Revision > Logs-based metric > logging/user/$METRIC_NAME"
echo "The metric shows 'Not active' until matching traffic arrives (uncheck 'Active' to find it)."
