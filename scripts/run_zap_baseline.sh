#!/usr/bin/env bash
# Official OWASP ZAP Baseline Scan helper for local AuthShield testing (Step 7.4).
# Requires Docker (ghcr.io/zaproxy/zaproxy:stable) or local zaproxy installation.
# Run ONLY against your own local test deployment.

set -euo pipefail

TARGET_URL="${1:-http://host.docker.internal:5000/api/health}"
REPORT_DIR="$(cd "$(dirname "$0")/.." && pwd)/results"
mkdir -p "$REPORT_DIR"

echo "Running OWASP ZAP baseline scan against $TARGET_URL ..."
docker run --rm \
  -v "$REPORT_DIR:/zap/wrk/:rw" \
  -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py \
  -t "$TARGET_URL" \
  -r zap_baseline_report.html \
  -J zap_baseline_report.json
