#!/usr/bin/env bash
#
# Run Trivy + Grype against one image tag and write a result JSON.
#
# Usage: scan.sh <image-ref> <image-key> <out-dir>
#
#   image-ref   Full Docker Hub reference, e.g. conduktor/conduktor-gateway:3.6.0
#   image-key   Directory key under data/, e.g. gateway
#   out-dir     Root output directory. File written to <out-dir>/<image-key>/<version>.json
#
# Requires: trivy, grype, jq
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "Usage: $0 <image-ref> <image-key> <out-dir>" >&2
  exit 2
fi

IMAGE_REF="$1"   # e.g. conduktor/conduktor-gateway:3.6.0
IMAGE_KEY="$2"   # e.g. gateway
OUT_DIR="$3"

if [[ "${IMAGE_REF}" != *:* ]]; then
  echo "ERROR: image-ref must include a tag (e.g. conduktor/conduktor-gateway:1.2.3)" >&2
  exit 2
fi

# Normalise: ensure docker.io prefix for consistency in the output JSON
FULL_REF="docker.io/${IMAGE_REF#docker.io/}"

# Extract version from tag (everything after the last colon)
VERSION="${IMAGE_REF##*:}"

DEST="${OUT_DIR}/${IMAGE_KEY}"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

TRIVY_OUT="${WORK}/trivy.json"
GRYPE_OUT="${WORK}/grype.json"

echo "Scanning ${FULL_REF} with Trivy..." >&2
trivy image \
  --format json \
  --output "${TRIVY_OUT}" \
  --ignore-unfixed \
  --severity CRITICAL,HIGH,MEDIUM,LOW \
  --vuln-type os,library \
  --scanners vuln \
  --detection-priority comprehensive \
  --exit-code 0 \
  "${FULL_REF}"

echo "Scanning ${FULL_REF} with Grype..." >&2
grype "${FULL_REF}" \
  --output json \
  --file "${GRYPE_OUT}" \
  --fail-on none

SCANNED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

mkdir -p "${DEST}"
jq -n \
  --arg scanned_at "${SCANNED_AT}" \
  --arg image "${FULL_REF}" \
  --slurpfile trivy "${TRIVY_OUT}" \
  --slurpfile grype "${GRYPE_OUT}" \
  '{scanned_at: $scanned_at, image: $image, trivy: $trivy[0], grype: $grype[0]}' \
  > "${DEST}/${VERSION}.json"

echo "Written: ${DEST}/${VERSION}.json" >&2
