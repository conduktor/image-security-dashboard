#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PUBLISH_SH="${SCRIPT_DIR}/../publish.sh"

pass() { printf 'PASS %s\n' "$1"; }
fail() { printf 'FAIL %s: %s\n' "$1" "$2"; exit 1; }

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

# Set up a bare repo to act as the remote
BARE="${TMPDIR}/bare.git"
git init --bare -q "${BARE}"

# Create src data
SRC="${TMPDIR}/src"
mkdir -p "${SRC}/data/gateway"
echo '{"scanned_at":"2026-12-03T10:00:00Z","image":"docker.io/conduktor/conduktor-gateway:3.6.0","trivy":{},"grype":{}}' \
  > "${SRC}/data/gateway/3.6.0.json"

# --- Test 1: first publish creates badges branch with the file ---
bash "${PUBLISH_SH}" "${SRC}/data/gateway" "gateway" "file://${BARE}"

# Clone the badges branch to verify
VERIFY="${TMPDIR}/verify"
git clone --quiet --branch badges "file://${BARE}" "${VERIFY}" 2>/dev/null
[ -f "${VERIFY}/data/gateway/3.6.0.json" ] || fail "first publish" "file not found in badges branch"
pass "first publish creates file on badges branch"

# --- Test 2: second publish with no change is a no-op (no new commit) ---
COMMIT1="$(git -C "${VERIFY}" rev-parse HEAD)"
bash "${PUBLISH_SH}" "${SRC}/data/gateway" "gateway" "file://${BARE}"
git -C "${VERIFY}" fetch --quiet origin
git -C "${VERIFY}" reset --hard --quiet origin/badges
COMMIT2="$(git -C "${VERIFY}" rev-parse HEAD)"
[ "${COMMIT1}" = "${COMMIT2}" ] || fail "no-op on unchanged data" "commit changed: ${COMMIT1} → ${COMMIT2}"
pass "no-op when data unchanged"

# --- Test 3: a second image's data is preserved when gateway is re-published ---
mkdir -p "${SRC}/data/console"
echo '{"scanned_at":"2026-12-03T10:00:00Z","image":"docker.io/conduktor/conduktor-console:1.52.1","trivy":{},"grype":{}}' \
  > "${SRC}/data/console/1.52.1.json"
bash "${PUBLISH_SH}" "${SRC}/data/console" "console" "file://${BARE}"

# Now re-publish gateway with an updated file
echo '{"scanned_at":"2026-12-03T13:00:00Z","image":"docker.io/conduktor/conduktor-gateway:3.6.0","trivy":{},"grype":{}}' \
  > "${SRC}/data/gateway/3.6.0.json"
bash "${PUBLISH_SH}" "${SRC}/data/gateway" "gateway" "file://${BARE}"

git -C "${VERIFY}" fetch --quiet origin
git -C "${VERIFY}" reset --hard --quiet origin/badges
[ -f "${VERIFY}/data/console/1.52.1.json" ] || fail "console preserved" "console data missing after gateway re-publish"
pass "other image data preserved after partial update"

GATEWAY_TS="$(jq -r '.scanned_at' "${VERIFY}/data/gateway/3.6.0.json")"
[ "${GATEWAY_TS}" = "2026-12-03T13:00:00Z" ] || fail "gateway updated" "got ${GATEWAY_TS}"
pass "gateway data updated after re-publish"
