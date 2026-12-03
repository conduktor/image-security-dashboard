#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN_SH="${SCRIPT_DIR}/../scan.sh"

pass() { printf 'PASS %s\n' "$1"; }
fail() { printf 'FAIL %s: %s\n' "$1" "$2"; exit 1; }

# Stub trivy so tests don't hit the network
stub_trivy() {
  mkdir -p "${BATS_TMPDIR:-/tmp}/stubs"
  cat > "${BATS_TMPDIR:-/tmp}/stubs/trivy" <<'EOF'
#!/usr/bin/env bash
# Write minimal valid trivy JSON to the --output path
output=""
while [[ $# -gt 0 ]]; do
  case "$1" in --output) output="$2"; shift 2;; *) shift;; esac
done
echo '{"SchemaVersion":2,"Results":[]}' > "${output}"
EOF
  chmod +x "${BATS_TMPDIR:-/tmp}/stubs/trivy"
}

# Stub grype
stub_grype() {
  cat > "${BATS_TMPDIR:-/tmp}/stubs/grype" <<'EOF'
#!/usr/bin/env bash
# Write minimal valid grype JSON to file via --file flag
output=""
while [[ $# -gt 0 ]]; do
  case "$1" in --file) output="$2"; shift 2;; *) shift;; esac
done
echo '{"matches":[]}' > "${output:-/dev/null}"
EOF
  chmod +x "${BATS_TMPDIR:-/tmp}/stubs/grype"
  export PATH="${BATS_TMPDIR:-/tmp}/stubs:${PATH}"
}

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

stub_trivy
stub_grype
export PATH="${BATS_TMPDIR:-/tmp}/stubs:${PATH}"

# Test: output file is created with required keys
OUT="${TMPDIR}/out"
mkdir -p "${OUT}"
bash "${SCAN_SH}" "conduktor/conduktor-gateway:3.6.0" "gateway" "${OUT}"

JSON="${OUT}/gateway/3.6.0.json"
[ -f "${JSON}" ] || fail "output file exists" "not found: ${JSON}"
pass "output file exists"

for key in scanned_at image trivy grype; do
  jq -e ".${key}" "${JSON}" > /dev/null || fail "has key ${key}" "missing"
  pass "has key ${key}"
done

IMAGE="$(jq -r '.image' "${JSON}")"
[ "${IMAGE}" = "docker.io/conduktor/conduktor-gateway:3.6.0" ] || \
  fail "image field" "got ${IMAGE}"
pass "image field correct"
