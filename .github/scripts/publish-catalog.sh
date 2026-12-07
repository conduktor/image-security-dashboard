#!/usr/bin/env bash
#
# Write catalog.json to the root of the badges branch.
# Skips the commit if the catalog hasn't changed.
#
# Usage: publish-catalog.sh <catalog-file> <remote-url>
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "Usage: $0 <catalog-file> <remote-url>" >&2
  exit 2
fi

CATALOG_FILE="$1"
REMOTE_URL="$2"
BRANCH="badges"

[ -f "${CATALOG_FILE}" ] || { echo "catalog file not found: ${CATALOG_FILE}" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

git -C "${WORK}" init -q -b "${BRANCH}"
git -C "${WORK}" config user.name  "${GIT_USER_NAME:-github-actions[bot]}"
git -C "${WORK}" config user.email "${GIT_USER_EMAIL:-41898282+github-actions[bot]@users.noreply.github.com}"
git -C "${WORK}" remote add origin "${REMOTE_URL}"

if git -C "${WORK}" fetch --depth=1 origin "${BRANCH}" 2>/dev/null; then
  git -C "${WORK}" reset --hard "origin/${BRANCH}"
fi

cp "${CATALOG_FILE}" "${WORK}/catalog.json"

git -C "${WORK}" add catalog.json
if git -C "${WORK}" diff --cached --quiet; then
  echo "catalog unchanged — skipping commit"
  exit 0
fi

git -C "${WORK}" commit -q -m "ci: refresh catalog.json [skip ci]"

# Retry push up to 5 times to handle concurrent badge branch updates
for attempt in 1 2 3 4 5; do
  if git -C "${WORK}" push origin "${BRANCH}"; then
    echo "Published catalog.json to ${BRANCH} branch"
    exit 0
  fi
  echo "Push attempt ${attempt} failed (concurrent update?), retrying..."
  git -C "${WORK}" fetch --depth=1 origin "${BRANCH}"
  git -C "${WORK}" rebase "origin/${BRANCH}"
done
echo "Failed to push after 5 attempts" >&2
exit 1
