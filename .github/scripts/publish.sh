#!/usr/bin/env bash
#
# Merge one image's scan data into the `badges` branch of this repo.
# Only the data/<image-key>/ subdirectory is updated; other images' data
# is left untouched. Commits only if something changed.
#
# Usage: publish.sh <src-data-dir> <image-key> <remote-url>
#
#   src-data-dir  Path to the data/<image-key>/ directory to publish
#   image-key     e.g. gateway — determines the destination path data/gateway/
#   remote-url    Authenticated remote URL, e.g.
#                 https://x-access-token:<token>@github.com/conduktor/image-security-dashboard.git
#                 or file:///path/to/bare.git for tests
#
# Env:
#   GIT_USER_NAME   / GIT_USER_EMAIL  (optional) commit author
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "Usage: $0 <src-data-dir> <image-key> <remote-url>" >&2
  exit 2
fi

SRC_DATA_DIR="$1"
IMAGE_KEY="$2"
REMOTE_URL="$3"

BRANCH="badges"
DEST_SUBDIR="data/${IMAGE_KEY}"

[ -d "${SRC_DATA_DIR}" ] || { echo "src-data-dir not found: ${SRC_DATA_DIR}" >&2; exit 2; }
[[ "${IMAGE_KEY}" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "invalid image-key: ${IMAGE_KEY}" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

git -C "${WORK}" init -q -b "${BRANCH}"
git -C "${WORK}" config user.name  "${GIT_USER_NAME:-github-actions[bot]}"
git -C "${WORK}" config user.email "${GIT_USER_EMAIL:-41898282+github-actions[bot]@users.noreply.github.com}"
git -C "${WORK}" remote add origin "${REMOTE_URL}"

# Fetch the existing branch if it exists; on first run stay on the orphan branch.
if git -C "${WORK}" fetch --depth=1 origin "${BRANCH}" 2>/dev/null; then
  git -C "${WORK}" reset --hard "origin/${BRANCH}"
fi

# Merge scanned files into this image's subdirectory, leaving other versions untouched.
# (rm -rf would wipe versions that weren't included in this run, e.g. when a single
# version is dispatched manually.)
mkdir -p "${WORK}/${DEST_SUBDIR}"
cp -R "${SRC_DATA_DIR}/." "${WORK}/${DEST_SUBDIR}/"

git -C "${WORK}" add -A
if git -C "${WORK}" diff --cached --quiet; then
  echo "no changes for ${IMAGE_KEY} — skipping commit"
  exit 0
fi

git -C "${WORK}" commit -q -m "ci: refresh CVE scan results for ${IMAGE_KEY} [skip ci]"

# Push with retry: on conflict, re-fetch latest branch state, re-apply this
# image's directory on top, and try again. No rebase — avoids merge conflicts
# when multiple scan jobs push to the same branch concurrently.
MAX_RETRIES=5
for attempt in $(seq 1 "${MAX_RETRIES}"); do
  if git -C "${WORK}" push origin "${BRANCH}" 2>&1; then
    echo "Published ${IMAGE_KEY} data to ${BRANCH} branch"
    break
  fi
  if [ "${attempt}" -eq "${MAX_RETRIES}" ]; then
    echo "Failed to push after ${MAX_RETRIES} attempts" >&2
    exit 1
  fi
  echo "Push attempt ${attempt} failed (concurrent update?), retrying..."
  sleep $(( attempt * 2 ))
  git -C "${WORK}" fetch --depth=1 origin "${BRANCH}"
  git -C "${WORK}" reset --hard "origin/${BRANCH}"
  mkdir -p "${WORK}/${DEST_SUBDIR}"
  cp -R "${SRC_DATA_DIR}/." "${WORK}/${DEST_SUBDIR}/"
  git -C "${WORK}" add -A
  if git -C "${WORK}" diff --cached --quiet; then
    echo "no changes for ${IMAGE_KEY} after re-fetch — skipping"
    break
  fi
  git -C "${WORK}" commit -q -m "ci: refresh CVE scan results for ${IMAGE_KEY} [skip ci]"
done
