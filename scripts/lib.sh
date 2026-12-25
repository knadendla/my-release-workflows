# Shared helpers for the backlog scripts. Source this file; do not run it.
# shellcheck shell=bash

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASELINE_BRANCH="${BASELINE_BRANCH:-demo-baseline-v1}"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m ok\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m !!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merr\033[0m %s\n' "$*" >&2; exit 1; }

# Path of a story file by ID, e.g. FEAT-01 ->
# issues/2-feature-development/retail-store-sample-app/FEAT-01.md
issue_file() {
  local f
  for f in "$DEMO_ROOT"/issues/*/*/"$1".md; do [ -f "$f" ] && { echo "$f"; return 0; }; done
  return 1
}

# App repo a story belongs to: the folder it sits in under its use case.
issue_repo() { basename "$(dirname "$1")"; }

# Local checkout of an app repo, next to this project.
repo_dir() { echo "$DEMO_ROOT/../$1"; }

# owner/repo of origin for a given local checkout, so gh never targets the upstream parent of a fork.
origin_repo_of() {
  git -C "$1" remote get-url origin | sed -E 's#(git@github.com:|https://github.com/)##; s#\.git$##'
}

# Baseline SHA for a given local checkout: BASELINE_SHA, else the tip of the baseline branch.
baseline_sha_of() {
  if [ -n "${BASELINE_SHA:-}" ]; then echo "$BASELINE_SHA"; return; fi
  git -C "$1" rev-parse --verify -q "$BASELINE_BRANCH" \
    || git -C "$1" rev-parse --verify -q "origin/$BASELINE_BRANCH" \
    || die "Cannot resolve $BASELINE_BRANCH in $1. Set BASELINE_SHA."
}
