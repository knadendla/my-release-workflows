#!/usr/bin/env bash
# Lists the image version of every component an environment deploys, as a markdown table.
#
# Usage: deploy-versions.sh <components-file> <variant>
#
# Environment:
#   MATRIX   JSON array of the components this run built (plan-builds.sh output), "[]" if none
#   VERSION  version tag this run gave its images (e.g. rc-b42-1a2b3c4 or v2026.12.26-42)
#   GH_TOKEN, REPO  to read releases: a component that was not built deploys :baseline, whose
#            version is in the newest release whose notes have a "| <component> | `<image>` |" row
#
# The "branch" variant deploys built components at VERSION and the rest at baseline; the
# "baseline" variant deploys every component at baseline.

set -euo pipefail

components_file="$1" variant="$2"
: "${MATRIX:=[]}" "${VERSION:=}"

releases=$(gh release list --repo "$REPO" --limit 50 --json tagName --jq '.[].tagName' 2> /dev/null || true)
cache=$(mktemp -d)
trap 'rm -rf "$cache"' EXIT

released_version() {
  local name="$1" release ref
  for release in $releases; do
    [ -f "$cache/$release" ] || gh release view "$release" --repo "$REPO" --json body --jq .body > "$cache/$release"
    ref=$(grep -m1 "^| $name | \`" "$cache/$release" | cut -d'`' -f2 || true)
    if [ -n "$ref" ]; then
      echo "${ref##*:} (release $release)"
      return
    fi
  done
  echo "baseline (no release lists it yet)"
}

echo "| Component | Version deployed | Source |"
echo "| --- | --- | --- |"
while read -r name _; do
  [[ -z "${name:-}" || "$name" == \#* ]] && continue
  built=$(jq -r --arg n "$name" '.[] | select(.name == $n) | .baseline_ref' <<< "$MATRIX")
  if [ "$variant" != "baseline" ] && [ -n "$built" ] && [ -n "$VERSION" ]; then
    versioned="${built/:baseline/:$VERSION}"
    echo "| $name | \`${versioned##*:}\` | built from this commit |"
  else
    echo "| $name | \`$(released_version "$name")\` | latest baseline |"
  fi
done < "$components_file"
