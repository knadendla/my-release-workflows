#!/usr/bin/env bash
# Decides whether a pull request may merge, from the results of the flow's stages and gates, and
# reports it on the pull request (one comment, updated on every run, and the ready-to-merge label).
#
# Usage: ready-to-merge.sh <results dir>
#   <results dir>  gate-branch-<slug>/gate.json per gate, launch/launch.json and launch/versions.md
#                  (the artifacts of the gate and launch stages)
# Environment:
#   UNIT, BUILD, SCAN, LAUNCH   results of those stages (success, failure, skipped, ...)
#   GATES, CVE_ON_FAIL          Plan's gates (JSON) and the new-cves gate's on_fail
#   AUTO_MERGE                  true when the flow will merge it itself
#   PR, REPO, SHA, LABEL, RUN_URL, DURATION, GH_TOKEN
#
# Decision (written to $GITHUB_OUTPUT as decision and app_url):
#   pass - every gate passed: merged automatically
#   hold - a hold gate failed, a gate was simulated (Torque not connected) or did not run: waits
#          for a reviewer on the merge-approval environment, then merged
#   fail - unit tests, build, or a block gate failed (new CVEs, ...): not merged, no approval can
#          override it; the script exits 1

set -eo pipefail

results="${1:?results dir}"

blockers=() holds=() warnings=()
[ "$UNIT" = "failure" ] && blockers+=("Unit tests failed")
[ "$BUILD" = "failure" ] && blockers+=("Image build failed")
if [ "$SCAN" = "failure" ]; then
  blockers+=("New CVEs: images bring fixable CVEs that Linear does not track yet (see the CVE scan jobs)")
fi
# every gate that runs as a job, from its result file; a gate with no result did not run
while read -r g; do
  slug=$(jq -r .slug <<< "$g") name=$(jq -r .name <<< "$g")
  r=$results/gate-branch-$slug/gate.json
  if [ ! -f "$r" ]; then
    holds+=("$name: did not run (launch: $LAUNCH)")
  elif jq -e .simulated "$r" > /dev/null; then
    holds+=("$name: simulated, Torque is not connected, so a person has to check this change")
  elif ! jq -e .ok "$r" > /dev/null; then
    msg="$name: $(jq -r .detail "$r")"
    case "$(jq -r .on_fail "$r")" in
      block) blockers+=("$msg") ;; hold) holds+=("$msg") ;; *) warnings+=("$msg") ;;
    esac
  fi
done < <(jq -c '.[] | select(.kind != "new-cves")' <<< "${GATES:-[]}")
app_url=$(jq -r '.url // empty' "$results/launch/launch.json" 2> /dev/null || true)
case "$app_url" in http*) ;; *) app_url="" ;; esac

if [ ${#blockers[@]} -gt 0 ]; then decision=fail
elif [ ${#holds[@]} -gt 0 ]; then decision=hold
else decision=pass; fi
{
  echo "decision=$decision"
  echo "app_url=$app_url"
} >> "${GITHUB_OUTPUT:-/dev/stdout}"

expires=$(date -u -d "+${DURATION:-120} minutes" '+%H:%M UTC' 2> /dev/null || echo "its duration")
icon() { case "$1" in success) echo "✅ passed";; failure) echo "❌ failed";; skipped) echo "➖ nothing to check";; *) echo "⏹ $1";; esac; }
{
  echo "<!-- torque-env-report -->"
  case "$decision-$AUTO_MERGE" in
    pass-true) echo "## ✅ Ready to merge: merging automatically" ;;
    pass-*) echo "## ✅ Ready to merge" ;;
    hold-true) echo "## ⏸ Waiting for approval, then merging automatically" ;;
    hold-*) echo "## ⏸ Waiting for approval" ;;
    *) echo "## ❌ Not ready to merge" ;;
  esac
  echo ""
  echo "Commit \`${SHA:0:7}\` · [pipeline run]($RUN_URL)$([ -n "$app_url" ] && echo " · environment: $app_url (up until ~$expires)")"
  echo ""
  echo "| Gate | On fail | Result |"
  echo "| --- | --- | --- |"
  echo "| Unit tests | block | $(icon "$UNIT") |"
  if [ -n "$CVE_ON_FAIL" ]; then echo "| New CVEs | $CVE_ON_FAIL | $(icon "$SCAN") |"; fi
  while read -r g; do
    r=$results/gate-branch-$(jq -r .slug <<< "$g")/gate.json
    if [ -f "$r" ]; then
      jq -r '"| \(.name) | \(.on_fail) | \(if .simulated then "⏸ simulated" elif .ok then "✅" else "❌" end) \(.detail) |"' "$r"
    else
      jq -r '"| \(.name) | \(.on_fail) | ➖ did not run |"' <<< "$g"
    fi
  done < <(jq -c '.[] | select(.kind != "new-cves")' <<< "${GATES:-[]}")
  echo ""
  if [ -f "$results/launch/versions.md" ]; then
    echo "**Versions deployed**"
    echo ""
    cat "$results/launch/versions.md"
    echo ""
  fi
  if [ ${#warnings[@]} -gt 0 ]; then
    echo "**Warnings** (do not stop the merge):"
    for r in "${warnings[@]}"; do echo "- $r"; done
    echo ""
  fi
  if [ ${#blockers[@]} -gt 0 ]; then
    echo ""
    echo "**Blocking:**"
    for r in "${blockers[@]}"; do echo "- $r"; done
  elif [ ${#holds[@]} -gt 0 ]; then
    echo ""
    echo "**Needs approval:**"
    for r in "${holds[@]}"; do echo "- $r"; done
    echo ""
    echo "Try the environment, then approve or reject the **merge-approval** step in the [pipeline run]($RUN_URL)."
  fi
} > comment.md
cat comment.md >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

if [ -n "${PR:-}" ]; then
  # one comment per PR, updated on every run
  id=$(gh api "repos/$REPO/issues/$PR/comments" --paginate \
    --jq '.[] | select(.body | startswith("<!-- torque-env-report -->")) | .id' | tail -1)
  if [ -n "$id" ]; then
    gh api -X PATCH "repos/$REPO/issues/comments/$id" -F body=@comment.md > /dev/null
  else
    gh pr comment "$PR" --repo "$REPO" --body-file comment.md
  fi

  gh label create "$LABEL" --repo "$REPO" --color 0E8A16 \
    --description "Met the end-to-end flow's merge bar, or was approved" 2> /dev/null || true
  if [ "$decision" = pass ]; then
    gh pr edit "$PR" --repo "$REPO" --add-label "$LABEL"
  else
    gh pr edit "$PR" --repo "$REPO" --remove-label "$LABEL" || true
  fi
fi
for r in "${blockers[@]}"; do echo "::error::$r"; done
for r in "${holds[@]}"; do echo "::warning::$r"; done
[ "$decision" != fail ]
