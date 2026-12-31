#!/usr/bin/env bash
# Writes the end-to-end flow's summary: one table of every stage and how it ended, then the gates.
#
# Usage: flow-summary.sh <results dir>
#   <results dir>  gate-<variant>-<slug>/gate.json per gate (the gate stage's artifacts)
# Environment:
#   NEEDS          toJSON(needs) of app-flow.yml's summary job: the result of every stage, by job id
#   VERSION, CHANGED, TORQUE_SPACE, GATES, CVE_ON_FAIL, AUTO_MERGE, BASELINE_BRANCH
#   DECISION       the pull request's merge decision (pass, hold, fail), if any
# Prints markdown.

set -eo pipefail

results="${1:?results dir}"

icon() { case "$1" in success) echo "✅ passed";; failure) echo "❌ failed";; cancelled) echo "⏹ cancelled";; *) echo "➖ skipped";; esac; }
result() { jq -r --arg j "$1" '.[$j].result // "skipped"' <<< "$NEEDS"; }
row() { echo "| $1 | $(icon "$(result "$2")") | $3 |"; }
mode="placeholder (Torque not connected)"
[ -n "${KIND_DEPLOY_SCRIPT:-}" ] && mode="kind cluster inside each test job (Torque not connected)"
[ -n "$TORQUE_SPACE" ] && mode="Torque space \`$TORQUE_SPACE\`"
branch="${BASELINE_BRANCH:-the baseline branch}"

echo "## End-to-end app flow"
echo ""
echo "Branch \`${GITHUB_HEAD_REF:-$GITHUB_REF_NAME}\` · event \`$GITHUB_EVENT_NAME\` · changed: \`${CHANGED:-none}\` · version: \`${VERSION:-none}\`"
echo ""
echo "| Stage | Result | Notes |"
echo "| --- | --- | --- |"
row "1. Plan" plan "which components changed; the version; the gates"
row "2. Unit tests" unit-tests "one line per changed component"
row "3. Build and store" build "one line per changed component, pushed to GHCR"
row "4. CVE scan" scan-images "one line per component, with the new-CVE gate"
row "5. Version the images" tag "${VERSION:-no new images}"
row "6. Report to Linear" cve-to-linear "one line per component; a preview on pull requests"
row "6. Report to Linear (GitHub alerts)" alerts-to-linear "Dependabot, CodeQL, secret scanning"
row "7. Launch" launch "$mode"
row "8. Gates" gates "one line per gate, table below"
row "9. Finish: release" release "$branch: images become \`:baseline\`, GitHub Release"
row "9. Finish: merge" merge "pull request: ready to merge${DECISION:+ (decision: $DECISION)}, approval when held, merge"
row "10. End environment" end-environment "when KEEP_ENVIRONMENTS=false"
echo ""
echo "### Gates"
echo ""
echo "| Gate | Kind | On fail | Result |"
echo "| --- | --- | --- | --- |"
echo "| Unit tests | always on | block | $(icon "$(result unit-tests)") |"
if [ -n "$CVE_ON_FAIL" ]; then echo "| New CVEs | new-cves | $CVE_ON_FAIL | $(icon "$(result scan-images)") |"; fi
while read -r g; do
  found=false
  for r in "$results"/gate-*-"$(jq -r .slug <<< "$g")"/gate.json; do
    [ -f "$r" ] || continue
    found=true
    jq -r '"| \(.name)\(if .variant != "branch" then " (\(.variant))" else "" end) | \(.kind) | \(.on_fail) | \(if .simulated then "⏸ simulated" elif .ok then "✅" else "❌" end) \(.detail) |"' "$r"
  done
  $found || jq -r '"| \(.name) | \(.kind) | \(.on_fail) | ➖ did not run |"' <<< "$g"
done < <(jq -c '.[] | select(.kind != "new-cves")' <<< "${GATES:-[]}")
echo ""
echo "Merging: $([ "$AUTO_MERGE" = true ] && echo "automatic when every gate passes" || echo "by hand (\`AUTO_MERGE=false\`)"). Gates are set in the app's \`.github/flow/gates.yml\`."
