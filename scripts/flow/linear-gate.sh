#!/usr/bin/env bash
# Linear check: breaks the build when an app has more open security issues in Linear than it allows.
#
# Usage: linear-gate.sh <app> <limits>
#   <limits>  comma separated <severity>=<max open issues>, e.g. "critical=0,high=3"; "total=N" caps
#             all of them. Severities: critical, high, medium, low. Empty: the check is off.
#
# Counts the open issues the security sync keeps in the app's Linear project (label cve-scan:
# CVE-*, DEP-*, CODE-*, SECRET-*), by their severity-<level> label.
#
# A pull request that names one of those open issues (e.g. "fix(catalog): ... (KIS-78)" in its
# title or branch, given in PR_TEXT) is let through, so the fixes that bring the count down can merge.
#
# Environment: LINEAR_API_KEY (required), LINEAR_TEAM (default KIS), PR_TEXT (optional).
# Prints a markdown report; exits 1 when a limit is exceeded.

set -euo pipefail

app="${1:?app}" limits="${2:-}"
team="${LINEAR_TEAM:-KIS}"
if [ -z "$limits" ]; then
  echo "Linear check is off for $app (no limits set)."
  exit 0
fi
: "${LINEAR_API_KEY:?LINEAR_API_KEY is needed for the Linear check}"

query='query($team: String!, $project: String!, $after: String) {
  issues(first: 100, after: $after, filter: {
    team: { key: { eq: $team } }, project: { name: { eq: $project } },
    labels: { name: { eq: "cve-scan" } }, state: { type: { nin: ["completed", "canceled"] } } }) {
    nodes { identifier title url labels { nodes { name } } }
    pageInfo { hasNextPage endCursor } } }'

issues='[]' after=null
while :; do
  body=$(jq -n --arg q "$query" --arg t "$team" --arg p "$app" --argjson a "$after" \
    '{query: $q, variables: {team: $t, project: $p, after: $a}}')
  page=$(curl -fsS https://api.linear.app/graphql -H "Authorization: $LINEAR_API_KEY" \
    -H 'Content-Type: application/json' -d "$body")
  if jq -e '.errors' <<< "$page" > /dev/null; then
    echo "Linear query failed: $(jq -c '.errors' <<< "$page")" >&2
    exit 2
  fi
  issues=$(jq -c --argjson acc "$issues" '$acc + [.data.issues.nodes[]
    | {id: .identifier, title, url, severity: ([.labels.nodes[].name | select(startswith("severity-"))
       | ltrimstr("severity-")][0] // "unknown")}]' <<< "$page")
  [ "$(jq -r '.data.issues.pageInfo.hasNextPage' <<< "$page")" = true ] || break
  after=$(jq -c '.data.issues.pageInfo.endCursor' <<< "$page")
done

count() { jq --arg s "$1" '[.[] | select($s == "total" or .severity == $s)] | length' <<< "$issues"; }

echo "### Linear check: $app"
echo ""
echo "| Severity | Open issues | Allowed | |"
echo "| --- | --- | --- | --- |"
over=()
IFS=',' read -r -a rules <<< "$limits"
for rule in "${rules[@]}"; do
  sev=$(tr -d ' ' <<< "${rule%%=*}" | tr '[:upper:]' '[:lower:]') max=$(tr -d ' ' <<< "${rule#*=}")
  open=$(count "$sev")
  if [ "$open" -gt "$max" ]; then mark="❌ over"; over+=("$sev: $open open, $max allowed"); else mark="✅"; fi
  echo "| $sev | $open | $max | $mark |"
done
echo ""

if [ ${#over[@]} -eq 0 ]; then
  echo "Within the limits."
  exit 0
fi

fixes=$(jq -r --arg text "${PR_TEXT:-}" '.[] | select(.id as $id | $text | test("\\b" + $id + "\\b"; "i")) | .id' <<< "$issues")
if [ -n "$fixes" ]; then
  echo "Over the limits, but this change names open security issue(s) $(tr '\n' ' ' <<< "$fixes"): let through as a fix."
  exit 0
fi

echo "**Over the limits:** $(IFS=';'; echo "${over[*]}")"
echo ""
echo "Open security issues:"
echo ""
jq -r 'sort_by({"critical":0,"high":1,"medium":2,"low":3}[.severity] // 9) | .[] | "- [\(.id)](\(.url)) \(.severity): \(.title)"' <<< "$issues" | head -30
exit 1
