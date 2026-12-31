#!/usr/bin/env bash
# Runs one gate of the end-to-end flow (see gates.py for the kinds) and records its result.
#
# Usage: run-gate.sh <out dir>
# Environment:
#   GATE        the gate, as JSON (from gates.py)
#   VARIANT     branch or baseline (the environment it tests)
#   APP, REPO, EVENT, BASELINE_BRANCH
#   APP_URL, SIMULATED      the launched environment (verification-suite, command)
#   COMPONENTS, SUITE_DIR   verification-suite: components to test, checkout of env-tests
#   BASE_SHA, HEAD_SHA, GH_TOKEN               new-dependency-vulns
#   LINEAR_API_KEY, PR_TEXT                    linear
#   CVE_CHECKS                                 new-cves: dir with cve-check-<component>/result.json
#   IMAGE_REPOSITORY, TAGS                     command
#
# Writes <out dir>/gate.json: {name, kind, on_fail, variant, url, ok, simulated, detail, ...}, prints
# a markdown line, and exits 1 when the gate failed and its on_fail is block or hold (a warn gate
# never fails its job).

set -euo pipefail

out="$1"
mkdir -p "$out"
here=$(cd "$(dirname "$0")" && pwd)
field() { jq -r --arg k "$1" '.[$k] // empty | tostring' <<< "$GATE"; }
name=$(field name) kind=$(field kind) on_fail=$(field on_fail)
ok=true simulated=false detail="" extra='{}'

# on the baseline branch the open-issues gate only warns: its runs release the fixes
[ "$kind" = linear ] && [ "$EVENT" != pull_request ] && on_fail=warn

case "$kind" in
  verification-suite)
    if [ "${SIMULATED:-false}" = true ]; then
      simulated=true detail="Torque is not connected, no environment to test"
    else
      types=$(field types) min=$(field min_pass_rate)
      (
        cd "$SUITE_DIR"
        npm ci --no-audit --no-fund > /dev/null
        [ "$types" != api ] && npx playwright install --with-deps chromium > /dev/null
        RESULTS_DIR="$out" CI=true ./run.sh --repo "$APP" --url "$APP_URL" --components "$COMPONENTS" --types "$types"
      ) 2>&1 | tee "$out/suite.log" >&2 || echo "::warning::Some $name tests failed; scoring the pass rate"
      "$here/pass-rate.sh" "$out/results.json" "$min" "$VARIANT" "$APP_URL" "$out/score.json" > /dev/null || true
      extra=$(cat "$out/score.json")
      ok=$(jq -r .ok <<< "$extra")
      detail=$(jq -r '"\(.rate)% passed (\(.passed + .flaky)/\(.ran), \(.failed) failed), needs \(.min)%"' <<< "$extra")
      # The suite has no $types tests for these components (e.g. only _smoke, which is API-only, when
      # no component changed): nothing to score, so it passes. A suite that crashed still scores 0.
      if [ "$(jq -r .ran <<< "$extra")" = 0 ] && grep -q "No tests found" "$out/suite.log"; then
        ok=true detail="no $types tests for the components under test (${COMPONENTS:-none changed}); nothing to run"
      fi
    fi ;;

  command)
    if [ "${SIMULATED:-false}" = true ]; then
      simulated=true detail="Torque is not connected, no environment to test"
    elif bash -c "$(field run)" > "$out/output.log" 2>&1; then
      detail="passed"
    else
      ok=false detail="failed (exit $?); output in the gate's artifact"
      tail -20 "$out/output.log" >&2
    fi ;;

  linear)
    if [ -z "${LINEAR_API_KEY:-}" ]; then
      ok=false detail="LINEAR_API_KEY is not set in this repository, so Linear cannot be checked"
    else
      # linear-gate.sh: 0 within the limits, 1 over them, anything else could not read Linear
      code=0
      "$here/linear-gate.sh" "$APP" "$(field max_open)" > "$out/report.md" 2> "$out/error.log" || code=$?
      counts=$(grep -E '^\| (critical|high|medium|low|total) ' "$out/report.md" | awk -F'|' '{gsub(/ /,""); printf "%s%s %s", sep, $2, $3; sep=", "}' || true)
      case "$code" in
        0) detail="within $(field max_open) (open: ${counts:-none})" ;;
        1) ok=false detail="over $(field max_open) (open: $counts)"
           [ "$EVENT" != pull_request ] && detail="$detail (baseline branch: warning only)" ;;
        *) ok=false detail="could not read Linear (exit $code): $(tail -1 "$out/error.log" | cut -c1-150)" ;;
      esac
    fi
    cat "$out/report.md" 2> /dev/null >&2 || true ;;

  new-dependency-vulns)
    levels=$(field severity)
    if [ -z "${BASE_SHA:-}" ] || [ "$BASE_SHA" = 0000000000000000000000000000000000000000 ]; then
      detail="no base to compare with (first push of a branch)"
    else
      added=$(gh api "repos/$REPO/dependency-graph/compare/$BASE_SHA...$HEAD_SHA" | jq --arg l "$levels" '
        ($l | split(",")) as $levels
        | [.[] | select(.change_type == "added") | . as $d | .vulnerabilities[]?
           | select(.severity as $s | $levels | index($s))
           | {package: $d.name, version: $d.version, manifest: $d.manifest, severity, id: .advisory_ghsa_id,
              summary: .advisory_summary}] | unique_by(.package, .version, .id)')
      count=$(jq length <<< "$added")
      extra=$(jq -n --argjson a "$added" '{added: $a}')
      if [ "$count" -gt 0 ]; then
        ok=false detail="$count new $levels vulnerabilities from added dependencies"
        jq -r '.[] | "- \(.severity) \(.id) in `\(.package)@\(.version)` (\(.manifest)): \(.summary)"' <<< "$added" >&2
      else
        detail="no added dependency has a known $levels vulnerability"
      fi
    fi ;;

  new-cves)
    shopt -s nullglob
    checks=("${CVE_CHECKS:-cve-check}"/*/result.json)
    if [ ${#checks[@]} -eq 0 ]; then
      detail="no images were built and scanned in this run"
    else
      all=$(jq -s '.' "${checks[@]}")
      extra=$(jq '{components: .}' <<< "$all")
      if jq -e 'any(.error)' <<< "$all" > /dev/null; then
        ok=false detail="could not read Linear for $(jq -r '[.[] | select(.error) | .component] | join(", ")' <<< "$all")"
      elif jq -e 'all(.ok)' <<< "$all" > /dev/null; then
        detail="no new $(field severity) CVEs in $(jq -r 'map(.component) | join(", ")' <<< "$all")"
      else
        ok=false
        detail="new $(field severity) CVEs: $(jq -r '[.[] | select(.ok | not) | "\(.component) (\(.new))"] | join(", ")' <<< "$all"); see the CVE scan jobs"
      fi
    fi ;;

  *) echo "unknown gate kind: $kind" >&2; exit 2 ;;
esac

jq -n --argjson g "$GATE" --argjson x "$extra" --arg name "$name" --arg on_fail "$on_fail" \
  --arg variant "$VARIANT" --arg url "${APP_URL:-}" --argjson ok "$ok" --argjson sim "$simulated" \
  --arg detail "$detail" \
  '$x + {name: $name, slug: $g.slug, kind: $g.kind, on_fail: $on_fail, variant: $variant, url: $url,
         ok: $ok, simulated: $sim, detail: $detail}' > "$out/gate.json"

icon=$([ "$simulated" = true ] && echo "⏸" || { [ "$ok" = true ] && echo "✅" || echo "❌"; })
echo "$icon **$name** ($kind, on fail: $on_fail): $detail"

if [ "$ok" != true ]; then
  [ "$on_fail" = warn ] && { echo "::warning::$name: $detail"; exit 0; }
  echo "::error::$name: $detail"
  exit 1
fi
