#!/usr/bin/env bash
# Writes the GitHub Release notes of a baseline run, as markdown, to stdout.
#
# Usage: release-notes.sh
# Environment:
#   MATRIX             Plan's matrix: the components this run built
#   VERSION            the run's version
#   SHA                the commit released
#   SCAN_RESULT        result of the CVE scan stage
#   TORQUE_SPACE       empty while Torque is not connected
#   KIND_DEPLOY_SCRIPT set when, without Torque, the tests ran in a kind cluster in each gate
#   UNIT_TESTS_SCRIPT  the app's unit test script
#   RUN_URL            link to the pipeline run
#
# Each component gets a "| <name> | `<image>:<version>` |" row: deploy-versions.sh reads them to find
# the version of a component's :baseline image, so keep that format.

set -euo pipefail

if [ -n "${TORQUE_SPACE:-}" ]; then
  tests="passed in the Torque environment"
elif [ -n "${KIND_DEPLOY_SCRIPT:-}" ]; then
  tests="passed in a kind cluster inside each test job"
else
  tests="simulated: Torque is not connected yet"
fi

echo "Baseline images built from \`$SHA\` and promoted to \`:baseline\`."
echo ""
echo "- Unit tests: passed (see $UNIT_TESTS_SCRIPT for what each component runs)"
echo "- CVE scan: $SCAN_RESULT (findings are reported to Linear)"
echo "- Environment tests: $tests"
echo ""
echo "| Component | Image |"
echo "| --- | --- |"
jq -r --arg v "$VERSION" '.[] | "| \(.name) | `\(.baseline_ref | sub(":baseline"; ":" + $v))` |"' <<< "$MATRIX"
echo ""
echo "[Pipeline run]($RUN_URL)"
