# The end-to-end app flow

`.github/workflows/app-flow.yml` is the end-to-end flow every app repo runs
(retail-store-sample-app, microservices-demo, opentelemetry-demo). Each app keeps a small
`end-to-end-app-flow.yaml` with its triggers and settings and calls this workflow, pinned to a
commit of this repo; the scripts it runs are in `scripts/flow/`.

## Stages

| # | Job | Runs on | What happens |
| --- | --- | --- | --- |
| 1 | Plan | always | which components changed since the base (all with `rebuild_all`, or with no baseline image yet) |
| 2 | Unit tests (`<component>`) | changed components | the app's `.github/scripts/unit-tests.sh`; a failure stops the flow |
| 3 | Build and store (`<component>`) | changed components | image pushed to GHCR (docker build, or the app's build script) |
| 4 | CVE scan (`<component>`) | changed components | Trivy report (`cve-<component>` artifact) and the **CVE gate** |
| 4b | Linear check | pull requests | open security issues in Linear within the app's limits (**Linear check**) |
| 5 | Version the images | when images were built | `v<date>-<run>` on the baseline branch, `rc-b<run>-<sha>` on pull requests |
| 6 | Launch (`branch`) | always | Torque environment from this branch, latest version of every component |
| 7 | Test (`branch`) | always | verification suite against the environment URL, scored against `MIN_PASS_RATE` |
| 8 | Report to Linear (`<component>`, GitHub alerts) | baseline branch | each component's scan to its own Linear issue, after the test passed |
| 9 | Promote and release | baseline branch | images become `:baseline`, GitHub Release |
| 9 | Ready to merge → Approval → Merge | pull requests | the merge decision, below |
| | Flow summary | always | one table on the run page with every stage and its result |

Every environment deploys the latest version of each component: the ones the branch changed at
this run's version, every other one at `:baseline`, which is the newest release that lists it.
`scripts/flow/deploy-versions.sh` prints that list in the run summary and the PR comment.

Until Torque is connected (`TORQUE_SPACE` unset), Launch only prints what it would start and Test
records a simulated pass; everything else runs for real.

## Merging a pull request

Ready to merge decides, after the test:

| Decision | When | Then |
| --- | --- | --- |
| ✅ pass | the environment tests met `MIN_PASS_RATE` | **merged automatically** |
| ⏸ hold | tests below the bar, simulated (Torque not connected), or no results | **waits for approval** on the `merge-approval` environment; approved: merged; rejected: not merged |
| ❌ fail | unit tests, build or CVE gate failed, or the Linear check is over its limits | not merged; approval cannot override it |

The pull request gets one comment, updated on every push, with the decision, the environment URL,
the versions deployed, the test results and what blocks it; and the `ready-to-merge` label when it
passes or is approved.

Merge only merges into the baseline branch, from the same repository, and only the commit that
was tested. A merge made with the job token starts no push workflows, so Merge starts the baseline
run itself (with `base_ref`, so it rebuilds what the pull request changed). GitHub does not let
the job token merge changes to workflow files: such pull requests get a comment and are merged by
hand. `AUTO_MERGE=false` turns automatic merging off (the label and comment still come).

## Security gates

**CVE gate** (`scripts/flow/cve-gate.sh`, in each CVE scan job), when the app sets
`CVE_FAIL_SEVERITY`, e.g. `CRITICAL,HIGH`:

- `CVE_FAIL_MODE=new` (default): a fixable CVE at those severities breaks the build only when the
  component's open Linear issue (`CVE-<APP>-<COMPONENT>`) does not list it yet. What Linear
  already tracks is known work; a change cannot add new ones.
- `CVE_FAIL_MODE=any`: every fixable CVE at those severities breaks the build.

On a pull request the PR is blocked and the comment lists the new CVE ids. On the baseline branch
the release stops and the findings go to Linear at once, so the next run knows them.

**Linear check** (`scripts/flow/linear-gate.sh`, pull requests only), when the app sets
`LINEAR_MAX_OPEN`, e.g. `critical=0,high=3` (or `total=10`): counts the app's open security issues
in Linear (label `cve-scan`: CVE-, DEP-, CODE-, SECRET- issues) by severity and blocks the merge
above the limits, unless the pull request names one of those issues in its title or branch
(e.g. `fix(catalog): ... (KIS-78)`), so the fixes can merge. It never runs on the baseline branch,
whose runs are what close those issues.

Both read Linear with the app's `LINEAR_API_KEY` secret.

## What an app repo has

| File | Purpose |
| --- | --- |
| `.github/workflows/end-to-end-app-flow.yaml` | triggers, manual-run options, the app's settings, `uses: knadendla/demo-todo-items/.github/workflows/app-flow.yml@<sha>` |
| `.github/scripts/components.txt` | `<name> <source paths> <image> <blueprint input or ->` per component |
| `.github/scripts/unit-tests.sh` | `unit-tests.sh <component>`: the component's unit tests |
| `blueprints/<app>.yaml` (+ the files it loads) | the Torque blueprint |
| `.github/workflows/security-to-linear.yaml` | the daily rescan of the `:baseline` images and GitHub alerts to Linear |

App-specific inputs of `app-flow.yml`: `app`, `env_prefix`, `blueprint`, `image_template`,
`tag_style`, `shared_paths`, `shared_tag_from`, `shared_tag_input`, `build_context`,
`build_context_overrides`, `build_script`, `dotnet_components`, `torque_timeout`,
`extra_tests_command` (see the descriptions in the workflow).

## Settings in each app repo

| Kind | Name | Purpose |
| --- | --- | --- |
| Secret | `TORQUE_TOKEN` | Torque API token |
| Secret | `LINEAR_API_KEY` | Linear reports, the CVE gate and the Linear check |
| Secret | `SECURITY_ALERTS_TOKEN` | optional: reads Dependabot and secret scanning alerts |
| Variable | `TORQUE_SPACE`, `TORQUE_AGENT` | Torque space and Kubernetes agent; unset = placeholder launch and test |
| Variable | `TORQUE_HOSTNAME`, `TORQUE_REPOSITORY` | optional Torque host and repository name |
| Variable | `MIN_PASS_RATE` | % of environment tests that must pass (default 90) |
| Variable | `CVE_FAIL_SEVERITY`, `CVE_FAIL_MODE` | CVE gate (off when the severity is unset; mode `new` by default) |
| Variable | `LINEAR_MAX_OPEN` | Linear check limits (off when unset) |
| Variable | `AUTO_MERGE` | `false` stops automatic merging |
| Variable | `KEEP_ENVIRONMENTS` | `false` ends environments right after the tests (default: they last `duration` minutes) |
| Variable | `READY_TO_MERGE_LABEL`, `ENV_TESTS_REPOSITORY`, `ENV_TESTS_REF` | optional label name and test suite location |
| Environment | `merge-approval` | its required reviewers approve held pull requests |

## Changing the flow

Change `app-flow.yml` or `scripts/flow/` here, then move each app's `uses:` line and `tools_ref`
to the new commit; an app only gets a change when its pin moves. Jobs show in the app as
`Flow / <stage>`, so a required status check is `Flow / Ready to merge`.
