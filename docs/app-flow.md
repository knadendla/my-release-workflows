# The end-to-end app flow

`.github/workflows/app-flow.yml` is the end-to-end flow every app repo runs
(retail-store-sample-app, microservices-demo, opentelemetry-demo). Each app keeps a small
`end-to-end-app-flow.yaml` with its triggers and settings and calls this workflow at `@main`, so
what is merged to `main` here reaches every app on its next run.

## Modules

`app-flow.yml` is the master: it only wires the stages together. Each stage is its own reusable
workflow, and each module runs its scripts from `scripts/flow/`, checked out from the same
repository and commit as the module itself (`job.workflow_repository`, `job.workflow_sha`), so one
run uses one commit of `main` throughout, even if `main` moves while it runs.

| Stage                    | Module                      | Runs                                     | Scripts                                       |
| ------------------------ | --------------------------- | ---------------------------------------- | --------------------------------------------- |
| 1. Plan                  | `flow-plan.yml`             | once                                     | `gates.py`, `plan-builds.sh`                  |
| 2. Unit tests            | `flow-unit-tests.yml`       | per changed component                    | the app's `unit-tests.sh`                     |
| 3. Build and store       | `flow-build.yml`            | per changed component                    | docker build, or the app's build script       |
| 4. CVE scan              | `flow-scan.yml`             | per changed component                    | `cve-counts.sh`, `cve-gate.sh`                |
| 5. Version the images    | `flow-version.yml`          | once                                     |                                               |
| 6. Report to Linear      | `report-cves-to-linear.yml` | per component, and once for GitHub alerts | `cve-report.py`, `linear-sync.py`             |
| 7. Launch                | `flow-launch.yml`           | per environment variant                  | `deploy-versions.sh`                          |
| 8. Gates                 | `flow-gate.yml`             | per gate and variant                     | `run-gate.sh`, `pass-rate.sh`, `linear-gate.sh` |
| 9. Finish (baseline)     | `flow-release.yml`          | baseline branch                          | `release-notes.sh`                            |
| 9. Finish (pull request) | `flow-merge.yml`            | pull requests: ready to merge, approval, merge | `ready-to-merge.sh`                     |
| 10. End environment      | `flow-end-environment.yml`  | per variant, when environments are not kept |                                            |
| 10. Flow summary         | `flow-summary.yml`          | always                                   | `flow-summary.sh`                             |

Modules hand data to each other through Plan's outputs and these artifacts:
`cve-<component>` (scan → Report to Linear), `env-launch-<variant>` (Launch → Gates, Finish, End
environment) and `gate-<variant>-<slug>` (Gates → Finish, Flow summary).

To reorder independent stages, change the `needs:` lists in `app-flow.yml`, keeping each artifact
produced before the stage that reads it. To add a stage, write a `flow-<stage>.yml` module with a
`workflow_call` trigger, call it from the master, and give the calling job the token permissions
its jobs need (a module can only lower them). `tests/test_flow_workflows.py` checks the wiring:
inputs, secrets, needs, outputs, permissions and scripts.

## Stages

Pushes to the baseline branch and pull requests run the same numbered stages, left to right. Inside
a stage every component or gate is its own job, so they run side by side as parallel lines. The
last stage, **9. Finish**, releases on the baseline branch and merges a pull request; a merge starts
the baseline run, so every merged change ends in a release.

```mermaid
flowchart LR
  p[1. Plan]
  subgraph s2[2. Unit tests]
    u1[ui] ~~~ u2[cart] ~~~ u3[...]
  end
  subgraph s3[3. Build and store]
    b1[ui] ~~~ b2[cart] ~~~ b3[...]
  end
  subgraph s4[4. CVE scan]
    c1[ui] ~~~ c2[cart] ~~~ c3[...]
  end
  v[5. Version the images]
  subgraph s6[6. Report to Linear]
    l1[ui] ~~~ l2[cart] ~~~ l3[GitHub alerts]
  end
  la[7. Launch]
  subgraph s8[8. Gates]
    g0[New CVEs] ~~~ g1[UI tests] ~~~ g2[API tests] ~~~ g3[New vulnerable dependencies] ~~~ g4[Open security issues]
  end
  subgraph s9[9. Finish]
    r[release<br/>baseline branch]
    m{ready to merge<br/>pull request} -->|pass| mg[merge]
    m -->|hold| ap[approval] -->|approved| mg
    m -->|fail| x[blocked]
  end
  p --> s2 --> s3 --> s4 --> v --> s6 --> la --> s8
  s8 -->|demo-baseline-v1| r
  s8 -->|pull request| m
  mg -.->|starts the baseline run, which releases it| p
```

| Stage               | Jobs (one line each)                                   | What happens                                                                           | Baseline branch | Pull request |
| ------------------- | ------------------------------------------------------ | -------------------------------------------------------------------------------------- | --------------- | ------------ |
| 1. Plan             | 1. Plan                                                | which components changed (all with `rebuild_all`); the version; reads the gates file   | ✅              | ✅           |
| 2. Unit tests       | 2. Unit tests (`<component>`)                          | the app's `.github/scripts/unit-tests.sh`; a failure stops the flow                    | ✅              | ✅           |
| 3. Build and store  | 3. Build and store (`<component>`)                     | image pushed to GHCR                                                                   | ✅              | ✅           |
| 4. CVE scan         | 4. CVE scan (`<component>`)                            | Trivy report, named after the version; records new CVEs for the gate, never fails     | ✅              | ✅           |
| 5. Version          | 5. Version the images                                  | `v<date>-<run>` on the baseline branch, `rc-b<run>-<sha>` on pull requests             | ✅              | ✅           |
| 6. Report to Linear | 6. Report to Linear (`<component>`, GitHub alerts)     | each component's scan to its Linear issue, with the version                            | updates Linear  | preview only |
| 7. Launch           | 7. Launch (`branch`)                                   | Torque environment, latest version of every component                                  | ✅              | ✅           |
| 8. Gates            | 8. Gate: `<name>`                                      | one job per gate in `.github/flow/gates.yml` (see Gates)                               | ✅              | ✅           |
| 9. Finish           | 9. Finish: release / ready to merge / approval / merge | **release**: images become `:baseline` + GitHub Release; **merge**: the decision below | release         | merge        |
| 10.                 | 10. End environment, 10. Flow summary                  | ends environments after Finish unless `KEEP_ENVIRONMENTS=true`; one table of stages    | ✅              | ✅           |

On a pull request Report to Linear only shows what would change: an unmerged change must not
rewrite or close the baseline's issues. The CVE scan only scans: every image gets its version and
its Linear report, and the **New CVEs** gate decides with the other gates in stage 8.

Every environment deploys the latest version of each component: the ones the branch changed at
this run's version, every other one at `:baseline`, which is the newest release that lists it.
`scripts/flow/deploy-versions.sh` prints that list in the run summary and the PR comment.

Until Torque is connected (`TORQUE_SPACE` unset) there are two ways to run:

- **kind** (the app passes `kind_deploy_script`): every gate that tests the environment starts a kind
  cluster in its own job, runs the app's deploy script (given `VARIANT`, `IMAGE_REPOSITORY` and
  `TAGS`; it prints the store's URL as its last line), then tests that URL. The tests are real, but
  the environment lives only as long as the job, so nobody can open it by hand.
- **placeholder** (no deploy script): Launch only prints what it would start and the tests record a
  simulated result, which holds a pull request for approval.

Everything else runs for real either way.

## Merging a pull request

9. Finish: ready to merge decides, after the gates:

| Decision | When                                                                             | Then                                                                                               |
| -------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| ✅ pass  | the environment tests met `MIN_PASS_RATE`                                        | **merged automatically**                                                                           |
| ⏸ hold   | tests below the bar, simulated (Torque not connected), or no results             | **waits for approval** on the `merge-approval` environment; approved: merged; rejected: not merged |
| ❌ fail  | unit tests, build or a block gate (e.g. New CVEs) failed                          | not merged; approval cannot override it                                                            |

The pull request gets one comment, updated on every push, with the decision, the environment URL,
the versions deployed, the test results and what blocks it; and the `ready-to-merge` label when it
passes or is approved.

Merge only merges into the baseline branch, from the same repository, and only the commit that
was tested. A merge made with the job token starts no push workflows, so Merge starts the baseline
run itself (with `base_ref`, so it rebuilds what the pull request changed). GitHub does not let
the job token merge changes to workflow files: such pull requests get a comment and are merged by
hand. `AUTO_MERGE=false` turns automatic merging off (the label and comment still come).

## Gates

A gate is a check that can stop a change. Each app lists its gates in **`.github/flow/gates.yml`**;
every gate after Launch runs as its own job, **Gate: <name>**, and the run summary and the pull
request comment show every gate with its result. Unit tests always run first and always block.

```yaml
gates:
  - name: New CVEs
    kind: new-cves # checked in each CVE scan job, decided in stage 8
    severity: CRITICAL,HIGH
    mode: new # new = only CVEs Linear does not track yet; any = every fixable CVE
    on_fail: block
  - name: UI tests
    kind: verification-suite
    types: ui # ui, api or both
    min_pass_rate: 90
    on_fail: hold
```

`on_fail`: **block** — the pull request cannot merge and the baseline branch is not released;
**hold** — the pull request waits for approval on `merge-approval`; **warn** — only reported.
`enabled: false` switches a gate off; `full_scope_only: true` runs it only on manual runs with
`test_scope: all`.

| Kind                   | Checks                                                                                                                          | Settings                                       | Default on_fail |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- | --------------- |
| `new-cves`             | each image: fixable CVEs the component's Linear issue does not list yet                                                         | `severity`, `mode` (new, any)                  | block           |
| `new-dependency-vulns` | dependencies the change adds that have known vulnerabilities (GitHub dependency review against the base)                        | `severity` (critical, high, moderate, low)     | block           |
| `verification-suite`   | the shared verification suite against the environment                                                                           | `types`, `min_pass_rate`                       | hold            |
| `linear`               | open security issues in Linear for the app; a pull request naming one of them (a fix) passes; only warns on the baseline branch | `max_open` (`critical=0,high=5` or `total=10`) | block           |
| `command`              | any command in the app repo, given `APP_URL`, `VARIANT`, `IMAGE_REPOSITORY`, `TAGS`                                             | `run`                                          | hold            |

**No new issues while old ones are fixed:** `new-cves` and `new-dependency-vulns` stop anything
new, on pull requests and on the baseline branch, while what Linear already tracks is worked off.
Everything found is recorded in Linear (Report to Linear), and every scan that changes an issue's
findings adds a comment listing the CVEs that are **new**, **fixed** and **still open**, so each
issue keeps the history of its CVEs until the scan finds none left and labels it `fixed-in-scan`
(closing it is left to your own automation).

An app without a gates file gets gates from its older settings (`MIN_PASS_RATE`,
`CVE_FAIL_SEVERITY`/`CVE_FAIL_MODE`, `LINEAR_MAX_OPEN`, `EXTRA_TESTS_COMMAND`).

The security gates in detail:

**New-CVE gate** (`scripts/flow/cve-gate.sh`): each CVE scan job checks its image against Linear
*before* stage 6 writes the scan there, and records the result; the **New CVEs** gate job in stage 8
reads every component's result and applies `on_fail` (block, or warn), so the scan itself never
stops the flow. Set by the gate's `severity` and `mode` (or `CVE_FAIL_SEVERITY`/`CVE_FAIL_MODE`):

- `CVE_FAIL_MODE=new` (default): a fixable CVE at those severities breaks the build only when the
  component's open Linear issue (`CVE-<APP>-<COMPONENT>`) does not list it yet. What Linear
  already tracks is known work; a change cannot add new ones.
- `CVE_FAIL_MODE=any`: every fixable CVE at those severities breaks the build.

With `on_fail: block`, a pull request is not merged and the baseline branch is not released; either
way the findings are already in Linear (a preview on pull requests), so the next run knows them.
`warn` only reports, which is useful for a first run against an empty Linear project.

**Open-issues gate** (`scripts/flow/linear-gate.sh`, job _Gate: open security issues_, after Test), when the app sets
`LINEAR_MAX_OPEN`, e.g. `critical=0,high=3` (or `total=10`): counts the app's open security issues
in Linear (label `cve-scan`: CVE-, DEP-, CODE-, SECRET- issues) by severity and blocks the merge
above the limits, unless the pull request names one of those issues in its title or branch
(e.g. `fix(catalog): ... (KIS-78)`), so the fixes can merge. On the baseline branch it only warns:
its runs are what release the fixes and close those issues.

Both read Linear with the app's `LINEAR_API_KEY` secret.

## What an app repo has

| File                                           | Purpose                                                                                                                  |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `.github/workflows/end-to-end-app-flow.yaml`   | triggers, manual-run options, the app's settings, `uses: knadendla/my-release-workflows/.github/workflows/app-flow.yml@main` (no `tools_ref`) |
| `.github/scripts/components.txt`               | `<name> <source paths> <image> <blueprint input or ->` per component                                                     |
| `.github/scripts/unit-tests.sh`                | `unit-tests.sh <component>`: the component's unit tests                                                                  |
| `blueprints/<app>.yaml` (+ the files it loads) | the Torque blueprint                                                                                                     |

App-specific inputs of `app-flow.yml`: `app`, `env_prefix`, `blueprint`, `image_template`,
`tag_style`, `shared_paths`, `shared_tag_from`, `shared_tag_input`, `build_context`,
`build_context_overrides`, `build_script`, `dotnet_components`, `torque_timeout`,
`kind_deploy_script`, `extra_tests_command` (see the descriptions in the workflow).

## Settings in each app repo

| Kind        | Name                                                            | Purpose                                                                                 |
| ----------- | --------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Secret      | `TORQUE_TOKEN`                                                  | Torque API token                                                                        |
| Secret      | `LINEAR_API_KEY`                                                | Linear reports, the CVE gate and the open-issues gate                                   |
| Secret      | `SECURITY_ALERTS_TOKEN`                                         | optional: reads Dependabot and secret scanning alerts                                   |
| Variable    | `TORQUE_SPACE`, `TORQUE_AGENT`                                  | Torque space and Kubernetes agent; unset = placeholder launch and test                  |
| Variable    | `TORQUE_HOSTNAME`, `TORQUE_REPOSITORY`                          | optional Torque host and repository name                                                |
| Variable    | `MIN_PASS_RATE`                                                 | % of environment tests that must pass (default 90)                                      |
| Variable    | `CVE_FAIL_SEVERITY`, `CVE_FAIL_MODE`                            | CVE gate (off when the severity is unset; mode `new` by default)                        |
| Variable    | `LINEAR_MAX_OPEN`                                               | open-issues gate limits (off when unset)                                                |
| Variable    | `AUTO_MERGE`                                                    | `false` stops automatic merging                                                         |
| Variable    | `KEEP_ENVIRONMENTS`                                             | `false` ends environments right after the tests (default: they last `duration` minutes) |
| Variable    | `READY_TO_MERGE_LABEL`, `ENV_TESTS_REPOSITORY`, `ENV_TESTS_REF` | optional label name and test suite location                                             |
| Environment | `merge-approval`                                                | its required reviewers approve held pull requests                                       |

## Changing the flow

Change a module or `scripts/flow/` here in a pull request and run `python3 -m unittest discover
-s tests`. The apps call `app-flow.yml@main`, so a change reaches all of them on their next run once
it is merged to `main`: keep `main` releasable, and keep `app-flow.yml`'s inputs backward compatible
(add inputs with defaults; do not rename or remove them while an app passes them).
Jobs show in the app as `Flow / <stage> / <job>`, so the required status check for merging is
`Flow / 9. Finish: merge / ready to merge`.

## Mock app flow

`.github/workflows/mock-app-flow.yml` is a mock of this flow in which every component is its own
independent line, end to end. There is one start and one end; the lines meet nowhere else:

```
Start (1. Plan) ─┬─ ui:    2. Unit tests → 3. Build → 4. CVE scan → 5. Version → 6. Report to Linear → 7. Launch → 8. Gates → 9. Finish → 10. Summary ─┬─ End
                 ├─ cart:  2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10 ─────────────────────────────────────────────────────────────────────────────────────┤
                 └─ …                                                                                                                                 ┘
```

A line is `mock-component-line.yml`, called once per component; each step waits only for the step
before it in the same line, so one component never waits for another. Nothing is built, deployed,
merged or released, and nothing is written to Linear: **4. CVE scan** writes a mock scan report (the
sample CVEs from `tests/fixtures/report-cart.json`, minus any given in `fixed_cves`), and **6. Report
to Linear** runs the real `linear-sync.py` into that component's own in-memory Linear
(`scripts/mock-flow.py sync`), kept in the Actions cache between runs, so each run updates what the
last one created. End shows all the lines' Linear issues as one board. Gates are mocked
as passing.

An app calls it from its own `mock-end-to-end-app-flow.yaml` (run from the Actions tab); it also runs
here from the Actions tab for any app. To see the whole record: run it once (everything is new), again
with `fixed_cves: CVE-2026-118028` (recorded as fixed), and again without (recorded as back);
`reset_linear` starts over.
