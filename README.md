# Demo todo items

The backlog for the Devin engineering evaluation: every story Devin works on,
grouped by use case and app, the CVE reports the CVE stories come from, and the
scripts that turn stories into GitHub issues.

The tests that verify the work live in
[demo-verification-suite](https://github.com/knadendla/demo-verification-suite).

```
~/cognition-devin-workshop/
├── retail-store-sample-app/  microservices-demo/  opentelemetry-demo/   app forks (branch demo-baseline-v1)
├── demo-verification-suite/      env-tests (Playwright), local test scripts, evidence
└── demo-todo-items/              this repo
    ├── issues/                       in demo order; one folder per app inside each use case
    │   ├── 1-documentation-testing/<app>/   QA-01 … QA-06   (builds the safety net)
    │   ├── 2-feature-development/<app>/     FEAT-01 … FEAT-06
    │   ├── 3-modernization/<app>/           MOD-01 … MOD-10
    │   ├── 4-cve-remediation/<app>/         SEC-01 … SEC-05, CVE-<APP>-<COMPONENT> (generated)
    │   │   ├── <app>/reports/<component>/   Trivy report.md + report.json per baseline image
    │   │   ├── cve-summary.md               counts per app and component
    │   │   └── cve-index.md                 every CVE, where it is, and its fixed version
    │   └── 5-sre-on-call/<app>/             SRE-01 … SRE-06
    ├── scripts/
    │   ├── create-issues.sh          create GitHub issues in each app fork (dry run by default)
    │   ├── new-story.sh ID           create demo/<id> branch in the story's app from the baseline
    │   ├── story-env-tests.py        refresh each story's "Environment tests" section and run
    │   ├── story-code.py             refresh each story's "Code to change" section
    │   ├── cve-scan.sh               scan baseline images with Trivy; update reports and CVE stories
    │   └── cve-report.py, cve-stories.py, cve-images.txt   used by cve-scan.sh
    └── RUN_RECORD_TEMPLATE.md        copy per story run
```

## Stories

Stories live in `issues/<use-case>/<app>/<ID>.md`; the folder name is the app
repo the story (and its GitHub issue) belongs to. Every story has:

- "Code to change": the files to start from, linked on `demo-baseline-v1`.
- "Environment tests": the `demo-verification-suite/env-tests` folders that gate
  its pull request, also added to its regression commands.

After adding a story, run `scripts/story-env-tests.py` (add
`<!-- env-tests: comp1,comp2 -->` to choose the components) and add its files to
`scripts/story-code.py`, which checks every path against the app checkout.
Generated CVE stories get both sections automatically.

`story-env-tests.py` reads the component lists from a `demo-verification-suite`
checkout next to this repo (or `ENV_TESTS_DIR`).

## Run one story

```bash
scripts/create-issues.sh --apply FEAT-01   # issue in the app fork, baseline SHA filled in
```

1. Add the issue to the GitHub Project *Devin Engineering Evaluation*. Set
   Status to Ready.
2. Start a Devin session with the issue URL. Devin creates `demo/feat-01`
   from the baseline, implements the story, runs the regression commands in
   the issue, and opens an unmerged PR against `demo-baseline-v1`.
3. The PR's Torque environment runs the env-tests; verify locally with
   `demo-verification-suite` (`scripts/up.sh --reset`, `scripts/test-all.sh`).
4. Copy `RUN_RECORD_TEMPLATE.md` into the issue or a Project note, fill it in,
   and attach the evidence `summary.md`.

To work a story yourself instead of through Devin, start with
`scripts/new-story.sh FEAT-01`.

## Story backlog and order

| # | Use case | Stories | Runs on |
|---|---|---|---|
| 1 | Documentation and testing | QA-01 to QA-06 | local |
| 2 | Feature development | FEAT-01 to FEAT-06 | local Compose |
| 3 | Modernization | MOD-01 to MOD-10 | local; MOD-07 and MOD-08 need cloud |
| 4 | CVE remediation | SEC-01 to SEC-05, CVE-* | local; SEC-05 needs cloud |
| 5 | SRE on-call | SRE-01 to SRE-06 | cloud (EKS workshop) |

### Why documentation and testing go first

Every later story is judged by "existing tests still pass". At the original
baseline those tests have gaps: catalog runs no unit tests, checkout has no unit
specs, and the e2e suite skips search. QA stories close those gaps first, so
feature, modernization and CVE changes are checked against a stronger safety net.

Story PRs normally stay unmerged, so QA is the one exception:

1. Run QA-01 to QA-04 (and QA-06 if you want CI) against `demo-baseline-v1`.
2. Review each PR. Merge only the accepted ones into a new `demo-baseline-v2`
   branch, rerun the tests and push it.
3. Start every later story from it:
   `BASELINE_BRANCH=demo-baseline-v2 scripts/create-issues.sh --apply FEAT-01`.

Stories labelled `needs-cloud-env` cannot be validated on Docker Desktop. Run
them in the approved EKS test environment (guide section 9).

## CVE reports and stories

The `CVE scan` workflow (every 6 hours, or run it manually) scans each app's
`baseline` images with Trivy, rescanning only images whose digest changed since
the last report, and proposes the results for `issues/4-cve-remediation/` as a pull
request from the `cve-reports` branch (main stays protected; you review and merge):
per-component reports, `cve-summary.md`, `cve-index.md`, and a generated story
`CVE-<APP>-<COMPONENT>.md` for every component with fixable critical or high
CVEs. `scripts/create-issues.sh --apply CVE-RETAIL-CART` turns one into an issue
for Devin. Stories for components that become clean are removed on the next scan.
Run `scripts/cve-scan.sh` to do the same locally (needs Docker).

The workflow checks out `knadendla/demo-verification-suite` (override with the
`VERIFICATION_SUITE_REPOSITORY` variable) for the stories' env-tests sections.
