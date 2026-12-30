# My release workflows

The backlog for the Devin engineering evaluation lives in **Linear**
([workspace](https://linear.app/kishore-nadendla), team **KIS**). Issues are written there and Devin
works them from there.

This repo keeps the security issues in Linear up to date: everything found in the app repos becomes
an issue in the repo's Linear project, is updated as findings change, and is labelled `fixed-in-scan` when they are gone (closing it is left to your own automation).

| Found by | Linear issue |
|---|---|
| Trivy scan of the container images | `CVE-<APP>-<COMPONENT>`, one per image |
| GitHub Dependabot (vulnerable dependencies) | `DEP-<APP>-<COMPONENT>`, one per manifest (`yarn.lock`, `go.mod`, ...) |
| GitHub code scanning (CodeQL) | `CODE-<APP>-<COMPONENT>`, one per component |
| GitHub secret scanning | `SECRET-<APP>-<NUMBER>`, one per alert, with a link only, never the secret | The tests that verify the work live in
[demo-verification-suite](https://github.com/knadendla/demo-verification-suite).

```
my-release-workflows/
├── scripts/
│   ├── cve-scan.sh                Trivy scan of the images in cve-images.txt -> .cve-work/
│   ├── cve-report.py              used by cve-scan.sh
│   └── linear-sync.py             scan results and GitHub alerts -> Linear issues
├── backlog/                       Linear client, issue text for scans (cve.py) and GitHub alerts
├── scripts/flow/                  scripts the end-to-end flow's modules run
├── .github/workflows/
│   ├── app-flow.yml               the end-to-end app flow: the master, which calls one module per stage
│   ├── flow-*.yml                 the stage modules (plan, build, scan, ..., merge, summary)
│   ├── cve-to-linear.yml          daily: scan the baseline images, then sync to Linear
│   └── report-cves-to-linear.yml  called by each app repo when it builds new baseline images
├── RUN_RECORD_TEMPLATE.md         copy per story run
└── tests/                         offline tests, including the flow's wiring
```

## Linear

One project per app repo, every story an issue in it: **retail-store-sample-app**,
**microservices-demo**, **opentelemetry-demo**. Each issue's title starts with its story id
(`FEAT-01: Cart quantity limit`), its description has the full story text (requirement, current
behavior, code to change, acceptance criteria, environment tests, instructions), and it has these
labels:

| Label | Meaning |
|---|---|
| `documentation-testing`, `feature-development`, `modernization`, `cve-remediation`, `sre-on-call` | use case |
| `retail-store-sample-app`, `microservices-demo`, `opentelemetry-demo` | app repo |
| `service-cart`, `service-ui`, ... | the service it changes |
| `severity-critical`, `severity-high`, ... | highest CVE severity (CVE issues; also set as priority) |
| `cve-scan` | created and kept up to date by the sync; don't edit by hand |
| `container-scan`, `dependabot`, `code-scanning`, `secret-scanning` | what found it |
| `fixed-in-scan` | a rescan no longer finds it; the sync never closes issues, your own automation does |
| `closed-by-cve-scan` | closed by an earlier version of the sync, which closed issues itself |
| `needs-cloud-env` | cannot run on Docker Desktop; use the EKS test environment |

Write new QA, feature, modernization, SRE and SEC stories directly in Linear in the repo's
project, with the labels above. Mark what a story depends on as "blocked by".

## CVE scan

The `CVE scan to Linear` workflow here runs from the Actions tab (with a dry-run option), for all apps at once. It
scans every image in `scripts/cve-images.txt` with Trivy, then:

- an image with fixable CVEs gets one issue, `CVE-<APP>-<COMPONENT>`, in its repo's project:
  "critical and high" if it has those, otherwise "lower-severity"
- the issue is updated when its CVEs change, labelled `fixed-in-scan` with a comment when a rescan finds none left (never closed),
  and commented on (label taken off) if they come back; the sync never closes or reopens issues
- it relates to the other issues on the same service, and is blocked by the MOD issue when the
  fix needs a major Spring Boot or Node.js upgrade
- it gets one sub-issue per CVE, `<CVE>: Upgrade <package> to <version> in <component>`, under the
  `CVE-<APP>-<COMPONENT>` task (critical and high only, when it has any; at most 50), labelled
  `cve-scan-subtask` and `module-<component>`. Search Linear for a CVE ID to find it in every app and module. A sub-issue gets a comment and `fixed-in-scan`
  when a rescan no longer finds its CVE. Dependabot issues get them too. Each sub-issue keeps a
  **Builds** section (first found, last seen, how many builds found it), updated quietly every
  build, and gets a comment only when its CVE is new, fixed or back
- an image that fails to scan leaves its issue as it is

### From the app repos

Each app repo reports its own findings to its own Linear project through
`report-cves-to-linear.yml` here, so the logic lives in one place:

| In the app repo | When | Reports |
|---|---|---|
| `end-to-end-app-flow` (the shared [`app-flow.yml`](docs/app-flow.md)), jobs `Report to Linear (<component>)` and `Report to Linear (GitHub alerts)` | a run on `demo-baseline-v1` built new images and passed its test | each component's container scan, and the repo's GitHub alerts |

Pull request builds never touch Linear. Each app repo needs secret `LINEAR_API_KEY`, and for
Dependabot and secret scanning alerts `SECURITY_ALERTS_TOKEN`: a fine-grained token on that repo
with read access to **Dependabot alerts** and **Secret scanning alerts** (code scanning alerts are
read with the job's own token). Without a secret the job warns and leaves those issues as they are.
Locally: `scripts/linear-sync.py --reports /nonexistent --github-alerts` (uses your `gh` login).

### Settings

The daily workflow needs repository secret `LINEAR_API_KEY` and variable `LINEAR_TEAM` (`KIS`). Nothing is
committed; the scan reports are kept as a 30-day run artifact.

To run it locally (needs Docker), put the same settings in `.env` at the repo root (git-ignored;
`LINEAR_TOKEN` works for the key):

```bash
scripts/cve-scan.sh                     # -> .cve-work/<repo>/reports/<component>/report.json
scripts/linear-sync.py                  # dry run: what would change in Linear
scripts/linear-sync.py --apply          # do it
scripts/linear-sync.py --reports /nonexistent --github-alerts   # only GitHub's alerts, dry run
scripts/mock-flow.py                    # simulate 4 builds into an in-memory Linear: no build, no account
python3 -m unittest discover -s tests   # offline tests
```

## Lifecycle of a security issue

1. **Found**: the baseline scan or GitHub opens the issue (Todo) in the repo's Linear project.
2. **In Progress / In Review**: put the issue key (e.g. `KIS-88`) in the branch name or PR title;
   Linear's GitHub integration moves the issue and links the PR.
3. **Fixed**: the PR is merged into `demo-baseline-v1`; the pipeline builds, scans and releases.
4. **Fixed in scan**: the scan no longer finds it, so the sync comments and adds `fixed-in-scan`.
   The sync only creates and records: it never closes or reopens an issue. Your own automation
   does. If the findings come back, the sync comments and takes `fixed-in-scan` off.

Closed issues are archived after 1 month (team setting), which keeps the workspace well under the
free plan's 250 issues.

## Access

Only collaborators (the owner) can open issues and pull requests in this repo and the three app
repos: GitHub interaction limits, set to "collaborators only". GitHub caps them at 6 months, so
renew them before **2027-06-26**:

```bash
for r in my-release-workflows retail-store-sample-app microservices-demo opentelemetry-demo; do
  gh api -X PUT repos/knadendla/$r/interaction-limits -f limit=collaborators_only -f expiry=six_months
done
```

