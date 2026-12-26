# Demo todo items

The backlog for the Devin engineering evaluation lives in **Linear**
([workspace](https://linear.app/kishore-nadendla), team **KIS**). Issues are written there and Devin
works them from there.

This repo keeps the security issues in Linear up to date: everything found in the app repos becomes
an issue in the repo's Linear project, is updated as findings change, and is closed when they are gone.

| Found by | Linear issue |
|---|---|
| Trivy scan of the container images | `CVE-<APP>-<COMPONENT>`, one per image |
| GitHub Dependabot (vulnerable dependencies) | `DEP-<APP>-<COMPONENT>`, one per manifest (`yarn.lock`, `go.mod`, ...) |
| GitHub code scanning (CodeQL) | `CODE-<APP>-<COMPONENT>`, one per component |
| GitHub secret scanning | `SECRET-<APP>-<NUMBER>`, one per alert, with a link only, never the secret | The tests that verify the work live in
[demo-verification-suite](https://github.com/knadendla/demo-verification-suite).

```
demo-todo-items/
├── scripts/
│   ├── cve-scan.sh                Trivy scan of the images in cve-images.txt -> .cve-work/
│   ├── cve-report.py              used by cve-scan.sh
│   └── linear-sync.py             scan results and GitHub alerts -> Linear issues
├── backlog/                       Linear client, issue text for scans (cve.py) and GitHub alerts
├── .github/workflows/
│   ├── cve-to-linear.yml          daily: scan the baseline images, then sync to Linear
│   └── report-cves-to-linear.yml  called by each app repo when it builds new baseline images
├── RUN_RECORD_TEMPLATE.md         copy per story run
└── tests/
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
| `closed-by-cve-scan` | closed by the scan because a rescan found no fixable CVEs left |
| `needs-cloud-env` | cannot run on Docker Desktop; use the EKS test environment |

Write new QA, feature, modernization, SRE and SEC stories directly in Linear in the repo's
project, with the labels above. Mark what a story depends on as "blocked by".

## CVE scan

The `CVE scan to Linear` workflow runs daily, or from the Actions tab (with a dry-run option). It
scans every image in `scripts/cve-images.txt` with Trivy, then:

- an image with fixable CVEs gets one issue, `CVE-<APP>-<COMPONENT>`, in its repo's project:
  "critical and high" if it has those, otherwise "lower-severity"
- the issue is updated when its CVEs change, closed with a comment when a rescan finds none left,
  and reopened if they come back (only if the scan closed it)
- it relates to the other issues on the same service, and is blocked by the MOD issue when the
  fix needs a major Spring Boot or Node.js upgrade
- an image that fails to scan leaves its issue as it is

### GitHub alerts

The same daily workflow then reads the open Dependabot, code scanning and secret scanning alerts of
the three app repos and syncs them the same way. It needs a `SECURITY_ALERTS_TOKEN` secret: a
fine-grained token for the three app repos with read access to **Dependabot alerts**, **Code
scanning alerts** and **Secret scanning alerts**. Without it this step only warns. Locally:
`scripts/linear-sync.py --github-alerts` (uses your `gh` login).

### From the app repos

Each app repo's `torque-ephemeral` workflow scans the images it builds. When it pushes new
baseline images (a push to `demo-baseline-v1`), it calls `report-cves-to-linear.yml` here with
that run's scan results, which updates the CVE issues for those components right away, in the
same way as the daily scan. Pull request builds never touch Linear. Each app repo needs the
`LINEAR_API_KEY` secret; without it the job only warns.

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
python3 -m unittest discover -s tests   # offline tests
```
