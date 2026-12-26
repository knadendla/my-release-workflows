# Demo todo items

The backlog for the Devin engineering evaluation lives in **Jira**, project **DDTI**
([board](https://nadendlakishore.atlassian.net/jira/software/projects/DDTI/boards/3/backlog)).
Stories are written there and Devin works them from there.

This repo does one thing: a daily **CVE scan** of each app's baseline images that keeps the CVE
Stories in Jira up to date. The tests that verify the work live in
[demo-verification-suite](https://github.com/knadendla/demo-verification-suite).

```
demo-todo-items/
├── scripts/
│   ├── cve-scan.sh                Trivy scan of the images in cve-images.txt -> .cve-work/
│   ├── cve-report.py              used by cve-scan.sh
│   └── jira-sync.py               scan results -> Jira Stories
├── backlog/                       Jira client, Markdown -> Jira text, CVE story text
├── .github/workflows/cve-to-jira.yml   daily: scan, then sync to Jira
├── RUN_RECORD_TEMPLATE.md         copy per story run
└── tests/
```

## Jira

One Epic per app repo, every story a Story under it:
[DDTI-1](https://nadendlakishore.atlassian.net/browse/DDTI-1) retail-store-sample-app,
[DDTI-2](https://nadendlakishore.atlassian.net/browse/DDTI-2) microservices-demo,
[DDTI-3](https://nadendlakishore.atlassian.net/browse/DDTI-3) opentelemetry-demo.

Each Story has the full story text (requirement, current behavior, code to change, acceptance
criteria, environment tests, instructions) and these labels:

| Label | Meaning |
|---|---|
| `documentation-testing`, `feature-development`, `modernization`, `cve-remediation`, `sre-on-call` | use case |
| `retail-store-sample-app`, `microservices-demo`, `opentelemetry-demo` | app repo |
| `service-cart`, `service-ui`, ... | the service it changes |
| `severity-critical`, `severity-high`, ... | highest CVE severity (CVE Stories) |
| `cve-scan` | created and kept up to date by the CVE scan; don't edit by hand |
| `needs-cloud-env` | cannot run on Docker Desktop; use the EKS test environment |

Write new QA, feature, modernization, SRE and SEC stories directly in Jira under the repo's Epic,
with the labels above. Link a Story to the ones it depends on ("is blocked by").

## CVE scan

The `CVE scan to Jira` workflow runs daily, or from the Actions tab (with a dry-run option). It scans
every image in `scripts/cve-images.txt` with Trivy, then:

- an image with fixable CVEs gets one Story, `CVE-<APP>-<COMPONENT>`, under its repo's Epic:
  "critical and high" if it has those, otherwise "lower-severity"
- the Story is updated when its CVEs change, closed with a comment when a rescan finds none left,
  and reopened if they come back
- it "relates to" the other Stories on the same service, and "is blocked by" the MOD Story when the
  fix needs a major Spring Boot or Node.js upgrade
- an image that fails to scan leaves its Story as it is

It needs repository secrets `JIRA_EMAIL` and `JIRA_API_TOKEN`, and variables `JIRA_BASE_URL` and
`JIRA_PROJECT`. Nothing is committed; the scan reports are kept as a 30-day run artifact.

To run it locally (needs Docker), put the same settings in `.env` at the repo root (git-ignored;
`JIRA_TOKEN` works for the token):

```bash
scripts/cve-scan.sh                     # -> .cve-work/<repo>/reports/<component>/report.json
scripts/jira-sync.py                    # dry run: what would change in Jira
scripts/jira-sync.py --apply            # do it
python3 -m unittest discover -s tests   # offline tests
```
