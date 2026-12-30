#!/usr/bin/env python3
"""Simulate the security flow into Linear: no build, no scan, no GitHub, no Linear account.

  scripts/mock-flow.py            # four mock builds, then the Linear board they leave
  scripts/mock-flow.py --quiet    # only the board

Runs the real scripts/linear-sync.py, unchanged, against an in-memory Linear, fed with mock scan
reports (from tests/fixtures/report-cart.json) and mock GitHub alerts, build after build:

  build 1  2026-12-25  first scan: cart, orders (retail) and adservice (boutique) images, Dependabot,
                       code scanning and secret scanning alerts
  build 2  2026-12-27  the tomcat CVE is fixed in cart, the tar alert and the secret are resolved
  build 3  2026-12-27  build 2 run again: nothing may change
  build 4  2026-12-29  the tomcat CVE is back in cart, a new lodash alert

Shows every task and sub-task the sync records, with project, labels, state and comments, then a
view of one CVE across apps and modules. It checks that the sync never changed an issue's state.

The mock app flow (.github/workflows/mock-app-flow.yml) uses two more commands, one per stage:

  scripts/mock-flow.py scan --app A --component C --build N [--fixed "CVE-1 CVE-2"] --out DIR
      stage 4: a mock scan report for one component (the sample CVEs, minus the fixed ones)
  scripts/mock-flow.py sync --reports DIR --state linear.json [--key-base N]
      stage 6: one real sync into the in-memory Linear, kept in linear.json between runs
  scripts/mock-flow.py board --states DIR
      the end of the flow: one board from every component line's mock Linear
  scripts/mock-flow.py lanes --jobs jobs.json
      the end of the flow: a Mermaid picture of the run, one lane per component, left to right
      (jobs.json: the run's jobs, from gh api repos/OWNER/REPO/actions/runs/ID/jobs)
"""
import argparse
import contextlib
import copy
import datetime
import io
import importlib.util
import json
import pathlib
import sys
import tempfile
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from backlog import cve, github_alerts  # noqa: E402

RETAIL, BOUTIQUE = "retail-store-sample-app", "microservices-demo"
TOMCAT = "org.apache.tomcat.embed:tomcat-embed-core"
FIXTURE = json.loads((ROOT / "tests/fixtures/report-cart.json").read_text())


def image(repo: str, component: str, build: int, day: str, drop: str = "") -> dict:
    r = copy.deepcopy(FIXTURE)
    r.update(repo=repo, component=component, scanned_at=f"{day}T10:00:00Z",
             image=f"ghcr.io/knadendla/{repo}/{component}:baseline", digest=f"sha256:{build:04d}{component[:4]:0<4}" + "0" * 56)
    if drop:
        r["vulnerabilities"] = [v for v in r["vulnerabilities"] if v["package"] != drop]
    return r


def dependabot(n: int, manifest: str, name: str, sev: str, fix: str, cve_id: str) -> dict:
    return {"number": n, "dependency": {"manifest_path": manifest, "package": {"name": name, "ecosystem": "npm"}},
            "security_vulnerability": {"first_patched_version": {"identifier": fix}},
            "security_advisory": {"severity": sev, "cve_id": cve_id, "ghsa_id": "GHSA-mock-mock-mock"}}


TAR = dependabot(1, "src/checkout/yarn.lock", "tar", "high", "7.5.4", "CVE-2026-23745")
AXIOS = dependabot(2, "src/checkout/yarn.lock", "axios", "critical", "1.12.0", "CVE-2026-58754")
LODASH = dependabot(3, "src/ui/package-lock.json", "lodash", "high", "4.17.23", "CVE-2026-13110")
CODE = {"number": 4, "tool": {"name": "CodeQL"}, "rule": {"id": "go/sql-injection", "description": "SQL injection",
        "security_severity_level": "high"}, "most_recent_instance": {"location": {
        "path": "src/frontend/handlers.go", "start_line": 231}}}
SECRET = {"number": 7, "secret_type": "aws_access_key_id", "secret_type_display_name": "AWS Access Key ID",
          "secret": "never-copied"}

BUILDS = [
    ("build 1", "2026-12-25", "first scan", [image(RETAIL, "cart", 1, "2026-12-25"), image(RETAIL, "orders", 1, "2026-12-25"),
                                             image(BOUTIQUE, "adservice", 1, "2026-12-25")],
     {(RETAIL, "dependabot"): [TAR, AXIOS], (BOUTIQUE, "code-scanning"): [CODE], (RETAIL, "secret-scanning"): [SECRET]}),
    ("build 2", "2026-12-27", "tomcat fixed in cart; tar alert and the secret resolved",
     [image(RETAIL, "cart", 2, "2026-12-27", drop=TOMCAT), image(RETAIL, "orders", 2, "2026-12-27"),
      image(BOUTIQUE, "adservice", 2, "2026-12-27")],
     {(RETAIL, "dependabot"): [AXIOS], (BOUTIQUE, "code-scanning"): [CODE]}),
    ("build 3", "2026-12-27", "build 2 run again: nothing may change", None, None),
    ("build 4", "2026-12-29", "tomcat back in cart; a new lodash alert",
     [image(RETAIL, "cart", 4, "2026-12-29"), image(RETAIL, "orders", 4, "2026-12-29"),
      image(BOUTIQUE, "adservice", 4, "2026-12-29")],
     {(RETAIL, "dependabot"): [AXIOS, LODASH], (BOUTIQUE, "code-scanning"): [CODE]}),
]


class FakeLinear:
    """Enough of Linear's GraphQL API for linear-sync.py, in memory. Records every state change."""
    def __init__(self, projects: list[str], key_base: int = 0):
        self.issues: dict[str, dict] = {}
        self.projects = projects
        self.key_base = key_base  # one mock Linear per component line: keys that never collide
        self.state_changes: list[str] = []
        self.log: list[str] = []

    def save(self, path: pathlib.Path) -> None:
        path.write_text(json.dumps({"projects": self.projects, "issues": self.issues}, indent=1))

    @classmethod
    def load(cls, path: pathlib.Path, projects: list[str], key_base: int = 0) -> "FakeLinear":
        linear = cls(projects, key_base)
        if path.is_file():
            linear.issues = json.loads(path.read_text())["issues"]
        return linear

    def __call__(self, key: str) -> "FakeLinear":  # stands in for the Linear class
        return self

    def team(self, want):
        return {"id": "T", "key": "KIS", "name": "Mock team"}

    def all(self, query, path, variables=None):
        if "projects" in query:
            return [{"id": "P-" + p, "name": p} for p in self.projects]
        if "labels(first:250" in query:
            return []
        return [{"id": i["id"], "identifier": i["key"], "title": i["title"], "description": i["description"],
                 "state": {"type": i["state"]}, "project": {"name": i["project"]},
                 "labels": {"nodes": [{"name": l} for l in i["labels"]]}, "relations": {"nodes": i["relations"]},
                 "parent": {"title": self.issues[i["parent"]]["title"]} if i["parent"] else None}
                for i in self.issues.values()]

    def gql(self, query, v=None):
        if "viewer" in query:
            return {"viewer": {"name": "mock"}}
        if "states" in query:
            return {"team": {"states": {"nodes": [{"id": "todo", "type": "unstarted", "position": 0},
                                                  {"id": "done", "type": "completed", "position": 1}]}}}
        if "issueLabelCreate" in query:
            return {"issueLabelCreate": {"issueLabel": {"id": v["i"]["name"]}}}
        if "issueCreate" in query:
            i = v["i"]
            key = f"KIS-{self.key_base + len(self.issues) + 1}"
            self.issues["u" + key] = {"id": "u" + key, "key": key, "title": i["title"], "description": i["description"],
                                      "state": "unstarted", "labels": list(i["labelIds"]), "parent": i.get("parentId"),
                                      "project": i["projectId"].removeprefix("P-"), "priority": i["priority"],
                                      "relations": [], "comments": []}
            return {"issueCreate": {"issue": {"id": "u" + key, "identifier": key}}}
        if "issueUpdate" in query:
            i, f = self.issues[v["id"]], v["i"]
            if "stateId" in f:
                self.state_changes.append(i["key"])
            for k in ("title", "description", "priority"):
                i[k] = f.get(k, i[k])
            i["labels"] = list(f.get("labelIds", i["labels"]))
            return {"issueUpdate": {"success": True}}
        if "commentCreate" in query:
            self.issues[v["i"]["issueId"]]["comments"].append(v["i"]["body"])
            return {"commentCreate": {"success": True}}
        if "issueRelationCreate" in query:
            a = self.issues[v["i"]["issueId"]]
            b = next(x for x in self.issues.values() if x["id"] == v["i"]["relatedIssueId"])
            a["relations"].append({"type": v["i"]["type"], "relatedIssue": {"identifier": b["key"]}})
            return {"issueRelationCreate": {"success": True}}
        raise SystemExit("mock Linear: unexpected query " + query[:80])


def load_sync():
    spec = importlib.util.spec_from_file_location("linear_sync", ROOT / "scripts" / "linear-sync.py")
    sync = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sync)
    return sync


def run(quiet: bool = False) -> FakeLinear:
    sync = load_sync()
    linear = FakeLinear(sync.PROJECTS)
    sync.Linear, sync.load_settings = linear, lambda: {"key": "mock", "team": None}
    for repo in cve.APPS:
        cve._TREES[repo] = []  # no GitHub: no file links in "Code to change"
    alerts: dict = {}
    github_alerts.fetch = lambda repo, source: alerts.get((repo, source), [])
    reports, found = None, None
    with tempfile.TemporaryDirectory() as tmp:
        for n, (name, day, what, new_reports, new_alerts) in enumerate(BUILDS, 1):
            reports, found = new_reports or reports, new_alerts if new_alerts is not None else found
            alerts.clear()
            alerts.update(found)
            folder = pathlib.Path(tmp) / f"build{n}"
            for r in reports:
                out = folder / r["repo"] / "reports" / r["component"] / "report.json"
                out.parent.mkdir(parents=True)
                out.write_text(json.dumps(r))
            sync.datetime = types.SimpleNamespace(date=types.SimpleNamespace(today=lambda d=day: types.SimpleNamespace(
                isoformat=lambda: d)))  # the day GitHub's alerts are read
            before = {k: len(i["comments"]) for k, i in linear.issues.items()}
            sys.argv = ["linear-sync.py", "--apply", "--reports", str(folder), "--github-alerts"]
            if not quiet:
                print(f"\n{'=' * 100}\n{name.upper()}  {day}  {what}\n{'=' * 100}")
            if quiet:
                with contextlib.redirect_stdout(io.StringIO()):
                    sync.main()
            else:
                sync.main()
                for k, i in linear.issues.items():
                    for c in i["comments"][before.get(k, 0):]:
                        print(f"  comment on {i['key']}: {c.splitlines()[0][:110]}")
    return linear


def board(linear: FakeLinear, after: str = "4 BUILDS") -> None:
    issues = linear.issues
    print(f"\n{'=' * 100}\nLINEAR AFTER {after}: {len(issues)} issues "
          f"({sum(1 for i in issues.values() if not i['parent'])} tasks, "
          f"{sum(1 for i in issues.values() if i['parent'])} sub-tasks)\n{'=' * 100}")
    for project in sorted({i["project"] for i in issues.values()}):
        print(f"\nPROJECT {project}")
        for t in (i for i in issues.values() if i["project"] == project and not i["parent"]):
            state = "Todo" if t["state"] == "unstarted" else "Done"
            print(f"\n  TASK {t['key']}  {t['title']}\n       state {state} · priority {t['priority']} · "
                  f"labels {', '.join(sorted(t['labels']))}")
            for c in t["comments"]:
                print(f"       comment: {c.splitlines()[0][:95]}")
            for s in (i for i in issues.values() if i["parent"] == t["id"]):
                builds = dict(line.replace("**", "").split(": ", 1) for line in s["description"].splitlines()
                              if line.startswith(("**First found", "**Last seen", "**Seen in")))
                print(f"     └ SUB {s['key']}  {s['title']}\n           labels {', '.join(sorted(s['labels']))}\n"
                      f"           first found {builds.get('First found', '')[:10]} · last seen "
                      f"{builds.get('Last seen', '')[:10]} · seen in {builds.get('Seen in', '')}")
                for c in s["comments"]:
                    print(f"           comment: {c.splitlines()[0][:90]}")


def view(linear: FakeLinear, cve_id: str) -> None:
    print(f"\n{'=' * 100}\nVIEW: {cve_id} (sub-tasks whose title starts with it), by app and module\n{'=' * 100}")
    for s in linear.issues.values():
        if s["parent"] and s["title"].startswith(cve_id + ":"):
            module = next((l for l in s["labels"] if l.startswith("module-")), "")
            fixed = "fixed-in-scan" if "fixed-in-scan" in s["labels"] else "still found"
            print(f"  {s['project']:26} {module:20} {s['key']:7} {fixed:14} parent {linear.issues[s['parent']]['key']}")


def scan(args) -> None:
    """Stage 4 of the mock app flow: one component's mock scan report, as linear-sync.py reads them."""
    fixed = set((args.fixed or "").replace(",", " ").split())
    r = image(args.app, args.component, args.build, datetime.date.today().isoformat())
    r["vulnerabilities"] = [v for v in r["vulnerabilities"] if v["id"] not in fixed]
    out = pathlib.Path(args.out) / args.app / "reports" / args.component / "report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(r, indent=1))
    found = sorted({v["id"] for v in r["vulnerabilities"] if v["fixed"]})
    print(f"mock scan of {args.component} ({r['image']}): {len(found)} fixable CVEs"
          + (f", fixed: {', '.join(sorted(fixed))}" if fixed else ""))


def sync(args) -> None:
    """Stage 6 of the mock app flow: one real sync into the in-memory Linear kept in --state."""
    mod = load_sync()
    state = pathlib.Path(args.state)
    linear = FakeLinear.load(state, mod.PROJECTS, args.key_base)
    mod.Linear, mod.load_settings = linear, lambda: {"key": "mock", "team": None}
    for repo in cve.APPS:
        cve._TREES[repo] = []
    before = {k: len(i["comments"]) for k, i in linear.issues.items()}
    sys.argv = ["linear-sync.py", "--apply", "--reports", args.reports]
    mod.main()
    print("\nComments this run:")
    for k, i in linear.issues.items():
        for c in i["comments"][before.get(k, 0):]:
            print(f"  {i['key']}: {c.splitlines()[0][:110]}")
    linear.save(state)
    board(linear, "THIS RUN")
    print(f"\nstate changes made by the sync: {linear.state_changes or 'none (it only creates and records)'}")
    if linear.state_changes:
        sys.exit(1)


def merged_board(args) -> None:
    """Every component line keeps its own mock Linear; at the end of the flow they show as one."""
    linear = FakeLinear(load_sync().PROJECTS)
    for path in sorted(pathlib.Path(args.states).rglob("*.json")):
        linear.issues.update(json.loads(path.read_text())["issues"])
    board(linear, "THIS RUN, ALL COMPONENT LINES")
    view(linear, next(v["id"] for v in FIXTURE["vulnerabilities"] if v["package"] == TOMCAT and v["fixed"]))


ICON = {"success": "✅", "failure": "❌", "cancelled": "⛔", "skipped": "⏭️"}


def seconds(job: dict) -> int:
    if not (job.get("started_at") and job.get("completed_at")):
        return 0
    start, end = (datetime.datetime.fromisoformat(job[k].replace("Z", "+00:00")) for k in ("started_at", "completed_at"))
    return int((end - start).total_seconds())


def lanes(jobs: list[dict]) -> str:
    """A Mermaid flowchart of a mock app flow run: Start, one lane per component left to right, End."""
    line = __import__("re").compile(r"^Component line \((.+?)\) / (\d+)\. ([^(]+?)(?: \((.+)\))?$")
    stages: dict[str, dict[str, list[dict]]] = {}
    ends = {}
    for j in jobs:
        m = line.match(j["name"])
        if m:
            comp, num, title = m.group(1), m.group(2), m.group(3).strip()
            stages.setdefault(comp, {}).setdefault(f"{num}. {title}", []).append(j)
        elif j["name"].startswith(("Start", "End")):
            ends[j["name"].split()[0]] = j
    def label(name: str, js: list[dict]) -> str:
        results = [j.get("conclusion") or j.get("status") for j in js]
        icon = ICON.get(results[0], "⏳") if len(set(results)) == 1 else "❌" if "failure" in results else "⏳"
        many = f" {results.count('success')}/{len(js)}" if len(js) > 1 else ""
        return f'"{name}{many}<br/>{icon} {max(seconds(j) for j in js)}s"'
    out = ["flowchart LR"]
    start, end = ends.get("Start"), ends.get("End")
    out.append(f"  start([{label('Start: 1. Plan', [start]) if start else 'Start'}])")
    out.append(f"  finish([{label('End', [end]) if end and end.get('conclusion') else chr(34) + 'End' + chr(34)}])")
    for n, comp in enumerate(sorted(stages)):
        ordered = sorted(stages[comp].items(), key=lambda kv: (int(kv[0].split(".")[0]), kv[0]))
        out.append(f'  subgraph lane{n}["{comp}"]')
        out.append("    direction LR")
        ids = []
        for k, (name, js) in enumerate(ordered):
            ids.append(f"c{n}s{k}")
            out.append(f"    {ids[-1]}[{label(name, js)}]")
        out.append("    " + " --> ".join(ids))
        out.append("  end")
        out.append(f"  start --> {ids[0]}")
        out.append(f"  {ids[-1]} --> finish")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--quiet", action="store_true", help="only the board the builds leave")
    cmd = ap.add_subparsers(dest="cmd")
    s = cmd.add_parser("scan", help="stage 4: a mock scan report for one component")
    s.add_argument("--app", required=True, choices=list(cve.APPS))
    s.add_argument("--component", required=True)
    s.add_argument("--build", type=int, required=True, help="build number: a new one is a new image digest")
    s.add_argument("--fixed", default="", help="CVE IDs to leave out, as if fixed (space or comma separated)")
    s.add_argument("--out", required=True)
    y = cmd.add_parser("sync", help="stage 6: one sync into the in-memory Linear")
    y.add_argument("--reports", required=True)
    y.add_argument("--state", required=True, help="JSON file holding the in-memory Linear between runs")
    y.add_argument("--key-base", type=int, default=0, help="first issue key minus one (KIS-<base+1>)")
    b = cmd.add_parser("board", help="the end of the flow: one board from every component line's mock Linear")
    b.add_argument("--states", required=True, help="folder of the lines' JSON files")
    la = cmd.add_parser("lanes", help="the end of the flow: a Mermaid picture of the run, one lane per component")
    la.add_argument("--jobs", required=True, help="the run's jobs as JSON (a list, or GitHub's {jobs: [...]})")
    args = ap.parse_args()
    if args.cmd == "lanes":
        data = json.loads(pathlib.Path(args.jobs).read_text())
        pages = data if isinstance(data, list) and data and "jobs" in data[0] else [data]
        jobs = [j for page in pages for j in (page["jobs"] if isinstance(page, dict) else page)]
        return print(lanes(jobs))
    if args.cmd == "board":
        return merged_board(args)
    if args.cmd:
        return scan(args) if args.cmd == "scan" else sync(args)
    linear = run(args.quiet)
    board(linear)
    view(linear, next(v["id"] for v in FIXTURE["vulnerabilities"] if v["package"] == TOMCAT and v["fixed"]))
    print(f"\nstate changes made by the sync: {linear.state_changes or 'none (it only creates and records)'}")
    if linear.state_changes:
        sys.exit(1)


if __name__ == "__main__":
    main()
