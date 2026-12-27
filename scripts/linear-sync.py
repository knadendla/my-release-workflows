#!/usr/bin/env python3
"""Sync CVE scan results to Linear, where all the work is tracked.

  scripts/cve-scan.sh                       # Trivy scan -> .cve-work/<repo>/reports/<component>/report.json
  scripts/linear-sync.py                    # dry run: what would change in Linear
  scripts/linear-sync.py --apply            # do it
  scripts/linear-sync.py --check            # only test the Linear connection
  scripts/linear-sync.py --github-alerts    # also (or only, without reports) GitHub's own security alerts

Settings: LINEAR_API_KEY (or LINEAR_TOKEN) and LINEAR_TEAM, from the environment or the
git-ignored .env.

For every scanned image with a fixable CVE there is one issue, "CVE-<APP>-<COMPONENT>: ...", in its
app repo's Linear project, with the full story text (findings, packages to fix, code to change,
acceptance criteria, instructions), so Devin can work it straight from Linear. This sync:

  - creates the issue when a component gets fixable CVEs, and updates it when they change
  - closes it, with a comment, when a rescanned image has no fixable CVEs left; reopens it if
    they come back. An issue marked Done by hand is reopened, with a comment, while the scan still
    finds it in demo-baseline-v1 (Done means gone from baseline); Canceled issues are left alone
  - relates it to the other issues on the same service (service-<component> label, same repo),
    and marks it blocked by the MOD issue when a fix needs a major Spring Boot or Node.js upgrade

With --github-alerts it does the same for what GitHub finds in the app repos (backlog/github_alerts.py):
Dependabot alerts (one DEP-* issue per manifest), code scanning alerts (one CODE-* issue per
component) and secret scanning alerts (one SECRET-* issue each, never the secret). An issue is closed
when GitHub shows none of its alerts open; a source the token cannot read is left as it is.

Other issues (QA, FEAT, MOD, SRE, SEC) are written and tracked directly in Linear; this never
touches them. CVE issues are found by the cve-scan label and their id, so reruns never duplicate.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from backlog import cve, github_alerts  # noqa: E402
from backlog.linear import PROJECTS, Linear, LinearError, load_settings  # noqa: E402

MANAGED = "cve-scan"
CLOSED_BY_SYNC = "closed-by-cve-scan"
# A fix needing a major upgrade of this package family is blocked by the MOD issue naming it.
MAJOR_UPGRADE_STORIES = {"org.springframework": "Spring Boot", "node": "Node.js"}
PRIORITY = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}

ISSUES = """query($t:String!, $after:String){ team(id:$t){ issues(first:50, after:$after){ nodes {
  id identifier title description state { type } project { name }
  labels(first:20) { nodes { name } } relations(first:30) { nodes { type relatedIssue { identifier } } }
} pageInfo { hasNextPage endCursor } } } }"""


def story_id_of(title: str) -> str:
    return title.split(": ", 1)[0]


def title(s: dict) -> str:
    return f"{s['id']}: {s['title']}"[:250]


def labels(s: dict) -> list[str]:
    out = {MANAGED, "cve-remediation", s["repo"], s.get("source", "container-scan"), f"severity-{s['severity'].lower()}"}
    if s["component"] != "root":
        out.add(f"service-{s['component']}")
    return sorted(out)


def description(s: dict) -> str:
    return s["markdown"].strip()


def content_hash(t: str, lbls: list[str], desc: str) -> str:
    """Letters and digits only: Linear reformats the Markdown it stores (bullets, link brackets,
    table rules, and it turns names like github.com/x/y into links), which must not count as a change;
    CVE ids, versions and counts do. Link targets are left out, only the visible text counts."""
    text = re.sub(r"[^A-Za-z0-9]", "", re.sub(r"\]\(<?[^)\s>]*>?\)", "]", desc))
    return hashlib.sha256(json.dumps([t, sorted(lbls), text]).encode()).hexdigest()[:16]


def wanted_hash(s: dict) -> str:
    return content_hash(title(s), labels(s), description(s))


def issue_view(n: dict) -> dict:
    """A Linear issue as the plain dict plan() and the link helpers use."""
    lbls = [l["name"] for l in n["labels"]["nodes"]]
    return {"id": n["id"], "key": n["identifier"], "title": n["title"], "labels": lbls,
            "done": n["state"]["type"] in ("completed", "canceled"),
            "canceled": n["state"]["type"] == "canceled",  # deliberately not fixed: never reopened
            "closed_by_sync": CLOSED_BY_SYNC in lbls,
            "hash": content_hash(n["title"], [l for l in lbls if l != CLOSED_BY_SYNC], n["description"] or ""),
            "relations": [(r["type"], r["relatedIssue"]["identifier"]) for r in n["relations"]["nodes"]],
            "description": n["description"] or ""}


ID = re.compile(r"CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}")
# the line that lists every ID of an issue (container: all fixable CVE IDs; Dependabot: all advisories)
ID_LIST = re.compile(r"^\*\*All (?:fixable CVE IDs in this image|advisories) \(\d+\):\*\*(.*)$", re.M)


def tracked_ids(text: str) -> set[str] | None:
    """Every CVE/GHSA id an issue description lists, or None for one written before it listed all."""
    m = ID_LIST.search(text or "")
    return set(ID.findall(m.group(1))) if m else None


def changes_note(old_text: str, new_text: str, headline: str) -> str | None:
    """A comment recording which ids are new, fixed and still open between two descriptions."""
    old, new = tracked_ids(old_text), tracked_ids(new_text) or set()
    image = re.search(r"\*\*Image scanned:\*\* `([^`]+)`", new_text or "")
    where = f" of `{image.group(1)}`" if image else ""
    if old is None:
        return (f"{headline}{where}: now tracking every id on this issue ({len(new)}). From here on each scan "
                f"records which are new and which are fixed.") if new else None
    added, fixed, still = sorted(new - old), sorted(old - new), sorted(new & old)
    if not added and not fixed:
        return None
    lines = [f"{headline}{where}:"]
    if added:
        lines.append(f"- **New** ({len(added)}): {', '.join(added)}")
    if fixed:
        lines.append(f"- **Fixed** ({len(fixed)}): {', '.join(fixed)}")
    lines.append(f"- **Still open** ({len(still)})" + (f": {', '.join(still)}" if 0 < len(still) <= 30 else ""))
    return "\n".join(lines)


def load_reports(folder: pathlib.Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*/reports/*/report.json"))]


def plan(stories: list[dict], scanned: set[str], issues: dict[str, dict]) -> list[tuple]:
    """(kind, story, issue or None). issues: story id -> issue view. scanned: the story id of every
    image in this scan, clean or not, so an issue is closed only when its image was rescanned clean."""
    actions = []
    for s in stories:
        issue = issues.get(s["id"])
        if issue is None:
            actions.append(("create", s, None))
            continue
        if issue["done"] and not issue.get("canceled"):
            # Done means gone from baseline: the scan still finds it, so it is not done
            actions.append(("reopen", s, issue))
        if issue["hash"] != wanted_hash(s):
            actions.append(("update", s, issue))
    current = {s["id"] for s in stories}
    for sid, issue in sorted(issues.items()):
        if sid not in current and sid in scanned and not issue["done"]:
            actions.append(("close", {"id": sid}, issue))
    return actions


def needs_major_upgrade(s: dict, framework: str) -> bool:
    for pkg in s["packages_to_fix"]:
        if pkg["installed"].split(".")[0] == pkg["upgrade_to"].split(".")[0]:
            continue
        if any(pkg["package"].startswith(p) and f == framework for p, f in MAJOR_UPGRADE_STORIES.items()):
            return True
    return False


def wanted_links(stories: list[dict], everything: list[dict]) -> set[tuple]:
    """("related", a, b) with a < b, or ("blocks", blocker, blocked), by issue identifier.
    everything: every issue in the team, as issue views."""
    by_service: dict[str, list[dict]] = {}
    for issue in everything:
        for lbl in issue["labels"]:
            if lbl.startswith("service-"):
                by_service.setdefault(lbl, []).append(issue)
    by_id = {s["id"]: s for s in stories}
    links = set()
    for issue in everything:
        s = by_id.get(story_id_of(issue["title"])) if MANAGED in issue["labels"] else None
        if s is None:
            continue
        for peer in by_service.get(f"service-{s['component']}", []):
            if peer["key"] == issue["key"] or s["repo"] not in peer["labels"]:
                continue  # same service name in another repo is a different service
            framework = next((f for f in MAJOR_UPGRADE_STORIES.values()
                              if "modernization" in peer["labels"] and f in peer["title"]), None)
            if framework and needs_major_upgrade(s, framework):
                links.add(("blocks", peer["key"], issue["key"]))
            else:
                links.add(("related", *sorted((issue["key"], peer["key"]))))
    blocked = {frozenset(l[1:]) for l in links if l[0] == "blocks"}
    return {l for l in links if l[0] == "blocks" or frozenset(l[1:]) not in blocked}


def existing_links(everything: list[dict]) -> set[tuple]:
    out = set()
    for issue in everything:
        for typ, other in issue["relations"]:
            if typ == "related":
                out.add(("related", *sorted((issue["key"], other))))
            elif typ == "blocks":
                out.add(("blocks", issue["key"], other))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    ap.add_argument("--check", action="store_true", help="only test the connection and show the team")
    ap.add_argument("--reports", type=pathlib.Path, default=ROOT / ".cve-work",
                    help="folder cve-scan.sh wrote (default .cve-work)")
    ap.add_argument("--github-alerts", nargs="*", metavar="REPO", choices=list(cve.APPS),
                    help="also sync GitHub's Dependabot, code scanning and secret scanning alerts "
                         "(all app repos, or the ones named)")
    args = ap.parse_args()
    dry = "" if args.apply else "[dry run] "

    settings = load_settings()
    linear = Linear(settings["key"])
    try:
        me = linear.gql("{ viewer { name } }")["viewer"]["name"]
        team = linear.team(settings["team"])
    except LinearError as e:
        sys.exit(str(e))
    print(f"connected as {me}; team {team['key']} ({team['name']})")
    if args.check:
        return

    reports = load_reports(args.reports)
    if not reports and args.github_alerts is None:
        sys.exit(f"no reports under {args.reports}: run scripts/cve-scan.sh first")
    stories = [s for s in map(cve.story, reports) if s]
    scanned = {cve.story_id(r["repo"], r["component"]) for r in reports}
    if reports:
        print(f"{len(reports)} images scanned, {len(stories)} with fixable CVEs")
    read_prefixes = []  # (source, repo) whose open alerts were all read: their other issues can close
    for repo in (args.github_alerts or list(cve.APPS)) if args.github_alerts is not None else []:
        for source in github_alerts.SOURCES:
            try:
                alerts = github_alerts.fetch(repo, source)
            except github_alerts.AlertsUnavailable as e:
                print(f"skipped  {e}")
                continue
            found = github_alerts.stories(repo, source, alerts)
            stories += found
            read_prefixes.append(github_alerts.prefix(source, repo))
            print(f"{repo} {source}: {len(alerts)} open alerts -> {len(found)} issues")

    t = team["id"]
    everything = [issue_view(n) for n in linear.all(ISSUES, ["team", "issues"], {"t": t})]
    issues = {story_id_of(i["title"]): i for i in everything if MANAGED in i["labels"]}
    scanned |= {sid for sid in issues if sid.startswith(tuple(read_prefixes))} | {s["id"] for s in stories}
    projects = {p["name"]: p["id"] for p in linear.all(
        'query($t:String!, $after:String){ team(id:$t){ projects(first:50, after:$after){ nodes { id name } '
        'pageInfo { hasNextPage endCursor } } } }', ["team", "projects"], {"t": t})}
    if missing := [r for r in PROJECTS if r not in projects]:
        sys.exit(f"missing Linear projects in team {team['key']}: {', '.join(missing)}")
    label_ids = {l["name"]: l["id"] for l in linear.all(
        'query($t:String!, $after:String){ team(id:$t){ labels(first:250, after:$after){ nodes { id name } '
        'pageInfo { hasNextPage endCursor } } } }', ["team", "labels"], {"t": t})}
    states = linear.gql('query($t:String!){ team(id:$t){ states { nodes { id type position } } } }',
                        {"t": t})["team"]["states"]["nodes"]
    first_state = {typ: min((s for s in states if s["type"] == typ), key=lambda s: s["position"])["id"]
                   for typ in ("unstarted", "completed") if any(s["type"] == typ for s in states)}

    def label_id(name: str) -> str:
        if name not in label_ids:
            label_ids[name] = linear.gql(
                'mutation($i:IssueLabelCreateInput!){ issueLabelCreate(input:$i){ issueLabel { id } } }',
                {"i": {"name": name, "teamId": t}})["issueLabelCreate"]["issueLabel"]["id"]
        return label_ids[name]

    def update(issue: dict, fields: dict) -> None:
        linear.gql('mutation($id:String!, $i:IssueUpdateInput!){ issueUpdate(id:$id, input:$i){ success } }',
                   {"id": issue["id"], "i": fields})

    def comment(issue: dict, body: str) -> None:
        linear.gql('mutation($i:CommentCreateInput!){ commentCreate(input:$i){ success } }',
                   {"i": {"issueId": issue["id"], "body": body}})

    actions = plan(stories, scanned, issues)
    for kind, s, issue in actions:
        print(f"{dry}{kind:8} {s['id']:36} {issue['key'] if issue else ''}")
        if kind == "update" and (note := changes_note(issue["description"], description(s), "Security scan")):
            print("         " + note.replace("\n", "\n         "))
    if args.apply:
        for kind, s, issue in actions:
            if kind == "create":
                fields = {"teamId": t, "projectId": projects[s["repo"]], "title": title(s),
                          "description": description(s), "labelIds": [label_id(l) for l in labels(s)],
                          "priority": PRIORITY.get(s["severity"], 0)}
                if "unstarted" in first_state:
                    fields["stateId"] = first_state["unstarted"]
                n = linear.gql('mutation($i:IssueCreateInput!){ issueCreate(input:$i){ issue { id identifier } } }',
                               {"i": fields})["issueCreate"]["issue"]
                everything.append({"id": n["id"], "key": n["identifier"], "title": title(s), "labels": labels(s),
                                   "done": False, "closed_by_sync": False, "hash": wanted_hash(s), "relations": []})
            elif kind == "update":
                keep = [l for l in issue["labels"] if l == CLOSED_BY_SYNC and issue["done"]]
                if note := changes_note(issue["description"], description(s), "Security scan"):
                    comment(issue, note)
                update(issue, {"title": title(s), "description": description(s),
                               "labelIds": [label_id(l) for l in labels(s) + keep],
                               "priority": PRIORITY.get(s["severity"], 0)})
            elif kind == "reopen":
                if issue["closed_by_sync"]:
                    comment(issue, "Security scan: the findings are back in demo-baseline-v1; reopened.")
                else:
                    still = ", ".join(f"{p['package']} (upgrade to {p['upgrade_to']})"
                                      for p in s.get("packages_to_fix", [])[:8] if p.get("upgrade_to") not in ("", "0"))
                    comment(issue, "Security scan: this issue was marked Done, but the latest scan of "
                                   "demo-baseline-v1 still finds it" + (f": {still}" if still else "") + ". Reopened; "
                                   "it closes by itself once a scan finds the fix in baseline. To accept the risk "
                                   "instead, set it to Canceled.")
                update(issue, {"stateId": first_state["unstarted"],
                               "labelIds": [label_id(l) for l in labels(s)]})
            elif kind == "close":
                fixed = sorted(tracked_ids(issue["description"]) or set(ID.findall(issue["description"])))
                comment(issue, "Security scan: none of these findings are left; closing."
                        + (f"\n- **Fixed** ({len(fixed)}): {', '.join(fixed)}" if fixed else ""))
                update(issue, {"stateId": first_state["completed"],
                               "labelIds": [label_id(l) for l in issue["labels"] + [CLOSED_BY_SYNC]]})

    ids = {i["key"]: i["id"] for i in everything}
    new_links = sorted(wanted_links(stories, everything) - existing_links(everything))
    for typ, a, b in new_links:
        print(f"{dry}{'link':8} {a} {'relates to' if typ == 'related' else 'blocks'} {b}")
        if args.apply:
            linear.gql('mutation($i:IssueRelationCreateInput!){ issueRelationCreate(input:$i){ success } }',
                       {"i": {"type": typ, "issueId": ids[a], "relatedIssueId": ids[b]}})
    counts: dict[str, int] = {}
    for kind, _, _ in actions:
        counts[kind] = counts.get(kind, 0) + 1
    print((", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "no issue changes")
          + f"; {len(new_links)} new links")
    if not args.apply:
        print("dry run: nothing changed. Rerun with --apply.")


if __name__ == "__main__":
    main()
