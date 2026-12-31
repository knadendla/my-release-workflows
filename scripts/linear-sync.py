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
  - closes it when a rescanned image has no fixable CVEs left (a comment and the fixed-in-scan
    label say why), and reopens it when the scan still or again finds them, even if it was closed
    by hand: an issue is open exactly while its findings exist. A canceled issue (deliberately not
    fixed) is never reopened
  - relates it to the other issues on the same service (service-<component> label, same repo),
    and marks it blocked by the MOD issue when a fix needs a major Spring Boot or Node.js upgrade
  - gives it one sub-issue per CVE, titled "<CVE>: Upgrade <package> to <version> in <component>" and
    found again by its parent and its CVE (critical and high only when it has any; at most
    MAX_SUBTASKS). When a rescan no longer finds its CVE it is closed with a comment and
    fixed-in-scan, and reopened if the CVE comes back, like its parent. It records the build that first found its CVE, the last one that still did and
    how many builds did, updated quietly each build, and gets a comment only when its CVE is new,
    fixed or back. Sub-issues carry the cve-scan-subtask label, not cve-scan, so the gates still
    count one issue per component

With --github-alerts it does the same for what GitHub finds in the app repos (backlog/github_alerts.py):
Dependabot alerts (one DEP-* issue per manifest), code scanning alerts (one CODE-* issue per
component) and secret scanning alerts (one SECRET-* issue each, never the secret). An issue is closed
with fixed-in-scan when GitHub shows none of its alerts open; a source the token cannot read is left as it is.

Other issues (QA, FEAT, MOD, SRE, SEC) are written and tracked directly in Linear; this never
touches them. CVE issues are found by the cve-scan label and their id, so reruns never duplicate.
"""
import argparse
import datetime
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
SUBTASK = "cve-scan-subtask"  # not MANAGED: the Linear gates count parent issues only
MAX_SUBTASKS = 50
NO_FIX = ("", "0")
CLOSED_BY_SYNC = "closed-by-cve-scan"  # set by earlier versions, which closed issues; still read
FIXED = "fixed-in-scan"  # the scan no longer finds it; closing it is left to your own automation
SYNC_LABELS = (CLOSED_BY_SYNC, FIXED)  # labels the sync adds by state, not part of what an issue says
# A fix needing a major upgrade of this package family is blocked by the MOD issue naming it.
MAJOR_UPGRADE_STORIES = {"org.springframework": "Spring Boot", "node": "Node.js"}
PRIORITY = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}

ISSUES = """query($t:String!, $after:String){ team(id:$t){ issues(first:50, after:$after){ nodes {
  id identifier title description state { type } project { name } parent { title }
  labels(first:20) { nodes { name } } relations(first:30) { nodes { type relatedIssue { identifier } } }
} pageInfo { hasNextPage endCursor } } } }"""


def story_id_of(title: str) -> str:
    return title.split(": ", 1)[0]


def title(s: dict) -> str:
    return f"{s.get('cve') or s['id']}: {s['title']}"[:250]  # a sub-issue's title starts with its CVE alone


def labels(s: dict) -> list[str]:
    if s.get("parent"):
        # module-, not service-: service- labels drive the parent issues' links
        return sorted({SUBTASK, s["repo"], f"module-{s['component']}", f"severity-{s['severity'].lower()}"})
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
            "fixed": FIXED in lbls,
            "hash": content_hash(n["title"], [l for l in lbls if l not in SYNC_LABELS], n["description"] or ""),
            "relations": [(r["type"], r["relatedIssue"]["identifier"]) for r in n["relations"]["nodes"]],
            "parent": story_id_of(n["parent"]["title"]) if n.get("parent") else None,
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


def build_of(src: dict) -> dict:
    """The build a scan report or story came from: its image digest, or for GitHub's alerts the day read."""
    if src.get("digest"):
        day = (src.get("scanned_at") or "")[:10]
        return {"key": src["digest"][:19], "text": f"{day}, image `{src['image']}` `{src['digest'][:19]}`"}
    today = datetime.date.today().isoformat()
    return {"key": today, "text": f"{today}, GitHub {src.get('source', 'security')} alerts"}


BUILD_LINE = re.compile(r"^\W*(First found|Last seen|Seen in):\W*(.*?)\s*$", re.M)


def builds_section(first: str, last: str, seen: int) -> str:
    return f"""## Builds

**First found:** {first}
**Last seen:** {last}
**Seen in:** {seen} build{'s' if seen != 1 else ''}
"""


def with_history(sub: dict, issue: dict | None) -> dict:
    """The sub-issue with its Builds section: first found kept from Linear, last seen this build, and the
    count up by one when this is a different build from the last one it recorded."""
    b = sub["build"]
    first, seen = b["text"], 1
    old = {k: v.replace("**", "") for k, v in BUILD_LINE.findall((issue or {}).get("description") or "")}
    if old.get("First found"):
        count = re.match(r"\d+", old.get("Seen in", ""))
        first = old["First found"]
        seen = (int(count.group()) if count else 1) + (b["key"] not in old.get("Last seen", ""))
    return dict(sub, markdown=sub["markdown"] + "\n" + builds_section(first, b["text"], seen))


def subtask_id(parent_id: str, cve_id: str) -> str:
    """How the sync tells sub-issues apart: their parent's ID and their CVE. In Linear the sub-issue's title
    starts with the CVE alone; the same CVE in another image is another parent's sub-issue."""
    return f"{parent_id}/{cve_id.upper()}"


def parent_of(sub_id: str) -> str:
    return sub_id.split("/", 1)[0]


def findings(s: dict) -> dict[str, list[tuple[dict, dict]]]:
    """Sub-issue id -> (package row, this CVE's severity and fix in it) for every fixable CVE in the story."""
    out: dict[str, list[tuple[dict, dict]]] = {}
    for p in s.get("packages_to_fix", []):
        for cid, f in (p.get("by_cve") or {}).items():
            out.setdefault(subtask_id(s["id"], cid), []).append((p, f))
    return out


def subtasks(s: dict) -> list[dict]:
    """A story's sub-tasks: one per CVE, most severe first, naming every package it is in. When the story has
    critical or high CVEs only those get one, as its Code to change does; the rest, CVEs with no fixed version
    yet and any past MAX_SUBTASKS stay in the parent's table only."""
    rank = lambda f: cve.SEVERITY_RANK.get(f["severity"], 9)
    found = {sid: [(p, f) for p, f in rows if f["upgrade_to"] not in NO_FIX] for sid, rows in findings(s).items()}
    found = {sid: rows for sid, rows in found.items() if rows}
    sev = {sid: min((f for _, f in rows), key=rank)["severity"] for sid, rows in found.items()}
    if any(v in ("CRITICAL", "HIGH") for v in sev.values()):
        found = {sid: rows for sid, rows in found.items() if sev[sid] in ("CRITICAL", "HIGH")}
    out = []
    for sid in sorted(found, key=lambda i: (cve.SEVERITY_RANK.get(sev[i], 9), i))[:MAX_SUBTASKS]:
        rows, cid = found[sid], sid.split("/", 1)[1]
        table = "\n".join(f"| `{p['package']}` | {p.get('type') or 'package'} | "
                          f"{p['installed'] if p['installed'] not in NO_FIX else 'see manifest'} | {f['upgrade_to']} |"
                          for p, f in rows)
        upgrades = ", ".join(f"{p['package'].rsplit(':', 1)[-1]} to {f['upgrade_to']}" for p, f in rows)
        md = f"""**Parent issue:** {s['id']}: {s['title']}
**CVE:** {cid} ({sev[sid]})

## Requirement

Fix {cid} by upgrading the package below to at least the version shown, the lowest compatible fixed
version, through its direct dependency when it is transitive. Do not change behaviour.

| Package | Type | Installed | Upgrade to |
| --- | --- | --- | --- |
{table}

## Done when

The scan behind the parent issue no longer finds {cid}. The sync then comments which build fixed it and
adds the fixed-in-scan label.

## Instructions

Make this change in the parent issue's story branch and pull request, not a branch of its own. The
parent's acceptance criteria, environment tests and instructions apply.
"""
        out.append({"id": sid, "cve": cid, "parent": s["id"], "build": build_of(s), "title": f"Upgrade {upgrades} in {s['component']}",
                    "repo": s["repo"], "component": s["component"], "severity": sev[sid], "markdown": md,
                    "packages_to_fix": [dict(p, upgrade_to=f["upgrade_to"]) for p, f in rows]})
    return out


def existing_subtasks(everything: list[dict]) -> dict[str, dict]:
    """The sync's sub-issues in Linear, by parent ID and CVE."""
    return {subtask_id(i["parent"], story_id_of(i["title"])): i for i in everything
            if SUBTASK in i["labels"] and i.get("parent")}


def gone_subtasks(stories: list[dict], scanned: set[str], subs: dict[str, dict]) -> set[str]:
    """Sub-issues whose parent was scanned and no longer has their CVE: these may close. One still in the
    parent, but no longer given a sub-issue (past MAX_SUBTASKS), stays open."""
    found = {sid for s in stories for sid in findings(s)}
    return {sid for sid in subs if parent_of(sid) in scanned and sid not in found}


def load_reports(folder: pathlib.Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*/reports/*/report.json"))]


def plan(stories: list[dict], scanned: set[str], issues: dict[str, dict]) -> list[tuple]:
    """(kind, story, issue or None). issues: story id -> issue view. scanned: the story id of every
    image in this scan, clean or not, so an issue is closed as fixed only when its image was rescanned clean.
    "fixed" closes it (comment, fixed-in-scan); "reopen" reopens a closed one the scan still finds;
    "back" takes fixed-in-scan off an open one whose findings return. Canceled issues stay canceled."""
    actions = []
    for s in stories:
        issue = issues.get(s["id"])
        if issue is None:
            actions.append(("create", s, None))
            continue
        if issue.get("done") and not issue.get("canceled"):  # closed, but its findings are still there
            actions.append(("reopen", s, issue))
        elif issue.get("fixed") and not issue.get("done"):  # marked fixed, and the scan finds it again
            actions.append(("back", s, issue))
        if issue["hash"] != wanted_hash(s):
            actions.append(("update", s, issue))
    current = {s["id"] for s in stories}
    for sid, issue in sorted(issues.items()):
        if sid not in current and sid in scanned and not issue.get("fixed"):
            actions.append(("fixed", {"id": sid}, issue))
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
    subs = existing_subtasks(everything)
    sub_stories = [with_history(c, subs.get(c["id"])) for s in stories
                   if not (issues.get(s["id"]) or {}).get("canceled") for c in subtasks(s)]
    builds = {cve.story_id(r["repo"], r["component"]): build_of(r) for r in reports} | {
        s["id"]: build_of(s) for s in stories if not s.get("digest")}  # what each parent's last scan was
    sub_actions = plan(sub_stories, {c["id"] for c in sub_stories} | gone_subtasks(stories, scanned, subs), subs)
    parent_ids = {sid: i["id"] for sid, i in issues.items()}
    for kind, s, issue in actions + sub_actions:
        print(f"{dry}{kind:8} {s['id']:36} {issue['key'] if issue else ''}")
        if kind == "update" and (note := changes_note(issue["description"], description(s), "Security scan")):
            print("         " + note.replace("\n", "\n         "))
    if args.apply:
        for kind, s, issue in actions + sub_actions:  # parents first: a new sub-issue needs its parent's id
            if kind == "create":
                fields = {"teamId": t, "projectId": projects[s["repo"]], "title": title(s),
                          "description": description(s), "labelIds": [label_id(l) for l in labels(s)],
                          "priority": PRIORITY.get(s["severity"], 0)}
                if "unstarted" in first_state:
                    fields["stateId"] = first_state["unstarted"]
                if s.get("parent"):
                    fields["parentId"] = parent_ids[s["parent"]]
                n = linear.gql('mutation($i:IssueCreateInput!){ issueCreate(input:$i){ issue { id identifier } } }',
                               {"i": fields})["issueCreate"]["issue"]
                parent_ids.setdefault(s["id"], n["id"])
                if s.get("parent"):
                    comment(n, f"Security scan: {s['cve']} is new in build {s['build']['text']}.")
                everything.append({"id": n["id"], "key": n["identifier"], "title": title(s), "labels": labels(s),
                                   "done": False, "closed_by_sync": False, "hash": wanted_hash(s), "relations": []})
            elif kind == "update":
                keep = [l for l in issue["labels"] if l == CLOSED_BY_SYNC]
                if note := changes_note(issue["description"], description(s), "Security scan"):
                    comment(issue, note)
                update(issue, {"title": title(s), "description": description(s),
                               "labelIds": [label_id(l) for l in labels(s) + keep],
                               "priority": PRIORITY.get(s["severity"], 0)})
            elif kind == "reopen":  # closed (by the sync or by hand), and the scan still finds it
                what = "is back" if issue.get("fixed") else "is still found"  # fixed by the sync, or closed by hand
                if s.get("parent"):
                    comment(issue, f"Security scan: {s['cve']} {what} in build {s['build']['text']}; reopened.")
                else:
                    comment(issue, f"Security scan: the findings {what.replace('is', 'are')} in demo-baseline-v1; reopened.")
                fields = {"labelIds": [label_id(l) for l in labels(s)]}
                if "unstarted" in first_state:
                    fields["stateId"] = first_state["unstarted"]
                update(issue, fields)
            elif kind == "back":  # marked fixed, still open, and the scan finds it again
                comment(issue, f"Security scan: {s['cve']} is back in build {s['build']['text']}." if s.get("parent")
                        else "Security scan: the findings are back in demo-baseline-v1.")
                update(issue, {"labelIds": [label_id(l) for l in labels(s)]})
            elif kind == "fixed":  # closed here, with fixed-in-scan; reopened if the findings return
                if "/" in s["id"]:
                    b = builds.get(parent_of(s["id"]))
                    comment(issue, f"Security scan: {s['id'].split('/', 1)[1]} is fixed"
                            + (f" in build {b['text']}" if b else "") + ".")
                else:
                    fixed = sorted(tracked_ids(issue["description"]) or set(ID.findall(issue["description"])))
                    comment(issue, "Security scan: none of these findings are left."
                            + (f"\n- **Fixed** ({len(fixed)}): {', '.join(fixed)}" if fixed else ""))
                fields = {"labelIds": [label_id(l) for l in issue["labels"] + [FIXED]]}
                if not issue["done"] and "completed" in first_state:
                    fields["stateId"] = first_state["completed"]
                update(issue, fields)

    ids = {i["key"]: i["id"] for i in everything}
    new_links = sorted(wanted_links(stories, everything) - existing_links(everything))
    for typ, a, b in new_links:
        print(f"{dry}{'link':8} {a} {'relates to' if typ == 'related' else 'blocks'} {b}")
        if args.apply:
            linear.gql('mutation($i:IssueRelationCreateInput!){ issueRelationCreate(input:$i){ success } }',
                       {"i": {"type": typ, "issueId": ids[a], "relatedIssueId": ids[b]}})
    counts: dict[str, int] = {}
    for kind, s, _ in actions + sub_actions:
        kind = f"sub-issue {kind}" if s.get("parent") or "/" in s["id"] else kind
        counts[kind] = counts.get(kind, 0) + 1
    print((", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "no issue changes")
          + f"; {len(new_links)} new links")
    if not args.apply:
        print("dry run: nothing changed. Rerun with --apply.")


if __name__ == "__main__":
    main()
