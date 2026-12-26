#!/usr/bin/env python3
"""Sync CVE scan results to Jira, where all the work is tracked.

  scripts/cve-scan.sh                       # Trivy scan -> .cve-work/<repo>/reports/<component>/report.json
  scripts/jira-sync.py                      # dry run: what would change in Jira
  scripts/jira-sync.py --apply              # do it
  scripts/jira-sync.py --check              # only test the Jira connection

Settings: JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN (or JIRA_TOKEN), JIRA_PROJECT, from the
environment or the git-ignored .env.

For every scanned image with a fixable CVE there is one Story, CVE-<APP>-<COMPONENT>, under its
app repo's Epic, with the full story text (findings, packages to fix, code to change, acceptance
criteria, instructions), so Devin can work it straight from Jira. This sync:

  - creates the Story when a component gets fixable CVEs, and updates it when they change
  - closes it, with a comment, when a rescanned image has no fixable CVEs left; reopens it if
    they come back (only Stories it closed itself)
  - links it: "relates to" the other Stories on the same service (service-<component> label),
    and "is blocked by" the MOD Story when a fix needs a major Spring Boot or Node.js upgrade

Other Stories (QA, FEAT, MOD, SRE, SEC) are written and tracked directly in Jira; this never
touches them. Stories are found by their backlog-<id> label, so reruns never create duplicates.
"""
import argparse
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from backlog import cve, markdown  # noqa: E402
from backlog.jira import PROJECTS, PROPERTY, Jira, JiraError, load_settings  # noqa: E402

# A fix needing a major upgrade of this package family is blocked by the MOD story naming it.
MAJOR_UPGRADE_STORIES = {"org.springframework": "Spring Boot", "node": "Node.js"}


def label_for(story_id: str) -> str:
    return "backlog-" + story_id.lower()


def epic_label(repo: str) -> str:
    return "backlog-epic-" + repo


def labels(s: dict) -> list[str]:
    return sorted({"backlog", "cve-scan", "cve-remediation", label_for(s["id"]), s["repo"],
                   f"service-{s['component']}", f"severity-{s['severity'].lower()}"})


def summary(s: dict) -> str:
    return f"{s['id']}: {s['title']}"[:250]


def description(s: dict) -> dict:
    intro = f"Repo: {s['repo']} · Use case: CVE remediation · Story: {s['id']}\n\n"
    return markdown.md_to_adf(intro + s["markdown"])


def content_hash(s: dict) -> str:
    payload = json.dumps([summary(s), labels(s), description(s)], sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def state(issue: dict) -> dict:
    return (issue.get("properties") or {}).get(PROPERTY) or {}


def is_done(issue: dict) -> bool:
    return issue["fields"]["status"]["statusCategory"]["key"] == "done"


def load_reports(folder: pathlib.Path) -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*/reports/*/report.json"))]


def plan(stories: list[dict], scanned: set[str], issues: dict[str, dict]) -> list[tuple]:
    """(kind, story, issue or None). scanned: the story id of every image in this scan, clean or
    not, so a Story is closed only when its image was rescanned and found clean."""
    actions = []
    for s in stories:
        issue = issues.get(label_for(s["id"]))
        if issue is None:
            actions.append(("create", s, None))
            continue
        if is_done(issue) and state(issue).get("closed_by_sync"):
            actions.append(("reopen", s, issue))
        if state(issue).get("content_hash") != content_hash(s):
            actions.append(("update", s, issue))
    current = {label_for(s["id"]) for s in stories}
    for lbl, issue in sorted(issues.items()):
        sid = lbl.removeprefix("backlog-").upper()
        if lbl not in current and sid in scanned and not is_done(issue):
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
    """("Relates", a, b) with a < b, or ("Blocks", blocker, blocked), by Jira key.
    everything: every backlog issue in the project (labels and summary)."""
    by_service: dict[str, list[dict]] = {}
    for issue in everything:
        for lbl in issue["fields"]["labels"]:
            if lbl.startswith("service-"):
                by_service.setdefault(lbl, []).append(issue)
    by_label = {label_for(s["id"]): s for s in stories}
    links = set()
    for issue in everything:
        s = next((by_label[l] for l in issue["fields"]["labels"] if l in by_label), None)
        if s is None:
            continue
        for peer in by_service.get(f"service-{s['component']}", []):
            if peer["key"] == issue["key"] or s["repo"] not in peer["fields"]["labels"]:
                continue  # same service name in another repo is a different service
            framework = next((f for f in MAJOR_UPGRADE_STORIES.values()
                              if "modernization" in peer["fields"]["labels"] and f in peer["fields"]["summary"]), None)
            if framework and needs_major_upgrade(s, framework):
                links.add(("Blocks", peer["key"], issue["key"]))
            else:
                links.add(("Relates", *sorted((issue["key"], peer["key"]))))
    blocked = {frozenset(l[1:]) for l in links if l[0] == "Blocks"}
    return {l for l in links if l[0] == "Blocks" or frozenset(l[1:]) not in blocked}


def existing_links(issues: list[dict]) -> set[tuple]:
    out = set()
    for issue in issues:
        for l in issue["fields"].get("issuelinks") or []:
            other = (l.get("outwardIssue") or l.get("inwardIssue") or {}).get("key")
            if not other:
                continue
            if l["type"]["name"] == "Relates":
                out.add(("Relates", *sorted((issue["key"], other))))
            elif l["type"]["name"] == "Blocks":
                out.add(("Blocks", issue["key"], other) if "outwardIssue" in l else ("Blocks", other, issue["key"]))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    ap.add_argument("--check", action="store_true", help="only test the connection and show the project")
    ap.add_argument("--reports", type=pathlib.Path, default=ROOT / ".cve-work",
                    help="folder cve-scan.sh wrote (default .cve-work)")
    args = ap.parse_args()
    dry = "" if args.apply else "[dry run] "

    settings = load_settings()
    jira = Jira.from_settings(settings)
    key = settings["project"]
    try:
        me = jira.call("GET", "/rest/api/3/myself")
        project = jira.call("GET", f"/rest/api/3/project/{key}")
    except JiraError as e:
        sys.exit(str(e))
    print(f'connected as {me.get("displayName")}; project {project["key"]} "{project["name"]}"')
    if args.check:
        return

    reports = load_reports(args.reports)
    if not reports:
        sys.exit(f"no reports under {args.reports}: run scripts/cve-scan.sh first")
    stories = [s for s in map(cve.story, reports) if s]
    scanned = {cve.story_id(r["repo"], r["component"]) for r in reports}
    print(f"{len(reports)} images scanned, {len(stories)} with fixable CVEs")

    everything = jira.search(f'project = "{key}" AND labels = backlog',
                             ["status", "labels", "summary", "issuelinks"], properties=[PROPERTY])
    issues = {l: i for i in everything if "cve-scan" in i["fields"]["labels"]
              for l in i["fields"]["labels"] if l.startswith("backlog-cve-")}
    epics = {r: next((i for i in everything if epic_label(r) in i["fields"]["labels"]), None) for r in PROJECTS}
    if None in epics.values():
        sys.exit(f"missing Epics in {key}: " + ", ".join(epic_label(r) for r, e in epics.items() if e is None))

    actions = plan(stories, scanned, issues)
    for kind, s, issue in actions:
        print(f"{dry}{kind:8} {s['id']:36} {issue['key'] if issue else ''}")
    if args.apply:
        for kind, s, issue in actions:
            prop = {"image": s.get("image"), "digest": s.get("digest"), "scanned_at": s.get("scanned_at")}
            if kind == "create":
                created = jira.call("POST", "/rest/api/3/issue", {"fields": {
                    "project": {"key": key}, "issuetype": {"name": "Story"},
                    "parent": {"key": epics[s["repo"]]["key"]},
                    "summary": summary(s), "labels": labels(s), "description": description(s)}})
                jira.set_property(created["key"], prop | {"content_hash": content_hash(s), "closed_by_sync": False})
                everything.append({"key": created["key"], "fields": {
                    "labels": labels(s), "summary": summary(s), "issuelinks": [],
                    "status": {"statusCategory": {"key": "new"}}}})
            elif kind == "update":
                jira.call("PUT", f"/rest/api/3/issue/{issue['key']}", {"fields": {
                    "summary": summary(s), "labels": labels(s), "description": description(s)}})
                jira.set_property(issue["key"], state(issue) | prop | {"content_hash": content_hash(s)})
            elif kind == "reopen":
                jira.comment(issue["key"], "CVE scan: fixable CVEs are back in this image; reopened.")
                jira.transition(issue["key"], "new")
                jira.set_property(issue["key"], state(issue) | {"closed_by_sync": False})
            elif kind == "close":
                jira.comment(issue["key"], "CVE scan: the rescanned image has no fixable CVEs left; closing.")
                if not jira.transition(issue["key"], "done"):
                    print(f"{issue['key']}: no transition to Done; left a comment only")
                jira.set_property(issue["key"], state(issue) | {"closed_by_sync": True})

    new_links = sorted(wanted_links(stories, everything) - existing_links(everything))
    for name, a, b in new_links:
        print(f"{dry}{'link':8} {a} {'relates to' if name == 'Relates' else 'blocks'} {b}")
        if args.apply:
            # Jira's REST API names the sides the other way round: inwardIssue gets the outward verb.
            jira.call("POST", "/rest/api/3/issueLink", {"type": {"name": name},
                                                        "inwardIssue": {"key": a}, "outwardIssue": {"key": b}})
    counts: dict[str, int] = {}
    for kind, _, _ in actions:
        counts[kind] = counts.get(kind, 0) + 1
    print((", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "no Story changes")
          + f"; {len(new_links)} new links")
    if not args.apply:
        print("dry run: nothing changed. Rerun with --apply.")


if __name__ == "__main__":
    main()
