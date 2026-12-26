"""Offline tests: Markdown <-> Jira text, CVE stories, and the Jira sync plan and links.

  python3 -m unittest discover -s tests
"""
import copy
import importlib.util
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from backlog import cve, markdown  # noqa: E402
from backlog.jira import PROPERTY  # noqa: E402

spec = importlib.util.spec_from_file_location("jira_sync", ROOT / "scripts" / "jira-sync.py")
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)

REPORT = json.loads((ROOT / "tests/fixtures/report-cart.json").read_text())
cve._TREES["retail-store-sample-app"] = ["src/cart/pom.xml", "src/cart/Dockerfile"]  # no network in tests


def report(**changes):
    r = copy.deepcopy(REPORT)
    r.update(changes)
    return r


# ---------------------------------------------------------------- helpers

def issue(key, labels, summary="", status="new", links=(), parent=None, prop=None, description=None):
    names = {"new": "To Do", "indeterminate": "In Progress", "done": "Done"}
    return {"key": key, "properties": {PROPERTY: prop} if prop else {},
            "fields": {"labels": list(labels), "summary": summary, "parent": {"key": parent} if parent else None,
                       "status": {"name": names[status], "statusCategory": {"key": status}},
                       "issuelinks": list(links), "description": description, "assignee": None, "updated": None}}


# ---------------------------------------------------------------- tests

class MarkdownTest(unittest.TestCase):
    def test_converts_story_markdown(self):
        md = ("**Use case:** Feature\n\n## Requirement\n\nLimit to `10` units, see [docs](https://x.y).\n\n"
              "| A | B |\n| --- | --- |\n| 1 | 2 |\n\n- one\n- two\n\n```bash\nmake test\n```\n")
        doc = markdown.md_to_adf(md)
        self.assertEqual([b["type"] for b in doc["content"]],
                         ["paragraph", "heading", "paragraph", "table", "bulletList", "codeBlock"])
        text = json.dumps(doc)
        self.assertIn('"code"', text)  # `10`
        self.assertIn('"href": "https://x.y"', text)
        self.assertIn('"language": "bash"', text)


class CveStoryTest(unittest.TestCase):
    def test_critical_story_and_packages_to_fix(self):
        s = cve.story(report())
        self.assertEqual((s["id"], s["severity"]), ("CVE-RETAIL-CART", "CRITICAL"))
        self.assertIn("critical and high", s["title"])
        fixes = {p["package"]: p["upgrade_to"] for p in s["packages_to_fix"]}
        self.assertEqual(fixes["org.apache.tomcat.embed:tomcat-embed-core"], "10.1.62")  # same release line
        self.assertEqual(fixes["org.springframework:spring-webmvc"], "7.0.9")
        self.assertNotIn("org.springframework.boot:spring-boot-actuator-autoconfigure", fixes)  # no fix yet
        self.assertIn("src/cart/pom.xml", s["markdown"])

    def test_lower_severity_and_nothing_to_fix(self):
        medium = report(vulnerabilities=[v for v in REPORT["vulnerabilities"] if v["severity"] == "MEDIUM"])
        self.assertIn("lower-severity", cve.story(medium)["title"])
        self.assertIsNone(cve.story(report(vulnerabilities=[v for v in REPORT["vulnerabilities"] if not v["fixed"]])))


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.s = cve.story(report())
        self.lbl = sync.label_for(self.s["id"])

    def kinds(self, stories, scanned, issues):
        return [(a[0], a[1]["id"]) for a in sync.plan(stories, scanned, issues)]

    def test_create_update_and_no_change(self):
        self.assertEqual(self.kinds([self.s], {self.s["id"]}, {}), [("create", "CVE-RETAIL-CART")])
        old = issue("DDTI-4", [self.lbl], prop={"content_hash": "old"})
        self.assertEqual(self.kinds([self.s], {self.s["id"]}, {self.lbl: old}), [("update", "CVE-RETAIL-CART")])
        same = issue("DDTI-4", [self.lbl], prop={"content_hash": sync.content_hash(self.s)})
        self.assertEqual(self.kinds([self.s], {self.s["id"]}, {self.lbl: same}), [])

    def test_close_only_when_rescanned_clean(self):
        open_issue = {self.lbl: issue("DDTI-4", [self.lbl])}
        self.assertEqual(self.kinds([], {"CVE-RETAIL-CART"}, open_issue), [("close", "CVE-RETAIL-CART")])
        self.assertEqual(self.kinds([], set(), open_issue), [])  # image failed to scan: leave it

    def test_reopen_only_what_the_sync_closed(self):
        closed_by_sync = issue("DDTI-4", [self.lbl], status="done",
                               prop={"content_hash": sync.content_hash(self.s), "closed_by_sync": True})
        self.assertEqual(self.kinds([self.s], {self.s["id"]}, {self.lbl: closed_by_sync}), [("reopen", "CVE-RETAIL-CART")])
        closed_by_person = issue("DDTI-4", [self.lbl], status="done", prop={"content_hash": sync.content_hash(self.s)})
        self.assertEqual(self.kinds([self.s], {self.s["id"]}, {self.lbl: closed_by_person}), [])

    def test_links_same_repo_only_and_major_upgrade_blocks(self):
        repo = "retail-store-sample-app"
        everything = [
            issue("DDTI-4", [self.lbl, repo, "service-cart"], "CVE-RETAIL-CART: Fix"),
            issue("DDTI-56", ["backlog-mod-04", repo, "modernization", "service-cart"], "MOD-04: Spring Boot"),
            issue("DDTI-5", ["backlog-feat-01", repo, "service-cart"], "FEAT-01: Cart limit"),
            issue("DDTI-17", ["backlog-cve-otel-cart", "opentelemetry-demo", "service-cart"], "CVE-OTEL-CART: Fix"),
        ]
        links = sync.wanted_links([self.s], everything)
        self.assertEqual(links, {("Blocks", "DDTI-56", "DDTI-4"), ("Relates", "DDTI-4", "DDTI-5")})


if __name__ == "__main__":
    unittest.main()
