"""Offline tests: CVE stories, GitHub alert stories, and the Linear sync plan and links.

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
from backlog import cve, github_alerts  # noqa: E402

spec = importlib.util.spec_from_file_location("linear_sync", ROOT / "scripts" / "linear-sync.py")
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)

REPORT = json.loads((ROOT / "tests/fixtures/report-cart.json").read_text())
cve._TREES["retail-store-sample-app"] = ["src/cart/pom.xml", "src/cart/Dockerfile"]  # no network in tests


def report(**changes):
    r = copy.deepcopy(REPORT)
    r.update(changes)
    return r


def issue(key, labels, title="", done=False, closed_by_sync=False, hash="", relations=()):
    return {"id": "uuid-" + key, "key": key, "title": title, "labels": list(labels), "done": done,
            "closed_by_sync": closed_by_sync, "hash": hash, "relations": list(relations)}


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


def dependabot(n, manifest, name, sev, fix, cve_id):
    return {"number": n, "dependency": {"manifest_path": manifest, "package": {"name": name, "ecosystem": "npm"}},
            "security_vulnerability": {"first_patched_version": {"identifier": fix} if fix else None},
            "security_advisory": {"severity": sev, "cve_id": cve_id, "ghsa_id": "GHSA-x"}}


class GitHubAlertsTest(unittest.TestCase):
    def test_dependabot_one_issue_per_manifest_with_highest_fix(self):
        alerts = [dependabot(1, "src/checkout/yarn.lock", "tar", "high", "7.5.4", "CVE-1"),
                  dependabot(2, "src/checkout/yarn.lock", "tar", "medium", "8.0.2", "CVE-2"),
                  dependabot(3, "src/checkout/yarn.lock", "aws-sdk", "low", None, "CVE-3"),
                  dependabot(4, "yarn.lock", "axios", "critical", "1.22.0", "CVE-4")]
        stories = {s["id"]: s for s in github_alerts.stories("retail-store-sample-app", "dependabot", alerts)}
        self.assertEqual(set(stories), {"DEP-RETAIL-CHECKOUT", "DEP-RETAIL-ROOT"})
        s = stories["DEP-RETAIL-CHECKOUT"]
        self.assertEqual((s["severity"], s["component"]), ("HIGH", "checkout"))
        self.assertIn("| HIGH | `tar` | 8.0.2 | 2 |", s["markdown"])
        self.assertIn("except aws-sdk", s["markdown"])
        self.assertNotIn("service-root", sync.labels(stories["DEP-RETAIL-ROOT"]))
        self.assertIn("dependabot", sync.labels(s))

    def test_code_scanning_per_component_and_secret_never_copied(self):
        code = [{"number": 2, "tool": {"name": "CodeQL"}, "rule": {"id": "go/x", "description": "Bad",
                 "security_severity_level": "high"}, "most_recent_instance": {"location": {
                 "path": "src/frontend/handlers.go", "start_line": 231}}}]
        (s,) = github_alerts.stories("microservices-demo", "code-scanning", code)
        self.assertEqual((s["id"], s["severity"]), ("CODE-BOUTIQUE-FRONTEND", "HIGH"))
        self.assertIn("handlers.go#L231", s["markdown"])
        (secret,) = github_alerts.stories("microservices-demo", "secret-scanning", [
            {"number": 7, "secret_type": "aws", "secret_type_display_name": "AWS key", "secret": "AKIASECRETVALUE"}])
        self.assertEqual(secret["id"], "SECRET-BOUTIQUE-7")
        self.assertNotIn("AKIASECRETVALUE", secret["markdown"] + secret["title"])


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.s = cve.story(report())
        self.sid = self.s["id"]

    def kinds(self, stories, scanned, issues):
        return [(a[0], a[1]["id"]) for a in sync.plan(stories, scanned, issues)]

    def test_create_update_and_no_change(self):
        self.assertEqual(self.kinds([self.s], {self.sid}, {}), [("create", self.sid)])
        old = issue("KIS-2", ["cve-scan"], hash="old")
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: old}), [("update", self.sid)])
        same = issue("KIS-2", ["cve-scan"], hash=sync.wanted_hash(self.s))
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: same}), [])

    def test_linear_reformatting_is_not_a_change(self):
        d = sync.description(self.s)
        reformatted = d.replace("\n- ", "\n* ").replace("| --- |", "| -- |").replace("](https://", "](<https://")
        reformatted = reformatted.replace("`org.springframework:spring-webmvc`", "org.springframework:spring-webmvc")
        self.assertEqual(sync.content_hash("t", [], "| `github.com/a/b` |"),
                         sync.content_hash("t", [], "| [github.com/a/b](<http://github.com/a/b>) |"))
        self.assertEqual(sync.content_hash("t", ["a"], d), sync.content_hash("t", ["a"], reformatted))
        self.assertNotEqual(sync.content_hash("t", ["a"], d), sync.content_hash("t", ["a"], d.replace("7.0.9", "7.1.0")))

    def test_close_only_when_rescanned_clean(self):
        open_issue = {self.sid: issue("KIS-2", ["cve-scan"])}
        self.assertEqual(self.kinds([], {self.sid}, open_issue), [("close", self.sid)])
        self.assertEqual(self.kinds([], set(), open_issue), [])  # image failed to scan: leave it

    def test_done_is_reopened_while_still_found_but_canceled_is_not(self):
        h = sync.wanted_hash(self.s)
        by_sync = issue("KIS-2", ["cve-scan"], done=True, closed_by_sync=True, hash=h)
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: by_sync}), [("reopen", self.sid)])
        by_person = issue("KIS-2", ["cve-scan"], done=True, hash=h)
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: by_person}), [("reopen", self.sid)])
        canceled = dict(issue("KIS-2", ["cve-scan"], done=True, hash=h), canceled=True)
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: canceled}), [])
        self.assertIn("in the branch name or the PR title", self.s["markdown"])

    def test_links_same_repo_only_and_major_upgrade_blocks(self):
        repo = "retail-store-sample-app"
        everything = [
            issue("KIS-2", ["cve-scan", repo, "service-cart"], "CVE-RETAIL-CART: Fix"),
            issue("KIS-54", [repo, "modernization", "service-cart"], "MOD-04: Spring Boot"),
            issue("KIS-3", [repo, "service-cart"], "FEAT-01: Cart limit"),
            issue("KIS-20", ["cve-scan", "opentelemetry-demo", "service-cart"], "CVE-OTEL-CART: Fix"),
        ]
        self.assertEqual(sync.wanted_links([self.s], everything),
                         {("blocks", "KIS-54", "KIS-2"), ("related", "KIS-2", "KIS-3")})
        everything[0]["relations"] = [("related", "KIS-3")]
        everything[1]["relations"] = [("blocks", "KIS-2")]
        self.assertEqual(sync.wanted_links([self.s], everything) - sync.existing_links(everything), set())


if __name__ == "__main__":
    unittest.main()
