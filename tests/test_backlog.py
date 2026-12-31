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
        self.assertIn("| HIGH | `tar` | 8.0.2 | CVE-1, CVE-2 | [#1](", s["markdown"])  # advisories, then alert links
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

    def test_closed_as_fixed_only_when_rescanned_clean(self):
        open_issue = {self.sid: issue("KIS-2", ["cve-scan"])}
        self.assertEqual(self.kinds([], {self.sid}, open_issue), [("fixed", self.sid)])
        self.assertEqual(self.kinds([], set(), open_issue), [])  # image failed to scan: leave it
        marked = {self.sid: dict(issue("KIS-2", ["cve-scan", "fixed-in-scan"]), fixed=True)}
        self.assertEqual(self.kinds([], {self.sid}, marked), [])  # recorded once
        done = {self.sid: issue("KIS-2", ["cve-scan"], done=True)}  # closed by your automation first
        self.assertEqual(self.kinds([], {self.sid}, done), [("fixed", self.sid)])

    def test_closed_issue_whose_findings_remain_is_reopened(self):
        h = sync.wanted_hash(self.s)
        done = issue("KIS-2", ["cve-scan"], done=True, hash=h)  # closed by hand, still found: reopened
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: done}), [("reopen", self.sid)])
        closed = dict(issue("KIS-2", ["cve-scan", "fixed-in-scan"], done=True, hash=h), fixed=True)
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: closed}), [("reopen", self.sid)])  # back
        still_open = dict(issue("KIS-2", ["cve-scan", "fixed-in-scan"], hash=h), fixed=True)
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: still_open}), [("back", self.sid)])
        canceled = dict(issue("KIS-2", ["cve-scan"], done=True, hash=h), canceled=True)  # won't fix
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: canceled}), [])
        self.assertEqual(self.kinds([self.s], {self.sid}, {self.sid: issue("KIS-2", ["cve-scan"], hash=h)}), [])
        self.assertIn("in the branch name or the PR title", self.s["markdown"])

    def test_one_subtask_per_cve_titled_by_the_cve_alone(self):
        subs = sync.subtasks(self.s)
        self.assertEqual(len({c["cve"] for c in subs}), len(subs))
        self.assertTrue(all(c["parent"] == self.sid and c["severity"] in ("CRITICAL", "HIGH") for c in subs))
        tomcat = next(c for c in subs if "tomcat-embed-core" in c["title"])
        self.assertRegex(tomcat["cve"], r"^CVE-\d{4}-\d+$")
        self.assertEqual(sync.title(tomcat), f"{tomcat['cve']}: Upgrade tomcat-embed-core to 10.1.62 in cart")
        self.assertIn("`org.apache.tomcat.embed:tomcat-embed-core`", tomcat["markdown"])
        self.assertEqual(sync.labels(tomcat), ["cve-scan-subtask", "module-cart", "retail-store-sample-app",
                                               "severity-critical"])  # a view groups by app and module
        self.assertNotIn("cve-scan", sync.labels(tomcat))  # the Linear gates count parents only
        self.assertIsNone(sync.tracked_ids(tomcat["markdown"]))  # not read as an ID list by the CVE gate

    def test_subtask_found_again_by_parent_and_cve(self):
        sub = sync.subtasks(self.s)[0]
        linear = dict(issue("KIS-9", ["cve-scan-subtask"], title=sync.title(sub), hash=sync.wanted_hash(sub)),
                      parent=self.sid)
        other_app = dict(linear, key="KIS-10", parent="CVE-BOUTIQUE-CART")  # same CVE, another task
        subs = sync.existing_subtasks([linear, other_app])
        self.assertIs(subs[sub["id"]], linear)
        self.assertEqual(sync.plan([sub], {sub["id"]}, subs), [])  # unchanged: no duplicate, no update

    def test_subtask_records_first_found_last_seen_and_build_count(self):
        sub = sync.subtasks(self.s)[0]
        b1 = sync.with_history(sub, None)
        self.assertIn("**First found:** 2026-12-25, image", b1["markdown"])
        self.assertIn("**Seen in:** 1 build\n", b1["markdown"])
        same_build = sync.with_history(sub, {"description": b1["markdown"]})
        self.assertEqual(same_build["markdown"], b1["markdown"])  # rerun of one build: no update
        later = dict(self.s, digest="sha256:9f3e00000000000000", scanned_at="2026-12-29T10:00:00Z")
        b2 = sync.with_history(sync.subtasks(later)[0], {"description": b1["markdown"].replace("**", "")})
        self.assertIn("**First found:** 2026-12-25, image", b2["markdown"])  # kept, even as Linear reformats it
        self.assertIn("**Last seen:** 2026-12-29, image", b2["markdown"])
        self.assertIn("**Seen in:** 2 builds", b2["markdown"])
        old = dict(issue("KIS-9", ["cve-scan-subtask"], hash=sync.wanted_hash(b1)), description=b1["markdown"])
        self.assertEqual([a[0] for a in sync.plan([b2], {b2["id"]}, {b2["id"]: old})], ["update"])

    def test_subtask_marked_fixed_when_its_cve_is_gone_not_when_unscanned(self):
        sub = sync.subtasks(self.s)[0]
        fixed = cve.story(report(vulnerabilities=[v for v in REPORT["vulnerabilities"] if v["id"] != sub["cve"]]))
        subs = {sub["id"]: issue("KIS-9", ["cve-scan-subtask"])}
        self.assertEqual(sync.gone_subtasks([fixed], {self.sid}, subs), {sub["id"]})
        self.assertEqual(sync.gone_subtasks([self.s], {self.sid}, subs), set())  # still there
        self.assertEqual(sync.gone_subtasks([], set(), subs), set())  # image failed to scan: leave it
        self.assertEqual(sync.gone_subtasks([], {self.sid}, subs), {sub["id"]})  # parent clean: close with it

    def test_dependabot_subtasks_one_per_advisory(self):
        (s,) = github_alerts.stories("retail-store-sample-app", "dependabot", [
            dependabot(1, "src/checkout/yarn.lock", "tar", "high", "7.5.4", "CVE-1"),
            dependabot(2, "src/checkout/yarn.lock", "tar", "medium", "8.0.2", "CVE-2"),
            dependabot(3, "src/checkout/yarn.lock", "aws-sdk", "low", None, "CVE-3")])
        (c,) = sync.subtasks(s)  # high only; CVE-2 (medium) and CVE-3 (no fix) stay in the parent
        self.assertEqual((sync.title(c), c["severity"]), ("CVE-1: Upgrade tar to 7.5.4 in checkout", "HIGH"))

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

class MockFlowTest(unittest.TestCase):
    def test_four_mock_builds_create_record_close_and_reopen(self):
        spec = importlib.util.spec_from_file_location("mock_flow", ROOT / "scripts" / "mock-flow.py")
        mock = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mock)
        alerts_fetch = github_alerts.fetch
        try:
            linear = mock.run(quiet=True)
        finally:
            github_alerts.fetch = alerts_fetch
        issues = list(linear.issues.values())
        # fixed findings are closed, and a CVE that comes back reopens its closed sub-issue
        self.assertEqual(linear.state_changes, ["KIS-5 closed", "KIS-11 closed", "KIS-20 closed", "KIS-11 reopened"])
        self.assertEqual((sum(not i["parent"] for i in issues), sum(bool(i["parent"]) for i in issues)), (7, 15))
        self.assertEqual(len({(i["parent"], i["title"].split(":")[0]) for i in issues}), len(issues))  # no duplicates
        cart_tomcat = next(i for i in issues if i["title"].startswith("CVE-2026-118028: ") and "module-cart" in i["labels"])
        self.assertEqual([c.split(" is ")[1].split(" in build")[0] for c in cart_tomcat["comments"]], ["new", "fixed", "back"])
        self.assertEqual(cart_tomcat["state"], "unstarted")  # open again while its CVE is back
        self.assertIn("**Seen in:** 2 builds", cart_tomcat["description"])


if __name__ == "__main__":
    unittest.main()
