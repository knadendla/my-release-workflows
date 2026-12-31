"""Offline checks of the end-to-end flow: the master (app-flow.yml), its modules and their scripts.

Catches wiring mistakes GitHub only reports when a run starts: a module input that is passed but not
declared (or required but not passed), a needs or output that does not exist, a module job that asks
for more token permissions than its calling job grants, a script that is missing.

Also runs the scripts the modules use on small fixtures.
"""
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPTS = ROOT / "scripts" / "flow"
MASTER = "app-flow.yml"
LEVELS = {"none": 0, "read": 1, "write": 2}


def load(name: str) -> dict:
    doc = yaml.safe_load((WORKFLOWS / name).read_text())
    doc["on"] = doc.pop(True, doc.get("on"))  # YAML 1.1 reads the key `on` as true
    return doc


def call(doc: dict) -> dict:
    on = doc["on"]
    return (on.get("workflow_call") or {}) if isinstance(on, dict) else {}


def local_module(job: dict) -> str | None:
    uses = job.get("uses", "")
    return uses.removeprefix("./.github/workflows/") if uses.startswith("./.github/workflows/") else None


def permissions(perms, default: dict) -> dict:
    if perms is None:
        return default
    if perms in ("read-all", "write-all"):
        return {"*": perms.split("-")[0]}
    return dict(perms)


def level(perms: dict, scope: str) -> int:
    return LEVELS[perms.get(scope, perms.get("*", "none"))]


class MasterWiring(unittest.TestCase):
    def setUp(self):
        self.master = load(MASTER)
        self.jobs = self.master["jobs"]

    def test_every_job_calls_a_module(self):
        for job_id, job in self.jobs.items():
            module = local_module(job)
            self.assertIsNotNone(module, f"{job_id}: the master only calls modules")
            self.assertTrue((WORKFLOWS / module).is_file(), f"{job_id}: {module} does not exist")

    def test_inputs_match_the_modules(self):
        for job_id, job in self.jobs.items():
            declared = call(load(local_module(job))).get("inputs") or {}
            given = job.get("with") or {}
            for key in given:
                self.assertIn(key, declared, f"{job_id}: passes {key}, which {job['uses']} does not declare")
            for key, spec in declared.items():
                if spec.get("required") and "default" not in spec:
                    self.assertIn(key, given, f"{job_id}: {job['uses']} needs input {key}")

    def test_secrets_match_the_modules(self):
        master_secrets = call(self.master).get("secrets") or {}
        for job_id, job in self.jobs.items():
            declared = call(load(local_module(job))).get("secrets") or {}
            for key, value in (job.get("secrets") or {}).items():
                self.assertIn(key, declared, f"{job_id}: passes secret {key}, not declared by the module")
                for used in re.findall(r"secrets\.(\w+)", str(value)):
                    self.assertIn(used, master_secrets, f"{job_id}: secret {used} is not a master secret")

    def test_needs_and_outputs_exist(self):
        for job_id, job in self.jobs.items():
            needs = job.get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            for need in needs:
                self.assertIn(need, self.jobs, f"{job_id}: needs unknown job {need}")
            text = yaml.safe_dump(job)
            for need, output in re.findall(r"needs\.([\w-]+)\.outputs\.(\w+)", text):
                self.assertIn(need, needs, f"{job_id}: reads needs.{need} without needing it")
                outputs = call(load(local_module(self.jobs[need]))).get("outputs") or {}
                self.assertIn(output, outputs, f"{job_id}: {need} has no output {output}")

    def test_no_cycles(self):
        graph = {j: set([job["needs"]] if isinstance(job.get("needs"), str) else job.get("needs") or [])
                 for j, job in self.jobs.items()}
        done: set[str] = set()
        while graph:
            ready = [j for j, deps in graph.items() if deps <= done]
            self.assertTrue(ready, f"cycle among {sorted(graph)}")
            for j in ready:
                done.add(j)
                del graph[j]

    def test_calling_jobs_grant_what_the_modules_need(self):
        top = permissions(self.master.get("permissions"), {"*": "write"})
        for job_id, job in self.jobs.items():
            granted = permissions(job.get("permissions"), top)
            module = load(local_module(job))
            module_default = permissions(module.get("permissions"), granted)
            for inner_id, inner in module["jobs"].items():
                wanted = permissions(inner.get("permissions"), module_default)
                for scope, value in wanted.items():
                    self.assertLessEqual(
                        LEVELS[value], level(granted, scope),
                        f"{job_id} -> {job['uses']} job {inner_id} wants {scope}: {value}")

    def test_master_inputs_are_declared(self):
        declared = call(self.master)["inputs"]
        for used in set(re.findall(r"inputs\.(\w+)", (WORKFLOWS / MASTER).read_text())):
            self.assertIn(used, declared, f"{MASTER} uses undeclared input {used}")


class Modules(unittest.TestCase):
    def modules(self):
        return sorted(p.name for p in WORKFLOWS.glob("*.yml")
                      if isinstance(load(p.name)["on"], dict) and "workflow_call" in load(p.name)["on"])

    def test_inputs_used_are_declared(self):
        for name in self.modules():
            declared = call(load(name)).get("inputs") or {}
            for used in set(re.findall(r"inputs\.(\w+)", (WORKFLOWS / name).read_text())):
                self.assertIn(used, declared, f"{name} uses undeclared input {used}")

    def test_outputs_point_at_job_outputs(self):
        for name in self.modules():
            doc = load(name)
            for out, spec in (call(doc).get("outputs") or {}).items():
                job, value = re.fullmatch(r"\$\{\{ jobs\.([\w-]+)\.outputs\.(\w+) \}\}", spec["value"]).groups()
                self.assertIn(value, doc["jobs"][job].get("outputs") or {}, f"{name}: output {out}")

    def test_scripts_exist_and_are_executable(self):
        for p in WORKFLOWS.glob("*.yml"):
            for script in re.findall(r"\.flow-tools/(scripts/flow/[\w.-]+)", p.read_text()):
                path = ROOT / script
                self.assertTrue(path.is_file(), f"{p.name}: {script} is missing")
                if path.suffix == ".sh":
                    self.assertTrue(path.stat().st_mode & stat.S_IXUSR, f"{script} is not executable")

    def test_scripts_come_from_the_modules_own_commit(self):
        for p in WORKFLOWS.glob("*.yml"):
            text = p.read_text()
            for repo in re.findall(r"repository: (\S+)", text):
                self.assertTrue(repo.startswith("${{"),
                                f"{p.name}: {repo} is hard-coded; check out the scripts with "
                                "job.workflow_repository/job.workflow_sha (or take the repository as an input)")


def run(script: str, *args: str, env: dict, cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(SCRIPTS / script), *args], env={**os.environ, **env}, cwd=cwd,
                          capture_output=True, text=True)


class Scripts(unittest.TestCase):
    def test_shell_syntax(self):
        for script in SCRIPTS.glob("*.sh"):
            result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"{script.name}: {result.stderr}")

    def gates(self, *gates):
        return json.dumps([{"name": n, "slug": s, "kind": k, "on_fail": o} for n, s, k, o in gates])

    def write_gate(self, results, slug, ok, on_fail, simulated=False, detail="d", variant="branch"):
        d = Path(results, f"gate-{variant}-{slug}")
        d.mkdir(parents=True)
        (d / "gate.json").write_text(json.dumps({"name": slug, "slug": slug, "kind": "command", "variant": variant,
                                                 "ok": ok, "on_fail": on_fail, "simulated": simulated,
                                                 "detail": detail}))

    def decide(self, results, **env):
        base = {"UNIT": "success", "BUILD": "success", "SCAN": "success", "LAUNCH": "success",
                "CVE_ON_FAIL": "block", "AUTO_MERGE": "true", "SHA": "abcdef1234", "RUN_URL": "u",
                "PR": "", "GITHUB_OUTPUT": str(Path(results, "out")), "GITHUB_STEP_SUMMARY": ""}
        base.update(env)
        result = run("ready-to-merge.sh", results, env=base, cwd=results)
        out = dict(line.split("=", 1) for line in Path(results, "out").read_text().splitlines())
        return result, out["decision"]

    def test_ready_to_merge_decisions(self):
        gates = self.gates(("UI", "ui", "verification-suite", "hold"), ("Deps", "deps", "new-dependency-vulns", "block"),
                           ("CVEs", "cves", "new-cves", "block"))
        # New CVEs is a stage-8 gate job like the others; a failed CVE scan job means the scanner broke
        ok = {"ui": (True, "hold"), "deps": (True, "block"), "cves": (True, "block")}
        cases = [
            (ok, {}, "pass", 0),
            ({**ok, "ui": (False, "hold")}, {}, "hold", 0),
            ({"ui": (True, "hold"), "cves": (True, "block")}, {}, "hold", 0),  # deps did not run
            ({**ok, "deps": (False, "block")}, {}, "fail", 1),
            ({**ok, "deps": (False, "warn")}, {}, "pass", 0),
            ({**ok, "cves": (False, "block")}, {}, "fail", 1),  # new CVEs, enforced
            ({**ok, "cves": (False, "warn")}, {}, "pass", 0),  # new CVEs, audit mode
            (ok, {"SCAN": "failure"}, "fail", 1),
            (ok, {"UNIT": "failure"}, "fail", 1),
        ]
        for written, env, decision, code in cases:
            with self.subTest(written=written, env=env), tempfile.TemporaryDirectory() as results:
                for slug, (ok, on_fail) in written.items():
                    self.write_gate(results, slug, ok, on_fail)
                result, got = self.decide(results, GATES=gates, **env)
                self.assertEqual(got, decision, result.stdout + result.stderr)
                self.assertEqual(result.returncode, code)
                self.assertTrue(Path(results, "comment.md").read_text().startswith("<!-- torque-env-report -->"))

    def test_simulated_gate_holds(self):
        with tempfile.TemporaryDirectory() as results:
            self.write_gate(results, "ui", True, "hold", simulated=True)
            _, decision = self.decide(results, GATES=self.gates(("UI", "ui", "verification-suite", "hold")))
            self.assertEqual(decision, "hold")

    def test_release_notes_keep_the_rows_deploy_versions_reads(self):
        matrix = json.dumps([{"name": "cart", "ref": "r", "baseline_ref": "ghcr.io/o/r/cart:baseline"}])
        with tempfile.TemporaryDirectory() as tmp:
            result = run("release-notes.sh", env={"MATRIX": matrix, "VERSION": "v2026.12.27-5", "SHA": "abc",
                                                  "SCAN_RESULT": "success", "TORQUE_SPACE": "",
                                                  "UNIT_TESTS_SCRIPT": "u.sh", "RUN_URL": "url"}, cwd=tmp)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("| cart | `ghcr.io/o/r/cart:v2026.12.27-5` |", result.stdout)
        self.assertIn("simulated", result.stdout)

    def test_flow_summary(self):
        needs = {"plan": {"result": "success"}, "unit-tests": {"result": "success"}, "build": {"result": "failure"},
                 "merge": {"result": "success"}}
        with tempfile.TemporaryDirectory() as results:
            self.write_gate(results, "ui", False, "hold", detail="50% passed")
            result = run("flow-summary.sh", results, cwd=results, env={
                "NEEDS": json.dumps(needs), "VERSION": "", "CHANGED": "cart", "TORQUE_SPACE": "",
                "GATES": self.gates(("UI", "ui", "verification-suite", "hold"), ("Lin", "lin", "linear", "block")),
                "CVE_ON_FAIL": "", "DECISION": "hold", "AUTO_MERGE": "true", "BASELINE_BRANCH": "main",
                "GITHUB_REF_NAME": "b", "GITHUB_EVENT_NAME": "pull_request"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("| 3. Build and store | ❌ failed |", result.stdout)
        self.assertIn("| 5. Version the images | ➖ skipped |", result.stdout)
        self.assertIn("(decision: hold)", result.stdout)
        self.assertIn("| ui | command | hold | ❌ 50% passed |", result.stdout)
        self.assertIn("| Lin | linear | block | ➖ did not run |", result.stdout)


if __name__ == "__main__":
    unittest.main()
