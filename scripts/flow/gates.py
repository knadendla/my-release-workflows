#!/usr/bin/env python3
"""Reads an app's gates file (.github/flow/gates.yml) for the Plan job.

Usage: gates.py <gates file>   (writes to $GITHUB_OUTPUT when set, otherwise prints)

A gate is a check that can stop a change. Each one has a name, a kind, and on_fail:
  block - the change cannot merge (pull request) / is not released (baseline branch)
  hold  - a pull request waits for a reviewer's approval
  warn  - only reported

Kinds:
  new-cves              a fixable CVE at `severity` that the component's Linear issue does not
                        list yet (mode new), or any (mode any); each CVE scan job checks and
                        records it, and this gate decides with the others in stage 8
  new-dependency-vulns  dependencies this change adds with known vulnerabilities at `severity`
                        (GitHub dependency review of the change against its base)
  verification-suite    the shared verification suite (`types`: ui, api or both) against the
                        environment, scored against `min_pass_rate`
  linear                the app's open security issues in Linear within `max_open`
                        (e.g. critical=0,high=5 or total=10); on the baseline branch it only warns
  command               any command in the app repo (`run`), given APP_URL, VARIANT,
                        IMAGE_REPOSITORY and TAGS; passes when it exits 0

Any gate can set `enabled: false`; verification-suite and command gates can set
`full_scope_only: true` to run only on manual runs with test_scope all.

Without a gates file the gates come from the older settings (MIN_PASS_RATE, CVE_FAIL_SEVERITY,
CVE_FAIL_MODE, LINEAR_MAX_OPEN, EXTRA_TESTS_COMMAND in the environment), so nothing changes for an
app until it adds one.

Outputs: gates (every enabled gate, JSON), gate_matrix (the gates that run as their own job, one
per gate and environment variant), cve_severity and cve_mode (for the CVE scan jobs).
"""
import json
import os
import re
import sys

KINDS = {
    # kind: (default on_fail, runs once per environment variant, needs the environment)
    "new-cves": ("block", False, False),
    "new-dependency-vulns": ("block", False, False),
    "verification-suite": ("hold", True, True),
    "linear": ("block", False, False),
    "command": ("hold", True, True),
}
ON_FAIL = ("block", "hold", "warn")


def load(path: str) -> list[dict] | None:
    if not os.path.isfile(path):
        return None
    import yaml  # PyYAML ships with the GitHub runner images

    doc = yaml.safe_load(open(path)) or {}
    gates = doc.get("gates") if isinstance(doc, dict) else doc
    if not isinstance(gates, list):
        sys.exit(f"{path}: expected a 'gates:' list")
    return gates


def from_settings(env: dict) -> list[dict]:
    """The gates an app had before gates files: the same behaviour, written as gates."""
    gates = [{"name": "Verification suite", "kind": "verification-suite", "types": "both",
              "min_pass_rate": env.get("MIN_PASS_RATE") or "90"}]
    if env.get("CVE_FAIL_SEVERITY"):
        gates.append({"name": "New CVEs", "kind": "new-cves", "severity": env["CVE_FAIL_SEVERITY"],
                      "mode": env.get("CVE_FAIL_MODE") or "new"})
    if env.get("LINEAR_MAX_OPEN"):
        gates.append({"name": "Open security issues", "kind": "linear", "max_open": env["LINEAR_MAX_OPEN"]})
    if env.get("EXTRA_TESTS_COMMAND"):
        gates.append({"name": "App's own e2e tests", "kind": "command", "run": env["EXTRA_TESTS_COMMAND"],
                      "full_scope_only": True})
    return gates


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "gate"


def normalise(raw: list[dict], env: dict) -> list[dict]:
    gates, seen = [], set()
    for i, g in enumerate(raw, 1):
        if not isinstance(g, dict) or not g.get("name") or not g.get("kind"):
            sys.exit(f"gate {i}: needs a name and a kind")
        kind = g["kind"]
        if kind not in KINDS:
            sys.exit(f"gate '{g['name']}': unknown kind '{kind}' (one of: {', '.join(KINDS)})")
        on_fail = g.get("on_fail") or KINDS[kind][0]
        if on_fail not in ON_FAIL:
            sys.exit(f"gate '{g['name']}': on_fail must be one of {', '.join(ON_FAIL)}")
        if kind in ("new-cves", "new-dependency-vulns", "linear") and on_fail == "hold":
            sys.exit(f"gate '{g['name']}': a {kind} gate can block or warn, not hold")
        if g.get("enabled", True) is False:
            continue
        if g.get("full_scope_only") and env.get("TEST_SCOPE") != "all":
            continue
        s = slug(g["name"])
        if s in seen:
            sys.exit(f"gate '{g['name']}': two gates have the same name")
        seen.add(s)
        g = {**g, "slug": s, "on_fail": on_fail}
        if kind == "verification-suite":
            g["types"] = str(g.get("types") or "both")
            if g["types"] not in ("both", "ui", "api"):
                sys.exit(f"gate '{g['name']}': types must be both, ui or api")
            # a manual run's test_types narrows the gates that test both
            if g["types"] == "both" and env.get("TEST_TYPES") in ("ui", "api"):
                g["types"] = env["TEST_TYPES"]
            g["min_pass_rate"] = str(g.get("min_pass_rate", 90))
        elif kind == "new-cves":
            g["severity"] = str(g.get("severity") or "CRITICAL,HIGH").upper().replace(" ", "")
            g["mode"] = g.get("mode") or "new"
            if g["mode"] not in ("new", "any"):
                sys.exit(f"gate '{g['name']}': mode must be new or any")
        elif kind == "new-dependency-vulns":
            g["severity"] = str(g.get("severity") or "critical,high").lower().replace(" ", "")
        elif kind == "linear":
            if not g.get("max_open"):
                sys.exit(f"gate '{g['name']}': needs max_open, e.g. critical=0,high=5")
            g["max_open"] = str(g["max_open"])
        elif kind == "command":
            if not g.get("run"):
                sys.exit(f"gate '{g['name']}': needs run, the command to run")
        gates.append(g)
    if sum(g["kind"] == "new-cves" for g in gates) > 1:
        sys.exit("only one new-cves gate is allowed")
    return gates


def main() -> None:
    path = sys.argv[1] if len(sys.argv) > 1 else ".github/flow/gates.yml"
    env = os.environ
    raw = load(path)
    source = path if raw is not None else "repository settings (no gates file)"
    gates = normalise(raw if raw is not None else from_settings(env), env)

    variants = json.loads(env.get("VARIANTS") or '["branch"]')
    matrix = []
    for g in gates:
        for v in variants if KINDS[g["kind"]][1] else ["branch"]:
            matrix.append({"name": g["name"] if v == "branch" else f"{g['name']} ({v})", "slug": g["slug"],
                           "variant": v, "kind": g["kind"], "gate": json.dumps(g)})
    cve = next((g for g in gates if g["kind"] == "new-cves"), None)
    out = {
        "gates": json.dumps(gates),
        "gate_matrix": json.dumps(matrix),
        "cve_severity": cve["severity"] if cve else "",
        "cve_mode": cve["mode"] if cve else "",
        "cve_on_fail": "",  # kept so older callers stay valid: the New CVEs gate is a stage-8 job now
    }
    target = env.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a") as f:
            for k, v in out.items():
                f.write(f"{k}={v}\n")
    else:
        print(json.dumps({k: (json.loads(v) if k in ("gates", "gate_matrix") else v) for k, v in out.items()}, indent=2))

    lines = [f"### Gates (from {source})", "", "| Gate | Kind | On fail | Setting |", "| --- | --- | --- | --- |",
             "| Unit tests | always on | block | per changed component |"]
    for g in gates:
        setting = {"new-cves": lambda: f"{g['severity']}, mode {g['mode']}",
                   "new-dependency-vulns": lambda: g["severity"],
                   "verification-suite": lambda: f"{g['types']}, min {g['min_pass_rate']}%",
                   "linear": lambda: g["max_open"],
                   "command": lambda: f"`{g['run']}`"}[g["kind"]]()
        lines.append(f"| {g['name']} | {g['kind']} | {g['on_fail']} | {setting} |")
    summary = env.get("GITHUB_STEP_SUMMARY")
    text = "\n".join(lines) + "\n"
    if summary:
        with open(summary, "a") as f:
            f.write(text)
    else:
        print(text, file=sys.stderr)


if __name__ == "__main__":
    main()
