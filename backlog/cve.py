"""CVE stories from Trivy reports: the story text Devin works from, and the packages to fix.

A report is the JSON scripts/cve-report.py writes per image (repo, component, image, digest,
scanner, scanned_at, os, counts, vulnerabilities). Every component with a fixable CVE gets a
story, CVE-<APP>-<COMPONENT>: "critical and high" when it has those, otherwise "lower-severity".
"""
import re
import subprocess

MAX_ROWS = 40
SEVERITY_RANK = {s: i for i, s in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"])}
ENV_TESTS = "https://github.com/knadendla/demo-verification-suite/tree/main/env-tests"

APPS = {
    "retail-store-sample-app": {
        "abbr": "RETAIL",
        "regression": """yarn nx run-many -t test --projects=tag:service
yarn nx run-many -t test:integration --projects=tag:service
docker compose --project-directory src/app up --build --detach --wait
bash src/e2e/scripts/run-docker.sh --network app_default 'http://ui:8080'""",
        "baseline": "Baseline: all suites pass; e2e 14 passed, 6 pending (search specs).",
    },
    "microservices-demo": {
        "abbr": "BOUTIQUE",
        "regression": """for s in checkoutservice shippingservice productcatalogservice frontend; do (cd src/$s && go test ./...); done
dotnet test src/cartservice/
docker build src/{component_dir}""",
        "baseline": "Baseline: Go and C# unit tests pass.",
    },
    "opentelemetry-demo": {
        "abbr": "OTEL",
        "regression": """make build service={component}
make start-minimal   # or make start for the full demo
python3 ./internal/tools/sanitycheck.py""",
        "baseline": "Baseline: the image builds (some services run their unit tests during the build) and the demo starts healthy.",
    },
}

BRANCH = "demo-baseline-v1"
# Trivy package type -> manifest files that declare it, and how to describe the change.
MANIFESTS = [
    ({"jar"}, ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.properties"), "Java libraries"),
    ({"gobinary", "gomod"}, ("go.mod", "go.sum"), "Go modules"),
    ({"node-pkg", "npm", "yarn", "pnpm"}, ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"), "Node.js packages"),
    ({"python-pkg", "pip", "pipenv", "poetry", "uv"}, ("requirements.txt", "requirements.in", "pyproject.toml", "poetry.lock", "uv.lock"), "Python packages"),
    ({"dotnet-core", "nuget", "dotnet-deps"}, (".csproj", "Directory.Packages.props", "packages.lock.json"), ".NET packages"),
    ({"cargo", "rust-binary"}, ("Cargo.toml", "Cargo.lock"), "Rust crates"),
    ({"composer", "composer-vendor"}, ("composer.json", "composer.lock"), "PHP packages"),
    ({"gemspec", "bundler"}, ("Gemfile", "Gemfile.lock"), "Ruby gems"),
    ({"hex"}, ("mix.exs", "mix.lock"), "Elixir packages"),
]
_TREES: dict[str, list[str]] = {}


def tree(repo: str) -> list[str]:
    """File paths on the baseline branch, via the GitHub API (gh CLI, GH_TOKEN in CI)."""
    if repo not in _TREES:
        try:
            out = subprocess.run(
                ["gh", "api", f"repos/knadendla/{repo}/git/trees/{BRANCH}?recursive=1", "--jq", ".tree[].path"],
                check=True, capture_output=True, text=True,
            ).stdout
            _TREES[repo] = out.splitlines()
        except (OSError, subprocess.CalledProcessError):
            _TREES[repo] = []
    return _TREES[repo]


def version_key(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


def closest_fix(installed: str, fixed: str) -> str:
    """Smallest fixed version above the installed one, preferring the same release line."""
    have = version_key(installed)
    candidates = [f.strip() for f in fixed.split(",") if f.strip()]
    newer = [f for f in candidates if version_key(f) > have] or candidates
    for depth in (2, 1, 0):
        same_line = [f for f in newer if version_key(f)[:depth] == have[:depth]]
        if same_line:
            return min(same_line, key=version_key)
    return min(newer, key=version_key)


def source_dir(component: str) -> str:
    return f"src/{component}"


def code_section(repo: str, component: str, urgent: list[dict]) -> str:
    files = [f for f in tree(repo) if f.startswith(source_dir(component) + "/") and "/node_modules/" not in f]
    by_type: dict[str, list[dict]] = {}
    for v in urgent:
        by_type.setdefault(v["type"], []).append(v)

    def bumps(vulns: list[dict]) -> str:
        best: dict[str, str] = {}
        for v in vulns:
            target = closest_fix(v["installed"], v["fixed"])
            current = best.get(v["package"])
            # Several CVEs in one package: the highest of their minimal fixes covers them all.
            if current is None or version_key(target) > version_key(current):
                best[v["package"]] = target
        return ", ".join(f"`{p}` -> {f}" for p, f in sorted(best.items()))

    def link(path: str) -> str:
        return f"[`{path}`](https://github.com/knadendla/{repo}/blob/{BRANCH}/{path})"

    lines = []
    handled = set()
    for types, names, label in MANIFESTS:
        vulns = [v for t, vs in by_type.items() if t in types for v in vs]
        if not vulns:
            continue
        handled |= types
        found = sorted(f for f in files if f.rsplit("/", 1)[-1] in names or f.endswith(tuple(n for n in names if n.startswith("."))))
        where = ", ".join(link(f) for f in found[:6]) if found else (
            f"no manifest under `{source_dir(component)}/`; the library comes from a transitive dependency or the base image")
        lines.append(f"- {label}: {where}. Bump {bumps(vulns)}.")
    os_vulns = [v for t, vs in by_type.items() if t not in handled for v in vs]
    if os_vulns:
        dockerfiles = sorted(f for f in files if f.rsplit("/", 1)[-1].startswith("Dockerfile"))
        where = ", ".join(link(f) for f in dockerfiles) or f"the image's Dockerfile under `{source_dir(component)}/`"
        lines.append(
            f"- OS packages ({', '.join(sorted({v['type'] for v in os_vulns}))}): {where}. Move to a patched base image "
            f"or update the packages: {bumps(os_vulns)}."
        )
    return (
        "## Code to change\n\n"
        f"Start from these files in `{repo}` (paths from the repository root):\n\n" + "\n".join(lines) + "\n\n"
    )


def slug(text: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", text.upper()).strip("-")


def story_id(repo: str, component: str) -> str:
    return f"CVE-{APPS[repo]['abbr']}-{slug(component)}"


def fixable(report: dict) -> list[dict]:
    seen, out = set(), []
    for v in report["vulnerabilities"]:
        key = (v["id"], v["package"], v["installed"])
        if v["fixed"] and key not in seen:
            seen.add(key)
            out.append(v)
    return sorted(out, key=lambda v: (SEVERITY_RANK.get(v["severity"], 9), v["id"], v["package"]))


def packages_to_fix(vulns: list[dict]) -> list[dict]:
    """One row per package: the version that clears every fixable CVE in it."""
    plan: dict[tuple, dict] = {}
    for v in vulns:
        target = closest_fix(v["installed"], v["fixed"])
        p = plan.setdefault((v["package"], v["installed"], v["type"]), {
            "package": v["package"], "type": v["type"], "installed": v["installed"],
            "upgrade_to": target, "severity": v["severity"], "cves": [], "by_cve": {}})
        if version_key(target) > version_key(p["upgrade_to"]):
            p["upgrade_to"] = target
        if SEVERITY_RANK.get(v["severity"], 9) < SEVERITY_RANK.get(p["severity"], 9):
            p["severity"] = v["severity"]
        if v["id"] not in p["cves"]:
            p["cves"].append(v["id"])
        seen = p["by_cve"].get(v["id"])  # each CVE's own severity and fixed version, for its sub-issue
        if not seen or version_key(target) > version_key(seen["upgrade_to"]):
            p["by_cve"][v["id"]] = {"severity": v["severity"], "upgrade_to": target}
    return sorted(plan.values(), key=lambda p: (SEVERITY_RANK.get(p["severity"], 9), p["package"]))


def story(report: dict) -> dict | None:
    """The CVE story for one image, or None when nothing in it can be fixed."""
    repo, component = report["repo"], report["component"]
    app = APPS[repo]
    vulns = fixable(report)
    if not vulns:
        return None
    urgent = [v for v in vulns if v["severity"] in ("CRITICAL", "HIGH")]
    focus = urgent or vulns
    sid = story_id(repo, component)
    crit = sum(1 for v in urgent if v["severity"] == "CRITICAL")
    c = report["counts"]
    types = sorted({v["type"] for v in focus if v["type"]})
    os_info = report.get("os") or {}
    component_dir = "cartservice/src" if component == "cartservice" else component
    what = "critical and high" if urgent else "lower-severity (medium, low or unrated)"
    rows = [
        f"| {v['severity']} | {('[' + v['id'] + '](' + v['url'] + ')') if v['url'] else v['id']} | "
        f"{v['package']} | {v['installed']} | {v['fixed']} | {v['type']} |"
        for v in focus[:MAX_ROWS]
    ]
    more = f"\n\n{len(focus) - MAX_ROWS} more are not listed here." if len(focus) > MAX_ROWS else ""
    # Every fixable CVE ID in the image, whatever the table shows: Linear search finds the issue by any
    # of them, and the CVE gate (scripts/flow/cve-gate.sh) reads this list to tell new CVEs from known ones.
    ids = sorted({v["id"] for v in vulns}, key=lambda i: (i.split("-")[0], [int(n) for n in re.findall(r"\d+", i)]))
    all_ids = f"**All fixable CVE IDs in this image ({len(ids)}):** {', '.join(ids)}\n\n" if ids else ""
    found = (f"{crit} critical and {len(urgent) - crit} high CVEs have a fixed version" if urgent
             else f"No critical or high CVEs; {len(vulns)} lower-severity CVEs have a fixed version")
    md = f"""**Use case:** CVE remediation
**Technology:** {component} container image ({os_info.get('Family', 'unknown')} {os_info.get('Name', '')}; {', '.join(types) or 'n/a'})
**Story branch:** `demo/{sid.lower()}`
**Environment:** Torque ephemeral environment (pull request)
**Image scanned:** `{report['image']}` `{report['digest']}` on {report['scanned_at'][:10]} with `{report['scanner']}`

## Requirement

Resolve the fixable {what} CVEs in the `{component}` image by updating the affected dependencies
or base image to the lowest compatible fixed version. Do not change behaviour.

## Findings

{found} (all severities in the image: {c['CRITICAL']} critical, {c['HIGH']} high, {c['MEDIUM']} medium,
{c['LOW']} low).

| Severity | CVE | Package | Installed | Fixed in | Type |
| --- | --- | --- | --- | --- | --- |
{chr(10).join(rows)}{more}

{all_ids}{code_section(repo, component, focus)}## Acceptance criteria

- A Trivy scan of the rebuilt `{component}` image no longer reports the CVEs above (the pull
  request's build job scans every image it builds).
- No new critical or high CVEs are introduced.
- The environment tests pass in the pull request's Torque environment.

## Environment tests

The pull request's Torque environment runs the Playwright UI and API tests in
[`demo-verification-suite/env-tests/{repo}`]({ENV_TESTS}/{repo}) for `{component}`. The PR is
ready to merge only when they pass.

## Instructions

Start from the recorded baseline SHA. Create a separate story branch and implement only this requirement.

Put this Linear issue's key (for example KIS-12) in the branch name or the PR title: Linear then moves the issue to In Progress and In Review and links the PR. Do not close the issue yourself; it closes when the baseline scan no longer finds these findings after the fix is merged.

Preserve existing integrations. Run applicable unit, integration and end-to-end tests. Open a PR against demo-baseline-v1 and leave it unmerged. Never modify main or the baseline. Report test evidence and any limitations. Deploy only to the approved test environment.

Regression commands (run from the repository root):

```bash
{app['regression'].format(component=component, component_dir=component_dir)}
```

{app['baseline']} Paste the results into the PR.
"""
    max_sev = vulns[0]["severity"]
    return {
        "id": sid,
        "title": f"Fix {'critical and high' if urgent else 'lower-severity'} CVEs in {component}",
        "repo": repo,
        "component": component,
        "severity": max_sev,
        "markdown": md,
        "packages_to_fix": packages_to_fix(vulns),
        "fixable": len(vulns),
        "image": report["image"], "digest": report["digest"], "scanned_at": report["scanned_at"],
    }
