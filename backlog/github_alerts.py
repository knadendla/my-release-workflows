"""Security findings GitHub reports for the app repos, as Linear issue stories.

  Dependabot (vulnerable dependencies)  one issue per manifest: DEP-<APP>-<COMPONENT or ROOT>[-<MANIFEST>]
  Code scanning (CodeQL and others)     one issue per component: CODE-<APP>-<COMPONENT>
  Secret scanning                       one issue per alert: SECRET-<APP>-<NUMBER> (never the secret itself)

Each story has the same shape as backlog.cve.story(), so scripts/linear-sync.py creates, updates and
closes them the same way. Alerts are read with the gh CLI (GH_TOKEN needs read access to Dependabot,
code scanning and secret scanning alerts of the app repos).
"""
import json
import subprocess

from backlog.cve import APPS, BRANCH, ENV_TESTS, SEVERITY_RANK, slug, version_key

SOURCES = ("dependabot", "code-scanning", "secret-scanning")
PREFIXES = ("DEP-", "CODE-", "SECRET-")
MAX_ROWS = 60


class AlertsUnavailable(Exception):
    """The token cannot read this kind of alert, or the feature is off for the repo."""


def fetch(repo: str, source: str) -> list[dict]:
    path = {"dependabot": "dependabot/alerts", "code-scanning": "code-scanning/alerts",
            "secret-scanning": "secret-scanning/alerts"}[source]
    run = subprocess.run(["gh", "api", "--paginate", "--slurp", f"repos/knadendla/{repo}/{path}?state=open&per_page=100"],
                         capture_output=True, text=True)
    if run.returncode != 0:
        if "no analysis found" in run.stderr.lower():
            return []  # code scanning never ran: nothing open
        raise AlertsUnavailable(f"{repo} {source}: {run.stderr.strip()[:200]}")
    return [a for page in json.loads(run.stdout or "[]") for a in page]


def component_of(path: str) -> str:
    """src/<component>/... -> component; anything else -> root."""
    parts = path.split("/")
    return parts[1] if len(parts) > 2 and parts[0] == "src" else "root"


def severity(level: str | None) -> str:
    level = (level or "").upper()
    return {"ERROR": "HIGH", "WARNING": "MEDIUM", "NOTE": "LOW", "MODERATE": "MEDIUM"}.get(level, level) \
        if level else "UNKNOWN"


def highest(levels) -> str:
    return min(levels, key=lambda s: SEVERITY_RANK.get(s, 9), default="UNKNOWN")


def blob(repo: str, path: str, line: int | None = None) -> str:
    return f"https://github.com/knadendla/{repo}/blob/{BRANCH}/{path}" + (f"#L{line}" if line else "")


def header(repo: str, sid: str, use: str, source: str) -> str:
    return (f"**Use case:** {use}\n**Found by:** GitHub {source}\n**Story branch:** `demo/{sid.lower()}`\n"
            f"**Environment:** Torque ephemeral environment (pull request)\n")


def footer(repo: str, component: str) -> str:
    app = APPS[repo]
    return f"""## Environment tests

The pull request's Torque environment runs the Playwright UI and API tests in
[`demo-verification-suite/env-tests/{repo}`]({ENV_TESTS}/{repo}) for `{component}`. The PR is
ready to merge only when they pass.

## Instructions

Start from the recorded baseline SHA. Create a separate story branch and implement only this requirement.

Put this Linear issue's key (for example KIS-12) in the branch name or the PR title: Linear then moves the issue to In Progress and In Review and links the PR. Do not close the issue yourself; it closes when the baseline scan no longer finds these findings after the fix is merged.

Preserve existing integrations. Run applicable unit, integration and end-to-end tests. Open a PR against demo-baseline-v1 and leave it unmerged. Never modify main or the baseline. Report test evidence and any limitations. Deploy only to the approved test environment.

Regression commands (run from the repository root):

```bash
{app['regression'].format(component=component, component_dir=component)}
```

{app['baseline']} Paste the results into the PR.
"""


def dependabot_stories(repo: str, alerts: list[dict]) -> list[dict]:
    by_manifest: dict[str, list[dict]] = {}
    for a in alerts:
        by_manifest.setdefault(a["dependency"]["manifest_path"], []).append(a)
    components = {}
    for manifest in by_manifest:
        components.setdefault(component_of(manifest), []).append(manifest)
    stories = []
    for manifest, items in sorted(by_manifest.items()):
        component = component_of(manifest)
        name = component if len(components[component]) == 1 else f"{component}-{manifest.rsplit('/', 1)[-1]}"
        sid = f"DEP-{APPS[repo]['abbr']}-{slug(name)}"
        pkgs: dict[str, dict] = {}
        for a in items:
            pkg = a["dependency"]["package"]
            fix = (a["security_vulnerability"].get("first_patched_version") or {}).get("identifier") or ""
            p = pkgs.setdefault(pkg["name"], {"package": pkg["name"], "ecosystem": pkg["ecosystem"], "installed": "",
                                              "upgrade_to": "", "severity": "UNKNOWN", "advisories": [], "alerts": [],
                                              "by_cve": {}})
            if fix and (not p["upgrade_to"] or version_key(fix) > version_key(p["upgrade_to"])):
                p["upgrade_to"] = fix
            p["severity"] = highest([p["severity"], severity(a["security_advisory"]["severity"])])
            adv = a["security_advisory"].get("cve_id") or a["security_advisory"]["ghsa_id"]
            if adv not in p["advisories"]:
                p["advisories"].append(adv)
            seen = p["by_cve"].get(adv) or {"severity": "UNKNOWN", "upgrade_to": "0"}
            p["by_cve"][adv] = {"severity": highest([seen["severity"], severity(a["security_advisory"]["severity"])]),
                                "upgrade_to": max([seen["upgrade_to"], fix or "0"], key=version_key)}
            p["alerts"].append(a["number"])
        # every CVE (or GHSA) ID, so Linear search finds this issue by any of them
        advisories = sorted({adv for p in pkgs.values() for adv in p["advisories"]})
        rows = sorted(pkgs.values(), key=lambda p: (SEVERITY_RANK.get(p["severity"], 9), p["package"]))
        sev = highest(p["severity"] for p in rows)
        no_fix = [p["package"] for p in rows if not p["upgrade_to"]]
        table = "\n".join(
            f"| {p['severity']} | `{p['package']}` | {p['upgrade_to'] or 'no fix yet'} | {', '.join(sorted(p['advisories']))} | "
            + ", ".join(f"[#{n}](https://github.com/knadendla/{repo}/security/dependabot/{n})" for n in sorted(p["alerts"])[:5])
            + (" ..." if len(p["alerts"]) > 5 else "") + " |"
            for p in rows[:MAX_ROWS])
        more = f"\n\n{len(rows) - MAX_ROWS} more packages are not listed here." if len(rows) > MAX_ROWS else ""
        md = f"""{header(repo, sid, 'CVE remediation', 'Dependabot')}**Manifest:** [`{manifest}`]({blob(repo, manifest)})

## Requirement

Resolve the open Dependabot alerts for `{manifest}` by upgrading each package below to at least the
version shown (or a newer compatible one), through its direct dependency when it is transitive.
Do not change behaviour.

## Findings

{len(items)} open alerts in {len(rows)} packages; highest severity {sev}.

| Severity | Package | Upgrade to at least | Advisories | Alerts |
| --- | --- | --- | --- | --- |
{table}{more}

**All advisories ({len(advisories)}):** {', '.join(advisories)}

## Code to change

- [`{manifest}`]({blob(repo, manifest)}) and the manifest that declares the direct dependency next to it.

## Acceptance criteria

- Dependabot shows no open alerts for `{manifest}` after the pull request merges"""
        md += (f" (except {', '.join(no_fix)}, which have no fixed version yet)" if no_fix else "") + """.
- No new critical or high alerts are introduced.
- The environment tests pass in the pull request's Torque environment.

""" + footer(repo, component)
        stories.append({"id": sid, "source": "dependabot", "repo": repo, "component": component, "severity": sev,
                        "title": f"Fix vulnerable dependencies in {manifest}", "markdown": md,
                        "packages_to_fix": [{"package": p["package"], "type": p["ecosystem"],
                                             "installed": p["installed"] or "0", "upgrade_to": p["upgrade_to"] or "0",
                                             "severity": p["severity"], "cves": sorted(p["advisories"]), "by_cve": p["by_cve"]}
                                            for p in rows]})
    return stories


def code_scanning_stories(repo: str, alerts: list[dict]) -> list[dict]:
    by_component: dict[str, list[dict]] = {}
    for a in alerts:
        by_component.setdefault(component_of(a["most_recent_instance"]["location"]["path"]), []).append(a)
    stories = []
    for component, items in sorted(by_component.items()):
        sid = f"CODE-{APPS[repo]['abbr']}-{slug(component)}"
        rows = []
        for a in items:
            loc = a["most_recent_instance"]["location"]
            rows.append((severity(a["rule"].get("security_severity_level") or a["rule"].get("severity")),
                         a["number"], a["rule"]["id"], a["rule"].get("description", ""), loc["path"], loc.get("start_line"),
                         a["tool"]["name"]))
        rows.sort(key=lambda r: (SEVERITY_RANK.get(r[0], 9), r[4], r[5] or 0))
        sev = highest(r[0] for r in rows)
        table = "\n".join(
            f"| {s} | [#{n}](https://github.com/knadendla/{repo}/security/code-scanning/{n}) | `{rule}` | {desc} | "
            f"[`{path}:{line}`]({blob(repo, path, line)}) | {tool} |"
            for s, n, rule, desc, path, line, tool in rows[:MAX_ROWS])
        files = sorted({r[4] for r in rows})
        md = f"""{header(repo, sid, 'CVE remediation', 'code scanning')}
## Requirement

Fix the open code scanning findings in `{component}` so the flagged code no longer has the weakness
each rule describes. Keep the existing behaviour for valid input.

## Findings

{len(rows)} open alerts; highest severity {sev}.

| Severity | Alert | Rule | Problem | Location | Tool |
| --- | --- | --- | --- | --- | --- |
{table}

## Code to change

""" + "\n".join(f"- [`{f}`]({blob(repo, f)})" for f in files) + """

## Acceptance criteria

- Code scanning shows none of the alerts above open after the pull request merges, and adds no new ones.
- A test covers each fixed weakness where it can be exercised (for example the error response no
  longer contains exception details).
- The environment tests pass in the pull request's Torque environment.

""" + footer(repo, component)
        stories.append({"id": sid, "source": "code-scanning", "repo": repo, "component": component, "severity": sev,
                        "title": f"Fix code scanning findings in {component}", "markdown": md, "packages_to_fix": []})
    return stories


def secret_scanning_stories(repo: str, alerts: list[dict]) -> list[dict]:
    stories = []
    for a in alerts:
        sid = f"SECRET-{APPS[repo]['abbr']}-{a['number']}"
        url = f"https://github.com/knadendla/{repo}/security/secret-scanning/{a['number']}"
        md = f"""{header(repo, sid, 'CVE remediation', 'secret scanning')}
## Requirement

A {a.get('secret_type_display_name') or a.get('secret_type')} was found in the repository
([alert #{a['number']}]({url})). Revoke and rotate it with its provider, then remove it from the
code and load it from configuration or a secret store instead. The secret is not copied here.

## Acceptance criteria

- The credential is revoked and replaced; the alert is closed as revoked.
- The code reads the new value from configuration, not from a committed file.

## Tracking

Put this Linear issue's key (for example KIS-12) in the branch name or the PR title: Linear then moves the issue to In Progress and In Review and links the PR. Do not close the issue yourself; it closes when the baseline scan no longer finds this alert after the fix is merged.
"""
        stories.append({"id": sid, "source": "secret-scanning", "repo": repo, "component": "root", "severity": "CRITICAL",
                        "title": f"Revoke the exposed {a.get('secret_type_display_name') or 'secret'}",
                        "markdown": md, "packages_to_fix": []})
    return stories


def stories(repo: str, source: str, alerts: list[dict]) -> list[dict]:
    return {"dependabot": dependabot_stories, "code-scanning": code_scanning_stories,
            "secret-scanning": secret_scanning_stories}[source](repo, alerts)


def prefix(source: str, repo: str) -> str:
    return {"dependabot": "DEP-", "code-scanning": "CODE-", "secret-scanning": "SECRET-"}[source] + APPS[repo]["abbr"] + "-"
