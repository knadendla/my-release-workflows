"""Small Jira Cloud REST client (standard library only) and settings loading.

Settings come from the environment, or from .env at the repo root (git-ignored):
  JIRA_BASE_URL   https://<site>.atlassian.net
  JIRA_EMAIL      the Atlassian login the token belongs to
  JIRA_API_TOKEN  (or JIRA_TOKEN) API token from id.atlassian.com
  JIRA_PROJECT    project key, e.g. DDTI
"""
import base64
import json
import os
import pathlib
import ssl
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROJECTS = ["retail-store-sample-app", "microservices-demo", "opentelemetry-demo"]
PROPERTY = "backlog-sync"  # issue property with the sync state


class JiraError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def load_settings(env_file: pathlib.Path | None = None) -> dict:
    path = env_file or ROOT / ".env"
    if path.is_file():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.removeprefix("export ").split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    settings = {
        "base_url": os.environ.get("JIRA_BASE_URL"),
        "email": os.environ.get("JIRA_EMAIL"),
        "token": os.environ.get("JIRA_API_TOKEN") or os.environ.get("JIRA_TOKEN"),
        "project": os.environ.get("JIRA_PROJECT"),
    }
    missing = [f"JIRA_{k.upper()}" for k, v in settings.items() if not v]
    if missing:
        raise SystemExit(f"set {', '.join(missing)} in the environment or .env")
    return settings


def tls_context() -> ssl.SSLContext:
    """Default trust store; python.org builds on macOS ship none, so fall back to the system's."""
    ctx = ssl.create_default_context()
    if not ctx.get_ca_certs() and not os.environ.get("SSL_CERT_FILE"):
        for cafile in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.isfile(cafile):
                return ssl.create_default_context(cafile=cafile)
    return ctx


class Jira:
    def __init__(self, base_url: str, email: str, token: str, project: str | None = None):
        self.base = base_url.rstrip("/")
        self.project = project
        self.auth = "Basic " + base64.b64encode(f"{email}:{token}".encode()).decode()
        self.tls = tls_context()

    @classmethod
    def from_settings(cls, settings: dict | None = None) -> "Jira":
        s = settings or load_settings()
        return cls(s["base_url"], s["email"], s["token"], s["project"])

    def browse(self, key: str) -> str:
        return f"{self.base}/browse/{key}"

    def call(self, method: str, path: str, body=None, query: dict | None = None):
        url = self.base + path + ("?" + urllib.parse.urlencode(query) if query else "")
        req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": self.auth, "Accept": "application/json",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30, context=self.tls) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise JiraError(e.code, f"Jira {method} {path}: HTTP {e.code}: "
                                    f"{e.read().decode(errors='replace')[:500]}")
        except urllib.error.URLError as e:
            raise JiraError(502, f"Jira {method} {path}: cannot connect: {e.reason}")

    def search(self, jql: str, fields: list[str], properties: list[str] | None = None,
               limit: int | None = None) -> list[dict]:
        out, token = [], None
        while True:
            q = {"jql": jql, "fields": ",".join(fields), "maxResults": 100}
            if properties:
                q["properties"] = ",".join(properties)
            if token:
                q["nextPageToken"] = token
            page = self.call("GET", "/rest/api/3/search/jql", query=q)
            out += page.get("issues", [])
            token = page.get("nextPageToken")
            if not token or page.get("isLast", True) or (limit and len(out) >= limit):
                return out[:limit] if limit else out

    def transition(self, key: str, category: str) -> bool:
        """Move an issue to a status in this category: "new" (To Do), "indeterminate" (In Progress), "done"."""
        transitions = self.call("GET", f"/rest/api/3/issue/{key}/transitions")["transitions"]
        to = next((t for t in transitions if t["to"]["statusCategory"]["key"] == category), None)
        if to:
            self.call("POST", f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": to["id"]}})
        return to is not None

    def comment(self, key: str, text: str) -> None:
        self.call("POST", f"/rest/api/3/issue/{key}/comment", {"body": {
            "type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}})

    def set_property(self, key: str, value: dict) -> None:
        self.call("PUT", f"/rest/api/3/issue/{key}/properties/{PROPERTY}", value)
