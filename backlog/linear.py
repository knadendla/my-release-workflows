"""Small Linear GraphQL client (standard library only) and settings loading.

Settings come from the environment, or from .env at the repo root (git-ignored):
  LINEAR_API_KEY  (or LINEAR_TOKEN) personal API key: Linear > Settings > Security & access
  LINEAR_TEAM     team key, e.g. KIS (optional when the workspace has one team)
"""
import json
import os
import pathlib
import ssl
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROJECTS = ["retail-store-sample-app", "microservices-demo", "opentelemetry-demo"]  # one Linear project per app repo
API = "https://api.linear.app/graphql"


class LinearError(Exception):
    pass


def load_settings(env_file: pathlib.Path | None = None) -> dict:
    path = env_file or ROOT / ".env"
    if path.is_file():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.removeprefix("export ").split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    key = os.environ.get("LINEAR_API_KEY") or os.environ.get("LINEAR_TOKEN")
    if not key:
        raise SystemExit("set LINEAR_API_KEY in the environment or .env")
    return {"key": key, "team": os.environ.get("LINEAR_TEAM")}


def tls_context() -> ssl.SSLContext:
    """Default trust store; python.org builds on macOS ship none, so fall back to the system's."""
    ctx = ssl.create_default_context()
    if not ctx.get_ca_certs() and not os.environ.get("SSL_CERT_FILE"):
        for cafile in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.isfile(cafile):
                return ssl.create_default_context(cafile=cafile)
    return ctx


class Linear:
    def __init__(self, key: str):
        self.key, self.tls = key, tls_context()

    def gql(self, query: str, variables: dict | None = None) -> dict:
        req = urllib.request.Request(API, method="POST",
                                     data=json.dumps({"query": query, "variables": variables or {}}).encode(),
                                     headers={"Authorization": self.key, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.tls) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise LinearError(f"Linear HTTP {e.code}: {e.read().decode(errors='replace')[:400]}") from None
        except urllib.error.URLError as e:
            raise LinearError(f"cannot reach Linear: {e.reason}") from None
        if out.get("errors"):
            raise LinearError("Linear: " + "; ".join(e.get("message", "") for e in out["errors"])[:400])
        return out["data"]

    def all(self, query: str, path: list[str], variables: dict | None = None) -> list[dict]:
        """Every node of a paged connection; the query takes $after and returns nodes and pageInfo."""
        nodes, after = [], None
        while True:
            data = self.gql(query, (variables or {}) | {"after": after})
            for p in path:
                data = data[p]
            nodes += data["nodes"]
            if not data["pageInfo"]["hasNextPage"]:
                return nodes
            after = data["pageInfo"]["endCursor"]

    def team(self, want: str | None) -> dict:
        teams = self.gql("{ teams { nodes { id key name } } }")["teams"]["nodes"]
        found = next((t for t in teams if want and want in (t["key"], t["name"])), None)
        if found or (not want and len(teams) == 1):
            return found or teams[0]
        raise SystemExit("set LINEAR_TEAM to one of: " + ", ".join(f"{t['key']} ({t['name']})" for t in teams))
