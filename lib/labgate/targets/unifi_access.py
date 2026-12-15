"""labgate.targets.unifi_access: UniFi Access (type unifi-access), its developer API: read-only,
pinned.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import re
from urllib.parse import urlparse

from labgate import http, policy, targets
from labgate.targets import Target

# UniFi Access's developer API is its own server on the console's port 12445, with a certificate Access makes itself
# (seen: CN "ULP-Http Server", issued by "ULP-GO-CA", no subjectAltName). It can't verify by chain or name, so
# labgate-api pins its SHA-256 instead: labgate.yaml's targets.<name>.cert_sha256, per site, with no default. Any other
# certificate there is refused like one that doesn't verify, and with no pin every connection is refused (fail
# closed: no trust on first use, no override). A new certificate (Access re-installed, or one uploaded with
# edit:api_server) needs a new pin. Whether every install ships the same certificate isn't known: if one did, its
# pin would prove only "an Access server", not "this console", which is why the token must be view-only.

def access_url(env, t):
    """targets.<name>.url (t a config.Target of this type, never secrets.env's): scheme,
    host and port, the whole root before /api/v1/developer (the console's port 12445); https only, as hass_url: over
    http the pin would never be checked and the token would cross the LAN in clear (device_url's check, every
    type's)."""
    return targets.device_url(t.name)

ACCESS_READ_POSTS = (r"/system/logs",)   # Fetch System Logs (view:system_log) is a POST that reads


def access_allowed(method, path, body):
    """None when this UniFi Access call may go, else why not: Access is read-only through labgate-api:
    GET and HEAD, and POST /system/logs (fetching logs). Everything else (unlocking a door, its lock rule, emergency
    status, users, device settings, the doorbell, the log export, the API server's certificate) is refused before
    the token is read, whatever scopes the token has. No %, .., //, \\ or webhook segment in any path (Access's API
    has none; help --json's guards hold for every role)."""
    p = path.split("?", 1)[0]
    if "%" in p or ".." in p.split("/") or "//" in p or "\\" in p:
        return f"{method} {policy.path_only(path)}: no encoded characters, .. or // in an Access path"
    if any(s.casefold() == "webhook" for s in p.split("/")):   # help --json's guard holds for every role
        return f"{method} {policy.path_only(path)}: no webhook segment in an Access path"
    if method in ("GET", "HEAD") or (method == "POST" and any(re.fullmatch(r, p) for r in ACCESS_READ_POSTS)):
        return None
    return f"{method} {p}: Access is read-only through labgate (GET, HEAD and POST /system/logs only)"

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

# help --json (labgate.help): access_allowed, not writes:, decides, for every role (admin too), so its access
# entry is its own: no %, .., //, \ or webhook segment in any path (the read rule's path refuses \), GET and HEAD, POST
# /system/logs; no write, whatever writes: says
HELP = {"call": "REST call under /api/v1/developer, read-only, e.g. GET /doors",
        "access": {"methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                   "path_guards": ["no-percent", "no-webhook-segment", "no-dotdot-or-double-slash"],
                   "reads": [{"methods": ["GET", "HEAD"], "path": r"/[^\\]*"}]
                            + [{"methods": ["POST"], "path": p} for p in ACCESS_READ_POSTS],
                   "writes": {"mode": "none"}}}

TYPE = "unifi-access"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type; its token another key name only with
    labgate.yaml's keys: line). UniFi Access on a UniFi OS console: its developer API,
    port 12445, its own Bearer token (Access → Settings → General → Advanced → API Token; view scopes only), the
    certificate pinned by t.cert_sha256 (unset: every connection refused), reads only; enabled only once its token
    is in secrets.env (needs)."""
    key = t.key("token")
    return Target(
        base=lambda env: access_url(env, t) + "/api/v1/developer",
        auth=lambda env: {"Authorization": f"Bearer {env.get(key, '')}"},
        ctx=lambda env: http.pinned_tls(t.cert_sha256, t.name, urlparse(access_url(env, t)).port or 443),
        probe=("GET", "/doors"),
        read_posts=ACCESS_READ_POSTS,
        allowed=access_allowed,
        pin=t.cert_sha256 or "",
        needs=key,
        writes=targets.writes_for(t, PRESETS),
        title="UniFi Access", help=HELP)
