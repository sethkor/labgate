"""labgate.targets.unifi_access: UniFi Access (type unifi-access), its developer API: pinned, read-only until writes:
allows a call.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
from urllib.parse import urlparse

from labgate import help as helpdoc   # not the builtin help
from labgate import http, listen, policy, targets
from labgate.targets import Target

# UniFi Access's developer API is its own server on the console's port 12445, with a certificate Access makes itself
# (seen: CN "ULP-Http Server", issued by "ULP-GO-CA", no subjectAltName). It can't verify by chain or name, so
# labgate-api pins its SHA-256 instead: labgate.yaml's targets.<name>.cert_sha256, per site, with no default. Any other
# certificate there is refused like one that doesn't verify, and with no pin every connection is refused (fail
# closed: no trust on first use, no override). A new certificate (Access re-installed, or one uploaded with
# edit:api_server) needs a new pin. Whether every install ships the same certificate isn't known: if one did, its
# pin would prove only "an Access server", not "this console", and whoever then stood in for it would get the token: a
# reason to keep the token view-only unless writes: is used.

def access_url(env, t):
    """targets.<name>.url (t a config.Target of this type, never secrets.env's): scheme,
    host and port, the whole root before /api/v1/developer (the console's port 12445); https only, as hass_url: over
    http the pin would never be checked and the token would cross the LAN in clear (device_url's check, every
    type's)."""
    return targets.device_url(t.name)

# POSTs that only read, both with view:system_log: Fetch System Logs, and Export System Logs (its answer is CSV)
ACCESS_READ_POSTS = (r"/system/logs", r"/system/logs/export")


def access_allowed(method, path, body):
    """None when this UniFi Access call's path may go, else why not: no %, ., .., // or one of policy.ODD (; \\ #) in
    any path, a read's too and for every role (Access's API has none; help --json's access entry says so). What may be
    written is writes:'s to say (policy.check_write), as on every device target."""
    p = path.split("?", 1)[0]
    if "%" in p or {".", ".."} & set(p.split("/")) or "//" in p or any(c in p for c in policy.ODD):
        return f"{method} {policy.path_only(path)}: no encoded characters, ., .., //, ;, # or \\ in an Access path"
    return None

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}


def access_doc(w, role):
    """help --json's access entry for a target whose writes: is w (a labgate.writes.Writes): help.default_access's, but
    access_allowed's path checks hold for every call (no-percent and no-dotdot-or-double-slash in path_guards; the read
    rule's path refuses policy.ODD, a write rule's never takes one). no-webhook-segment stays for every rule: Access's
    reference has no such path (its own are webhooks)."""
    return {"methods": helpdoc.METHODS,
            "path_guards": [*helpdoc.GUARDS, helpdoc.DOTDOT],
            "reads": [{"methods": ["GET", "HEAD"], "path": helpdoc.READ_PATH}]
                     + [{"methods": ["POST"], "path": p} for p in ACCESS_READ_POSTS],
            "writes": helpdoc.writes_doc(w, role)}

# Its one feed (section 11.1 of Ubiquiti's reference; the token needs view:device). It only sends, so listening is
# always a read
FEED = "/devices/notifications"


def feed_problem(msg):
    return f"besides {', '.join(listen.OPTIONS)} it takes nothing" if msg else None


LISTEN = {"description": "Access's notifications (device changes, remote unlocks) for a while: up to seconds (default "
                         "30) or events, whichever is first. Doorbell calls may not be among them: Access doesn't "
                         "always send them",
          "message": "seconds, events and match, or {}"}

TYPE = "unifi-access"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type; its token another key name only with
    labgate.yaml's keys: line). UniFi Access on a UniFi OS console: its developer API,
    port 12445, its own Bearer token (Access → Settings → General → Advanced → API Token; a write needs an edit
    scope as well as writes:), the certificate pinned by t.cert_sha256 (unset: every connection refused); enabled only
    once its token is in secrets.env (needs)."""
    key = t.key("token")
    w = targets.writes_for(t, PRESETS)

    def base(env):
        return access_url(env, t) + "/api/v1/developer"

    def auth(env):
        return {"Authorization": f"Bearer {env.get(key, '')}"}

    def ctx(env):
        return http.pinned_tls(t.cert_sha256, t.name, urlparse(access_url(env, t)).port or 443, t.min_tls)
    return Target(
        base=base,
        auth=auth,
        ctx=ctx,
        listen=listen.Listen(target=t.name, problem=feed_problem, read=lambda msg: True, label=lambda msg: FEED,
                             open=lambda env, msg, deadline: listen.feed(base(env) + FEED, auth(env), ctx(env),
                                                                         deadline), doc=LISTEN),
        probe=("GET", "/doors"),
        read_posts=ACCESS_READ_POSTS,
        allowed=access_allowed,
        pin=t.cert_sha256 or "",
        needs=key,
        writes=w,
        title="UniFi Access", help={"call": "REST call under /api/v1/developer, e.g. GET /doors",
                                    "access": lambda role: access_doc(w, role)})
