"""labgate.targets.unifi_protect: UniFi Protect (type unifi-protect): its integration API, its event feeds (listen), and,
with a local user, past pictures, video and events from the API that Protect's own app uses.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import posixpath, re
from urllib.parse import unquote

from labgate import help as helpdoc   # not the builtin help
from labgate import http, listen, policy, session, targets, writes
from labgate.targets import Target

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

# The integration API's WebSocket feeds (Ubiquiti's reference, 7.4.119). They only send, so listening is always a read
FEEDS = ("events", "devices", "updates")
FEED_ROOT = "/proxy/protect/integration/v1/subscribe/"

# Protect's private API: what its own app uses, not documented by Ubiquiti. It refuses the API key, so these go with the
# local user's session, and nothing else does. A list, not everything but a few: /bootstrap, /nvr, /cameras and /keyrings
# hold stream addresses, the Wi-Fi password, card IDs and access keys. Each path with the query parameters it may have
# (from uiprotect, Home Assistant's library, 2026-12-22). A path is added with a test, once its answer is known to hold
# no secret and the call to change nothing.
PRIVATE = "/proxy/protect/api"
_ID = "(?=[A-Za-z]*[0-9])[A-Za-z0-9]{1,64}"   # with a digit in it, so never a word that is an address of its own
PRIVATE_READS = {
    rf"{PRIVATE}/cameras/{_ID}/recording-snapshot": ("ts", "w", "h"),
    rf"{PRIVATE}/video/export": ("camera", "start", "end", "channel", "lens", "fps", "type"),
    rf"{PRIVATE}/events": ("start", "end", "limit", "offset", "orderDirection", "types", "smartDetectTypes", "categories",
                           "allCameras", "withoutDescriptions"),
    rf"{PRIVATE}/events/{_ID}": (),
    rf"{PRIVATE}/events/{_ID}/thumbnail": ("w", "h"),
}


def is_private(path):
    """Whether a path is under PRIVATE, also when it's spelled another way (encoded, with .., // or capitals) that the
    console may read as the same."""
    p = path.split("?", 1)[0].split("#", 1)[0]
    for _ in range(3):
        p = unquote(p)
    p = posixpath.normpath("/" + p.replace("\\", "/").lower().lstrip("/"))
    return p == PRIVATE or p.startswith(PRIVATE + "/")


def protect_allowed(method, path, body):
    """None when this call may go on, else why not, for every role: under PRIVATE only a GET of PRIVATE_READS, with the
    parameters it lists and no body. The rest of the API is writes:'s to say (policy.check_write)."""
    if not is_private(path):
        return None
    p, _, query = path.partition("?")
    names = next((n for r, n in PRIVATE_READS.items() if re.fullmatch(r, p)), None)
    if method != "GET" or names is None:
        return (f"{method} {policy.path_only(path)}: of Protect's private API labgate allows only GET of past pictures "
                "(cameras/<id>/recording-snapshot), video (video/export) and events, since other answers hold passwords "
                "and stream addresses. Use /proxy/protect/integration/v1 for the rest (docs/devices.md, \"UniFi "
                "Protect\")")
    if any(n not in names for n in writes._query_names(query)):
        return f"GET {p}: takes only these parameters: {', '.join(names) or 'none'}"
    if body is not None and body is not writes.UNKNOWN_BODY:
        return f"GET {p}: takes no body"
    return None


def takes_session(method, path):
    """Whether a call goes with the local user's session: only one whose path is exactly one of PRIVATE_READS."""
    return is_private(path) and protect_allowed(method, path, None) is None


def without_private(w):
    """w (a labgate.writes.Writes) without its rules for PRIVATE, which protect_allowed refuses anyway, so that help --json
    doesn't list them."""
    rules = [r for r in w.rules if r.segs[:3] != ("proxy", "protect", "api")]
    if len(rules) == len(w.rules):
        return w
    return writes.Writes(open=w.open, rules=rules, ws=w.ws, empty=w.empty or not rules)


def feed_problem(msg):
    if msg.get("feed") not in FEEDS or set(msg) != {"feed"}:
        return f"feed is one of {', '.join(FEEDS)}; besides it only {', '.join(listen.OPTIONS)}"
    return None


LISTEN = {"description": "Protect's events for a while: up to seconds (default 30) or events, whichever is first",
          "message": "feed: events (motion, rings, detections), devices or updates; and seconds, events and match"}

CALL = ("REST call, e.g. GET /proxy/protect/integration/v1/meta/info. If the owner has set up a local user, the past too, "
        f"times in ms: GET {PRIVATE}/events?start=&end=&limit=, {PRIVATE}/cameras/<id>/recording-snapshot?ts= and "
        f"{PRIVATE}/video/export?camera=&start=&end= (the last two are files)")


def protect_doc(t, role):
    """help --json's access entry: help.default_access's, its reads narrowed under PRIVATE to PRIVATE_READS."""
    doc = helpdoc.default_access(t, role)
    reads = []
    for r in doc["reads"]:   # one rule, GET and HEAD of any path, with the guards a webhook rule moves onto it
        reads += [dict(r, path=rf"(?!{PRIVATE}(?:/|\Z)){r['path']}")]
        reads += [dict(r, methods=["GET"], path=p) for p in PRIVATE_READS]
    return dict(doc, reads=reads)


TYPE = "unifi-protect"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    key = t.key("api_key")

    def auth(env):
        return {"X-API-KEY": env.get(key, "")}

    def ctx(env):
        return http.tls(env, t.prefix)

    def subscribe(env, msg, deadline):
        return listen.feed(targets.device_url(t.name) + FEED_ROOT + msg["feed"], auth(env), ctx(env), deadline)
    target = Target(
        base=lambda env: targets.device_url(t.name),
        auth=auth,
        ctx=ctx,
        listen=listen.Listen(target=t.name, problem=feed_problem, read=lambda msg: True,
                             label=lambda msg: FEED_ROOT + msg["feed"], open=subscribe, doc=LISTEN),
        login=session.LocalUser(t, ctx, takes_session, f"{PRIVATE}/events?limit=1"),
        allowed=protect_allowed,
        probe=("GET", "/proxy/protect/integration/v1/meta/info"),
        writes=without_private(targets.writes_for(t, PRESETS)),
        title="UniFi Protect", help={"call": CALL, "access": lambda role: protect_doc(target, role)})
    return target
