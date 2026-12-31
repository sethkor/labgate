"""labgate.targets.unifi_protect: UniFi Protect (type unifi-protect): its integration API, and its event feeds
(listen).

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""

from labgate import http, listen, targets
from labgate.targets import Target

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

# The integration API's WebSocket feeds (Ubiquiti's reference, 7.4.119). They only send, so listening is always a read
FEEDS = ("events", "devices", "updates")
FEED_ROOT = "/proxy/protect/integration/v1/subscribe/"


def feed_problem(msg):
    if msg.get("feed") not in FEEDS or set(msg) != {"feed"}:
        return f"feed is one of {', '.join(FEEDS)}; besides it only {', '.join(listen.OPTIONS)}"
    return None


LISTEN = {"description": "Protect's events for a while: up to seconds (default 30) or events, whichever is first",
          "message": "feed: events (motion, rings, detections), devices or updates; and seconds, events and match"}

TYPE = "unifi-protect"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    key = t.key("api_key")

    def auth(env):
        return {"X-API-KEY": env.get(key, "")}

    def subscribe(env, msg, deadline):
        return listen.feed(targets.device_url(t.name) + FEED_ROOT + msg["feed"], auth(env),
                           http.tls(env, t.prefix, t.min_tls), deadline)
    return Target(
        base=lambda env: targets.device_url(t.name),
        auth=auth,
        ctx=lambda env: http.tls(env, t.prefix, t.min_tls),
        listen=listen.Listen(target=t.name, problem=feed_problem, read=lambda msg: True,
                             label=lambda msg: FEED_ROOT + msg["feed"], open=subscribe, doc=LISTEN),
        probe=("GET", "/proxy/protect/integration/v1/meta/info"),
        writes=targets.writes_for(t, PRESETS),
        title="UniFi Protect", help={"call": "REST call, e.g. GET /proxy/protect/integration/v1/meta/info"})
