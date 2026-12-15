"""labgate.targets.unifi_protect: UniFi Protect (type unifi-protect): its integration API, reads and writes posted.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""

from labgate import http, targets
from labgate.targets import Target

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

TYPE = "unifi-protect"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    key = t.key("api_key")
    return Target(
        base=lambda env: targets.device_url(t.name),
        auth=lambda env: {"X-API-KEY": env.get(key, "")},
        ctx=lambda env: http.tls(env, t.prefix),
        probe=("GET", "/proxy/protect/integration/v1/meta/info"),
        writes=targets.writes_for(t, PRESETS),
        title="UniFi Protect", help={"call": "REST call, e.g. GET /proxy/protect/integration/v1/meta/info"})
