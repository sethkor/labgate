"""labgate.targets.proxmox_ve: Proxmox VE (type proxmox-ve): the cluster's API, each node tried in order.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""

from labgate import http, targets
from labgate.targets import Target

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

TYPE = "proxmox-ve"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type). Any node answers for the
    whole cluster; try them in order (targets.<name>.url's list)."""
    tid, secret = t.key("token_id"), t.key("token_secret")
    return Target(
        base=lambda env: [u + "/api2/json" for u in targets.device_url(t.name).split()],
        auth=lambda env: {"Authorization": f"PVEAPIToken={env.get(tid, '')}={env.get(secret, '')}"},
        ctx=lambda env: http.tls(env, t.prefix, t.min_tls),
        probe=("GET", "/version"),
        unwrap=True,
        writes=targets.writes_for(t, PRESETS),
        title="Proxmox VE",
        help={"call": "REST call under /api2/json, the answer's data, e.g. GET /cluster/resources"})
