"""labgate.targets.proxmox_backup: Proxmox Backup Server (type proxmox-backup).

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""

from labgate import http, targets
from labgate.targets import Target

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

TYPE = "proxmox-backup"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    tid, secret = t.key("token_id"), t.key("token_secret")
    return Target(
        base=lambda env: targets.device_url(t.name) + "/api2/json",
        auth=lambda env: {"Authorization": f"PBSAPIToken={env.get(tid, '')}:{env.get(secret, '')}"},
        ctx=lambda env: http.tls(env, t.prefix),
        probe=("GET", "/version"),
        unwrap=True,
        writes=targets.writes_for(t, PRESETS),
        title="Proxmox Backup Server",
        help={"call": "REST call under /api2/json, the answer's data, e.g. GET /version"})
