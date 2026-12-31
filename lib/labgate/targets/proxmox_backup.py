"""labgate.targets.proxmox_backup: Proxmox Backup Server (type proxmox-backup).

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""

from labgate import http, targets
from labgate.targets import Target

# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}

TYPE = "proxmox-backup"

# A task's UPID, as Proxmox Backup Server writes it: node, pid, pstart, task id and start time in hex, then the worker
# type, worker id and auth id, each ended by :. The worker id is systemd-escaped (`:` becomes \x3a), so in a URL its
# backslash is %5C: the only encoding allowed here, and only as \x and two hex digits.
UPID = (r"UPID:[A-Za-z0-9][A-Za-z0-9.-]{0,62}:[0-9A-F]{8,16}:[0-9A-F]{8,16}:[0-9A-F]{8,16}:[0-9A-F]{8,16}"
        r":[a-z][a-z0-9_-]{0,31}:(?:[A-Za-z0-9_.-]|%5[Cc]x[0-9a-f]{2}){0,200}:[A-Za-z0-9_.@!+-]{1,128}:")
# GET or HEAD of a task, its status or its log: reads with the UPID's %5C (policy.is_read; any other % isn't)
TASK_PATHS = (r"/nodes/[A-Za-z0-9][A-Za-z0-9.-]{0,62}/tasks/" + UPID + r"(?:/(?:log|status))?",)


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    tid, secret = t.key("token_id"), t.key("token_secret")
    return Target(
        base=lambda env: targets.device_url(t.name) + "/api2/json",
        auth=lambda env: {"Authorization": f"PBSAPIToken={env.get(tid, '')}:{env.get(secret, '')}"},
        ctx=lambda env: http.tls(env, t.prefix, t.min_tls),
        probe=("GET", "/version"),
        unwrap=True,
        read_encoded=TASK_PATHS,
        writes=targets.writes_for(t, PRESETS),
        title="Proxmox Backup Server",
        help={"call": "REST call under /api2/json, the answer's data, e.g. GET /version; in a task's UPID encode "
                      "only a backslash (%5C), never its colons"})
