"""labgate.targets.unifi_network: UniFi Network (type unifi-network), the console's REST API and its backups.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import re, sys, time, urllib.error, urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from labgate import gateway, http, policy, targets
from labgate.targets import Target

# UDM backups. cmd/backup answers only once the.unf is written, which takes
# longer than the usual 30 s. That file stays on the UDM at /dl/backup/<Network version>.unf (one per version, each
# backup replaces it) and never shows in list-backups, so its time and size come from a HEAD of that path. Nothing
# here reads a .unf: it holds the UDM's secrets.
UDM_BACKUP_TIMEOUT = 600   # s, cmd/backup only


def site_path(t):
    """The UniFi site's API root for t, a config.Target of this type (its site: line, default "default")."""
    return "/proxy/network/api/s/" + (t.site or "default")


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def udm_head(ts, t, path):
    """HEAD a path on t's console: {"modified", "size"} from its headers, or None if it isn't there. The body is never
    read."""
    base, headers, _, ctx = ts[t.name]
    # Target URLs are https:// only (config.URL)
    req = urllib.request.Request(base + path, headers=headers, method="HEAD")  # noqa: S310
    try:
        with http.open_url(req, ctx, 30) as r:
            h = r.headers
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    try:
        modified = utc(parsedate_to_datetime(h.get("Last-Modified")).timestamp())
    except (TypeError, ValueError):
        modified = None
    size = h.get("Content-Length", "")
    return {"modified": modified, "size": int(size) if size.isdigit() else None}


def udm_backup(ts, t):
    """Take an on-demand backup of t's console and wait for it: its file, when it was asked for and answered, and its
    HEAD."""
    started = time.time()
    status, out = http.rest(*ts[t.name], "POST", site_path(t) + "/cmd/backup", {"cmd": "backup"},
                            timeout=UDM_BACKUP_TIMEOUT)
    answered = time.time()
    if status >= 400:
        return status, out
    data = out.get("data") if isinstance(out, dict) else None
    url = data[0].get("url") if isinstance(data, list) and data and isinstance(data[0], dict) else None
    m = re.fullmatch(r"/dl/backup/([0-9A-Za-z._-]+)\.unf", str(url))
    if not m:
        return 502, {"error": "cmd/backup answered without a /dl/backup/<version>.unf url", "answer": out}
    result = {"name": url, "version": m.group(1), "started": utc(started), "answered": utc(answered),
              "seconds": round(answered - started), "modified": None, "size": None}
    try:   # the backup is taken by now: a failed HEAD only leaves modified and size unknown, never an error
        result.update(udm_head(ts, t, "/proxy/network" + url) or {})
    except Exception as e:
        result["head_error"] = f"{type(e).__name__}: {e}"
    return 200, result


def udm_backups(ts, t):
    """Every backup on t's console, newest first: list-backups (automatic, and the console's own kept ones) and the
    on-demand file for the running and the previous Network version."""
    status, out = http.rest(*ts[t.name], "POST", site_path(t) + "/cmd/backup", {"cmd": "list-backups"})
    if status >= 400:
        return status, out
    if not isinstance(out, dict) or not isinstance(out.get("data"), list):   # not data: an error, never "no backups"
        return 502, {"error": "list-backups answered without a list", "answer": out}
    rows = []
    for b in out["data"]:
        row = {"kind": "auto", "name": b.get("filename"), "time": b.get("datetime"), "size": b.get("size"),
               "version": b.get("version")}
        if b.get("keep_forever"):
            row.update(keep_forever=True, note=b.get("note"))
        rows.append(row)
    # The on-demand part is a lookup on top: if it fails, the automatic list still comes back, with one row
    # saying the on-demand file is unknown, never as if there were none.
    try:
        status, out = http.rest(*ts[t.name], "GET", site_path(t) + "/stat/sysinfo", None)
        if status >= 400:
            raise RuntimeError(f"stat/sysinfo answered HTTP {status}")
        info = out["data"][0] if isinstance(out, dict) and out.get("data") and isinstance(out["data"][0], dict) else {}
        versions = [v for v in dict.fromkeys(info.get(k) for k in ("version", "previous_version"))
                    if isinstance(v, str) and re.fullmatch(r"[0-9A-Za-z._-]+", v)]
        if not versions:
            raise RuntimeError("stat/sysinfo answered without a Network version")
    except Exception as e:
        rows.append({"kind": "on-demand", "name": None, "time": None, "size": None, "version": None,
                     "error": f"{type(e).__name__}: {e}"})
        versions = []
    for v in versions:
        try:
            head = udm_head(ts, t, f"/proxy/network/dl/backup/{v}.unf")
        except Exception as e:
            rows.append({"kind": "on-demand", "name": f"/dl/backup/{v}.unf", "time": None, "size": None,
                         "version": v, "error": f"{type(e).__name__}: {e}"})
            continue
        if head:
            rows.append({"kind": "on-demand", "name": f"/dl/backup/{v}.unf", "time": head["modified"],
                         "size": head["size"], "version": v})
    rows.sort(key=lambda r: r["time"] or "", reverse=True)
    return 200, rows


def backup_call(t):
    """The call udm backup sends, as labgate.yaml's writes: sees it: (method, path, body)."""
    return "POST", site_path(t) + "/cmd/backup", {"cmd": "backup"}


# The commands whose audit lines carry the verb as method= (BACKUP, BACKUPS): the call each write sends, as writes:
# sees it (f(t) -> (method, path, body)), and the ones that are reads. labgate.setup's allow suggest reads both.
COMMAND_WRITES = {"BACKUP": backup_call}
COMMAND_READS = {"BACKUPS"}


def udm_backup_verb(verb, ts, t):
    """labgate-api <name> backup|backups, logged like any call: backup is a write (posts), backups a
    read. t: the target's config.Target."""
    logged = (t.name, verb.upper(), site_path(t) + "/cmd/backup")
    if verb == "backup":   # the call it sends, as labgate.yaml's writes: sees it
        policy.check_write(t.name, *backup_call(t))
        policy.announce_call(*logged)
    else:
        policy.announce_admin(*logged)
    with policy.no_hangup():
        try:
            status, out = (udm_backup if verb == "backup" else udm_backups)(ts, t)
        except Exception as e:
            policy.audit("call", *logged, status=f"error:{type(e).__name__}")
            sys.exit(f"{gateway.PROG}: {type(e).__name__}: {e}")
        policy.audit("call", *logged, status=status)
    return status, out

# Named write rule sets for writes: [<preset>, …]. Once released, a preset never gains a call or a key: a labgate.yaml
# that names it would allow more after an upgrade. A wider one gets a name of its own (a test pins these).
PRESETS = {
    "restart-devices": {
        "note": "restart any UniFi device, the router included",
        "rules": [{"method": "POST", "path": "/proxy/network/integration/v1/sites/{site}/devices/{device}/actions",
                   "body": ["action"], "values": {"action": "RESTART"}}]},
}

# help --json (labgate.help): backup posts (a write: labgate.yaml's writes: sees backup_call, so it's listed only
# to a role writes: lets send it; make adds write_calls), backups is a read (COMMAND_READS; its POST of list-backups is
# a read by the verb, not by is_read: classify on REST words says write)
HELP = {"call": "REST call, e.g. GET /proxy/network/integration/v1/sites",
        "verbs": [{"name": "backup", "argv": ["backup"], "params": [], "effect": "write", "output": "json",
                   "jq": True, "timeout_s": UDM_BACKUP_TIMEOUT,
                   "description": "take an on-demand backup and wait for it"},
                  {"name": "backups", "argv": ["backups"], "params": [], "effect": "read", "output": "json",
                   "jq": True, "description": "every backup on the console, newest first"}]}

TYPE = "unifi-network"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type)."""
    key = t.key("api_key")
    verb = lambda word, ts: udm_backup_verb(word, ts, t)
    return Target(
        base=lambda env: targets.device_url(t.name),
        auth=lambda env: {"X-API-KEY": env.get(key, "")},
        ctx=lambda env: http.tls(env, t.prefix, t.min_tls),
        probe=("GET", "/proxy/network/integration/v1/sites"),
        get_denied=("dl",),   # a download: /dl/backup/*.unf holds the console's secrets (its HEAD stays a read)
        read_posts=(r"/proxy/network/api/s/[A-Za-z0-9_-]+/stat/report"   # UniFi report queries, no . or .. segment
                    r"(?:/(?![.]{1,2}(?:/|\Z))[A-Za-z0-9._-]+)+/?",
                    r"/proxy/network/api/s/[A-Za-z0-9_-]+/stat/ips/event",   # IPS events, a query (2026-11-23)
                    # the system log, a query (the one page seen)
                    r"/proxy/network/v2/api/site/[A-Za-z0-9_-]+/system-log/all"),
        commands={"backup": verb, "backups": verb},
        writes=targets.writes_for(t, PRESETS),
        title="UniFi Network", help=dict(HELP, write_calls={"backup": lambda: backup_call(t)}))
