"""TrueNAS SCALE for labgate: a plugin that adds one target, truenas (docs/extending.md walks through it).

Install it as root at /etc/labgate/lib/plugins/truenas.py, owned by root, mode 0644. Its settings go under
plugins.truenas in labgate.yaml (url, and optionally writes); its API key is TRUENAS_API_KEY in secrets.env:
ssh -t labgate@<gateway> setkey TRUENAS_API_KEY. The target stays off until that key is set.
Standard library and labgate's own modules only.
"""
import re
import sys

from labgate import config, gateway, help, http, policy, writes
from labgate.targets import Target

PLUGIN_API = 1            # the plugin contract this file was written for (labgate.PLUGIN_API)
NAME = "truenas"          # the target's name, and the plugins.<name> section of labgate.yaml (the file's name)
KEY = "TRUENAS_API_KEY"   # its API key in secrets.env
SECRET_KEYS = ("TRUENAS_API_KEY",)   # no device in labgate.yaml may be given it as its key (a plain list: KEY won't do)

# The only paths the agent may read (GET or HEAD). Many TrueNAS GETs answer with secrets (SSH host keys,
# certificates' private keys, cloud and mail passwords), so reads are an allowlist: add a path only once you've seen
# that its answer holds no secret.
READS = ("/system/info", "/system/version", "/pool", "/pool/dataset", "/disk", "/alert/list")
# The query a read may have: paging and sorting only (other options can make TrueNAS include more, secrets too)
_PARAM = r"(?:limit|offset|count|sort)=[A-Za-z0-9_.,-]*"
QUERY = _PARAM + "(?:&" + _PARAM + ")*"


def _base(env):
    """The API's root: plugins.truenas.url, then /api/v2.0."""
    url = gateway.CFG.plugins.get(NAME, {}).get("url")
    if not url:
        # every call stops here, not only truenas's: labgate works out every enabled target's URL first
        sys.exit(f"{gateway.PROG}: {NAME}: no plugins.{NAME}.url in {gateway.CONFIG_FILE}")
    return url + "/api/v2.0"


def _allowed(method, path, body):
    """None when the call may go on (a listed read; any other call goes on to writes:), else why not. It runs before
    the key is read or anything is sent."""
    if method not in ("GET", "HEAD"):
        return None
    if body is not None and body is not writes.UNKNOWN_BODY:   # TrueNAS can read a GET's body as query options
        return f"{method} {policy.path_only(path)}: no body on a read"
    p, _, q = path.partition("?")
    if q and not re.fullmatch(QUERY, q):
        return f"{method} {policy.path_only(path)}: only limit, offset, count and sort in a read's query"
    if "%" in p or "\\" in p or "//" in p or ".." in p.split("/"):
        return f"{method} {policy.path_only(path)}: no encoded characters, .., // or \\ in a path"
    if p not in READS:
        return f"{method} {policy.path_only(path)}: not a read this gateway allows on {NAME} (the plugin's READS)"
    return None


def _access(role):
    """help --json's access entry: the listed reads, and what writes: allows this role. Its path guards hold because
    only READS' exact paths are read, and write rules check them on every write (but for a rule that spells out a
    webhook path: none is expected here, and an MCP client would refuse it). With writes: open the gateway checks no
    guard on a write; an MCP client still does."""
    return {"methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
            "path_guards": ["no-percent", "no-webhook-segment", "no-dotdot-or-double-slash"],
            "reads": [{"methods": ["GET", "HEAD"], "path": re.escape(p) + "(?:\\?" + QUERY + ")?"} for p in READS],
            "writes": help.writes_doc(TARGET.writes, role)}


TARGET = Target(
    base=_base,
    auth=lambda env: {"Authorization": f"Bearer {env.get(KEY, '')}"},
    ctx=lambda env: http.tls(env, NAME.upper()),   # verified; TRUENAS_TLS_INSECURE=1 is the emergency override
    probe=("GET", "/system/info"),                 # what `check` calls
    allowed=_allowed,                              # reads only from READS
    needs=KEY,                                     # off until the key is in secrets.env
    writes=writes.READ_ONLY,                       # every write refused until plugins.truenas.writes allows it
    title="TrueNAS SCALE",
    help={"call": "REST call under /api/v2.0, reads from a fixed list, e.g. GET /system/info", "access": _access})


def _line(node):
    return node.start_mark.line + 1


def _url(path, node, key):
    """plugins.truenas.url: https:// and a host name or address, as a device's url in labgate.yaml."""
    if not isinstance(node.value, str) or not config.URL.fullmatch(node.value):
        raise config.ConfigError(f"{path}:{_line(node)}: {key}: https:// and a host name or address, with an "
                                 "optional :port and nothing after it (https://truenas.example.com)")
    return node.value


def _writes(path, node, key):
    """plugins.truenas.writes: open, or a list of one-line rules (METHOD /path, {name} for one path segment), checked
    as a device target's writes: rules are. Set on the target here: labgate reads a plugin's settings after
    register(). Absent: read-only."""
    if node.value == "open":
        TARGET.writes = writes.OPEN
        return "open"
    items = node.value if isinstance(node.value, list) else []
    if not items or not all(isinstance(getattr(n, "value", None), str) for n in items):
        raise config.ConfigError(f"{path}:{_line(node)}: {key}: open, or a list of METHOD /path lines")
    try:
        spec = writes.Spec(rules=[writes.rule(n.value, _line(n), key) for n in items])
        TARGET.writes = writes.resolve(spec, {}, policy.ROLES - {"admin"}, gateway.CALLER_ROLE, key)
    except writes.RuleError as e:
        raise config.ConfigError(f"{path}:{e.line}: {e}") from None
    return [n.value for n in items]


def register(api):
    api.target(NAME, TARGET)
    api.config_key("url", _url, None)
    api.config_key("writes", _writes, None)
