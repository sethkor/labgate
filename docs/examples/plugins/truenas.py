"""TrueNAS SCALE for labgate: a plugin that adds one target, truenas (docs/extending.md walks through it).

Install it as root at /etc/labgate/lib/plugins/truenas.py, owned by root, mode 0644. Its settings go under
plugins.truenas in labgate.yaml (url, and optionally writes); its API key is TRUENAS_API_KEY in secrets.env:
ssh -t labgate@<gateway> setkey TRUENAS_API_KEY. The target stays off until that key is set.
Standard library and labgate's own modules only.
"""
import sys

from labgate import config, gateway, http, policy, writes
from labgate.targets import Target

PLUGIN_API = 1            # the plugin contract this file was written for (labgate.PLUGIN_API)
NAME = "truenas"          # the target's name, and the plugins.<name> section of labgate.yaml (the file's name)
KEY = "TRUENAS_API_KEY"   # its API key in secrets.env


def _base(env):
    """The API's root: plugins.truenas.url, then /api/v2.0."""
    url = gateway.CFG.plugins.get(NAME, {}).get("url")
    if not url:
        # every call stops here, not only truenas's: labgate works out every enabled target's URL first
        sys.exit(f"{gateway.PROG}: {NAME}: no plugins.{NAME}.url in {gateway.CONFIG_FILE}")
    return url + "/api/v2.0"


TARGET = Target(
    base=_base,
    auth=lambda env: {"Authorization": f"Bearer {env.get(KEY, '')}"},
    ctx=lambda env: http.tls(env, NAME.upper()),   # verified; TRUENAS_TLS_INSECURE=1 is the emergency override
    probe=("GET", "/system/info"),                 # what `check` calls
    # GETs whose answers can hold secrets (SSH keys, certificates' private keys, cloud credentials): a GET of any path
    # with one of these segments counts as a write, so it's refused unless writes: allows it
    get_denied=("keychaincredential", "certificate", "certificateauthority", "credentials"),
    needs=KEY,                                     # off until the key is in secrets.env
    writes=writes.READ_ONLY,                       # every write refused until plugins.truenas.writes allows it
    title="TrueNAS SCALE",
    help={"call": "REST call under /api/v2.0, e.g. GET /system/info"})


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
