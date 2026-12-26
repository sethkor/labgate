"""labgate.gateway: this gateway, labgate.yaml loaded, its name and instance id, where its state and files are.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import os, re, socket

from labgate import config

# The install directory, three up from this file: /etc/labgate when installed (lib/labgate/gateway.py there), or a
# checkout's top. The entry (labgate-api; hl, its older name) is beside lib/ there; its owner (root on a gateway) is
# the owner labgate.yaml and lib/plugins/ must have.
INSTALL = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
ENTRY = next((p for d in (INSTALL, os.path.dirname(INSTALL)) for p in (os.path.join(d, "labgate-api"),
              os.path.join(d, "hl")) if os.path.isfile(p)), None)
OWNER = os.stat(os.path.realpath(ENTRY)).st_uid if ENTRY else 0   # no entry found: root's, the safe one

# The program's name in its messages: the entry's argv[0] basename, labgate-api (or a link's own name). For a
# script, sys.argv[0] is the path the kernel ran (the interpreter gets the script's path; the exec's own argv0 is
# dropped): labgate-ssh execs /usr/local/bin/labgate-api and the timer runs it, so both say labgate-api. The entry
# sets it from its argv[0] (set_prog) when run as a program, before it imports labgate.cli; an older entry sets
# nothing, and a module load (labgate-ssh's refusals, the tests') keeps the default. Audit lines and Slack text
# never hold it (their ident is the instance, GW), and key names keep their HL_ prefix (HL_TARGETS).
PROG = "labgate-api"


def set_prog(name):
    """PROG from the entry's argv[0]: its basename when that's a plain name (letters, digits, . _ -), else
    labgate-api."""
    global PROG
    base = os.path.basename(name or "")
    PROG = base if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", base) else "labgate-api"


# The caller's environment: labgate-ssh sets HL_RESTRICTED/HL_ROLE and LABGATE_RESTRICTED/LABGATE_ROLE, the public
# names; the HL_* names, like the internal hl ones, are kept for compatibility. Either restricted name set (non-empty)
# is restricted. A role set under both names that differ is the two joined by "|", which no role is: labgate.cli.main
# refuses it (unknown-role) first, restricted or not.
def restricted():
    """True when labgate-ssh (or a timer's unit) ran this: HL_RESTRICTED or LABGATE_RESTRICTED set. Set with role admin, it
    is the admin key's: every call posts first and writes: rules don't apply (policy.check_write). A local run that
    sets both, under either name, acts as the admin key, as one setting HL_* always could; it runs as the entry's
    user, who has the secrets anyway."""
    return bool(os.environ.get("HL_RESTRICTED") or os.environ.get("LABGATE_RESTRICTED"))


def role(default=None):
    """The role labgate-ssh set (HL_ROLE, LABGATE_ROLE); default when neither is set, as os.environ.get. Two that differ
    come back joined by "|", which labgate.cli.main refuses first, restricted or not. Unrestricted (a local run) one
    stray name, like a stray HL_ROLE, only narrows: a plugin role's gate refuses more, and nothing grants by role
    without restricted() (admin, a plugin's own write lists)."""
    names = [os.environ[n] for n in ("HL_ROLE", "LABGATE_ROLE") if n in os.environ]
    if not names:
        return default
    return names[0] if len(set(names)) == 1 else "|".join(names)


def audit_file():
    """The tests' audit file (HL_AUDIT_FILE, else LABGATE_AUDIT_FILE); labgate-ssh removes both from a client's."""
    return os.environ.get("HL_AUDIT_FILE") or os.environ.get("LABGATE_AUDIT_FILE")

# The site settings (docs/design.md "labgate.yaml"): labgate.yaml beside labgate-api, root 0644, loaded
# at every run. A file that doesn't load, an unknown key or a bad value refuses every call (main(), first), naming the
# file and line; until then the defaults stand in, and the state paths point nowhere, so nothing is written where this
# gateway's state isn't. A plugin's own keys (its plugins.<name> section) are checked once lib/plugins/
# has loaded (labgate.cli's startup), so a plugins.<name> section is left for then (later=True) rather than unknown now.
CONFIG_FILE = os.path.join(INSTALL, "labgate.yaml")
PLUGIN_KEYS = {}
# labgate-api's own first words, which no target may be named (a target's is the first word of its calls), and
# actions, the timer's audit target: labgate.yaml's targets here, a plugin's in labgate.plugins. A plugin role's
# prefix is its plugin's: labgate.plugins keeps targets off it, and a labgate.yaml target
# can't take a plugin's file name (below). init and allow: the gateway's own admin commands (labgate.setup);
# help and classify, help --json's (labgate.help).
VERBS = frozenset({"check", "setkey", "delkey", "actions", "init", "allow", "help", "classify"})
# Plugins' own secrets.env keys (a GitHub plugin's token; a mail plugin's MAIL_USER and MAIL_PASSWORD, and each
# box's MAILBOX_<BOX>_PASSWORD): no device target's key slot may be one, or labgate-api would send that secret to
# the device. A name ending in _ is a prefix. These always hold; any other plugin names its own in its file
# (SECRET_KEYS, api.secret_key: labgate.plugins), checked too once lib/plugins/ has loaded (labgate.cli).
PLUGIN_SECRET_KEYS = ("GITHUB_TOKEN", "MAIL_", "MAILBOX_")
# Beside the labgate package, whatever the directory they share is called (lib/ as installed)
PLUGIN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "plugins")


def _plugin_names():
    """The plugin files' names (lib/plugins/<name>.py), which no labgate.yaml target may take: a target registered
    first would leave the plugin out and take the calls its role is limited to. Unreadable: none here
    (labgate.plugins fails closed on it later)."""
    try:
        return {f[:-3] for f in os.listdir(PLUGIN_DIR) if f.endswith(".py") and not f.startswith("_")}
    except OSError:
        return set()


def _load_config():
    """(Config, None), or (the defaults, the error's text) when labgate.yaml can't be used."""
    try:
        cfg = config.load(CONFIG_FILE, OWNER, PLUGIN_KEYS, later=True)
    except config.ConfigError as e:
        return config.defaults(CONFIG_FILE, PLUGIN_KEYS), str(e)
    plugin_names = _plugin_names()
    for t in cfg.targets.values():
        why = target_problem(t, plugin_names)
        if why:
            return config.defaults(CONFIG_FILE, PLUGIN_KEYS), f"{CONFIG_FILE}:{t.line}: {why}"
    return cfg, None


def name_problem(name, plugin_names):
    """Why no target may have this name, whatever its type (one of labgate-api's words, a plugin's), or None."""
    return (f"{name} is one of labgate-api's own words ({', '.join(sorted(VERBS))})" if name in VERBS else
            f"{name} is a plugin's (lib/plugins/{name}.py)" if name in plugin_names else None)


def target_problem(t, plugin_names, secret_keys=()):
    """Why labgate.yaml's target t (a config.Target) can't be used beyond what config checks, "targets.<name>: …", or
    None: its name is one of labgate-api's words or a plugin's, or a key slot would be a plugin's secret
    (PLUGIN_SECRET_KEYS, or secret_keys: the ones the plugins here name). Also labgate.setup's (init checks its
    answers with it)."""
    why = name_problem(t.name, plugin_names)
    if why:
        return f"targets.{t.name}: {why}; give the target another name (its type: line keeps the module)"
    def plugins_own(k):
        return any(k == p or p.endswith("_") and k.startswith(p) for p in (*PLUGIN_SECRET_KEYS, *secret_keys))
    t.unset |= {s for s in t.implied() if plugins_own(t.key(s))}   # not an error: config.Target.implied
    for slot in t.slots():
        k = t.key(slot)
        if plugins_own(k):
            return f"targets.{t.name}: its {slot} would be {k}, a plugin's secret (another name, or a keys: line)"
    return None


CFG, CONFIG_ERROR = _load_config()

SECRETS = CFG.secrets_file
DEFAULT_MAX = 20000
MAX_RESPONSE = CFG.max_response_mib * 1024 * 1024   # gateway.max_response_mib: a device answer past it is refused
MAX_DOWNLOAD = CFG.max_download_mib * 1024 * 1024   # gateway.max_download_mib: a --binary answer's own cap, 0 none
MAX_UPLOAD = CFG.max_upload_mib * 1024 * 1024   # gateway.max_upload_mib: the files one call may send, 0 no limit
MAX_LISTENERS = CFG.max_listeners   # gateway.max_listeners: listening at once (labgate.listen), 0 off
MAX_LISTEN_SECONDS, MAX_LISTEN_EVENTS = CFG.max_listen_seconds, CFG.max_listen_events   # one listen's, at most
STATE_DIR = CFG.state_dir if not CONFIG_ERROR else "/dev/null/no-state"   # nowhere: every call is refused anyway
SEQ_FILE = os.path.join(STATE_DIR, "seq")
ACTIONS_STATE = os.path.join(STATE_DIR, "actions-last.json")   # labgate-api --actions: each row's last run (labgate.cli)
ACTIONS_LOCK = os.path.join(STATE_DIR, "actions.lock")         # held by the one --actions run going (labgate.cli)
# The notifier (notify:): "slack" or "none" (the default: nothing posted, the start line of each write,
# admin call, setkey and delkey marked reason=unnotified; labgate.policy). A bad labgate.yaml counts as a notifier
# with no webhook, as before: every call is refused, and a refusal labgate-ssh posts is logged unreported, never unnoticed.
# Slack's webhooks: the alerts channel's, root:labgate 0640, and the routine channel's (optional: notify.slack's
# routine_webhook_file), for the writes' and admin calls' posts (labgate.policy.ROUTINE_KINDS)
NOTIFIER = CFG.notifier if not CONFIG_ERROR else "slack"
WEBHOOK_FILE = CFG.notify["slack"]["webhook_file"] if CFG.notify else None
ROUTINE_WEBHOOK_FILE = CFG.notify["slack"]["routine_webhook_file"] if CFG.notify else None
ALERTS_LABEL, ROUTINE_LABEL = CFG.alerts_label, CFG.routine_label   # the channels' names in messages
LOCAL_TZ = CFG.tz                                          # gateway.timezone: the cert check's day, dates in messages

# The caller's role (labgate.policy's ROLES): gateway.caller_role (agent by default)
CALLER_ROLE = CFG.caller_role

# Per-instance files beside labgate.yaml, for several gateways that share one labgate.yaml (each optional, root
# 0644, one line; whoever deploys the gateways writes them, install.sh doesn't).
# instance: "<name> <id>", which gateway this is (its id a number, a VM or container id say). Its Slack posts,
# journal identifier and audit ids name it. Missing or not one line of that shape: labgate.yaml's gateway.name,
# else the host name's first label, and the id "-".
INSTANCE_FILE = os.path.join(INSTALL, "instance")
# targets: the instance's default targets, "none" or names separated by spaces. HL_TARGETS in secrets.env
# overrides it; without either, every target labgate.yaml lists.
TARGETS_FILE = os.path.join(INSTALL, "targets")
# max-writes-per-window: the instance's write budget, a number 0 to 999. No file: labgate.yaml's
# gateway.max_writes_per_window. A file that's there but can't be read or isn't one such line: labgate.yaml's too,
# so a bad file never lifts the budget.
MAX_WRITES_FILE = os.path.join(INSTALL, "max-writes-per-window")


def _instance():
    try:
        with open(INSTANCE_FILE) as f:
            m = re.fullmatch(r"([a-z][a-z0-9]{1,15}) ([1-9][0-9]{2,8})\n?", f.read(64))
    except (OSError, UnicodeDecodeError):
        m = None
    if m:
        return m.group(1), m.group(2)
    host = socket.gethostname().split(".")[0].lower()
    return CFG.name or (host if config.GATEWAY_NAME.fullmatch(host) else "labgate"), "-"


GW, GW_VMID = _instance()


def _max_writes():
    try:
        with open(MAX_WRITES_FILE) as f:
            m = re.fullmatch(r"(0|[1-9][0-9]{0,2})\n?", f.read(16))
    except (OSError, UnicodeDecodeError):
        m = None
    return int(m.group(1)) if m else CFG.max_writes_per_window


MAX_WRITES = _max_writes()   # a caller's writes per grouping window, 0 none


def hint(which, **fields):
    """labgate.yaml's gateway.hints.<which> for this gateway (GW, GW_VMID at the call: tests set them), e.g.
    hint("log_unit", unit="labgate-slack.service") → journalctl -u labgate-slack.service."""
    return CFG.hint(which, name=GW, id=GW_VMID, **fields)


# Which targets this gateway enables: HL_TARGETS in secrets.env, names separated by spaces or commas; unset = every
# target in TARGETS that isn't opt_in (a plugin's opt-in target only where named), or the targets file's list.
# A name labgate-api doesn't know fails every call closed (an exit, like a target with no url), never a silent skip.
# The daily certificate check can't run on it either: it posts that, once a day (cert_flush).
TARGETS_KEY = "HL_TARGETS"
