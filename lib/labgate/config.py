"""labgate.config: the gateway's settings, from labgate.yaml.

One YAML file per gateway, in the install directory beside the entry (/etc/labgate when installed). Every
setting is optional; what's left out takes the public default below. Secrets never go in it: device keys stay in
secrets.env or a secret source (secret_sources: how to run a secrets manager's command, never a value or a token).

Loading is strict, because a wrong setting must stop every call rather than be guessed at:
- PyYAML's BaseLoader (Debian's python3-yaml, from apt): every scalar is a string, so `on` never becomes
  true and `0101` never becomes 65; this module checks each value's type itself.
- Anchors, aliases and tags are refused, as are a duplicate key, more than one document, a file over 64 KiB and
  nesting deeper than MAX_DEPTH (PyYAML's composer recurses: a deeper file would raise RecursionError, not refuse).
- The file must be a regular file owned by root or by the entry's own owner (root on a gateway), and not writable by
  group or other: nothing less trusted than the code that reads it can change it.
- An unknown key or a bad value raises ConfigError, whose text names the file and line.

Plugins' keys go under plugins.<name>; the caller says which exist (plugin_keys). Stdlib, PyYAML and labgate.writes
(writes:'s rules) only.
"""

# Every import here, at start: install.sh swaps lib/ under running calls (docs/design.md "The modules").
import ipaddress, os, re, stat
from datetime import timedelta, timezone
from string import Formatter
from zoneinfo import ZoneInfo

import yaml

from labgate import writes

MAX_BYTES = 64 * 1024
MAX_DEPTH = 32   # nested mappings and lists; a real labgate.yaml needs fewer than 10

# The core's device types: a target's type picks its module, and defaults
# to the target's name. Per type: whether url may be a list (tried in order), the extra keys it takes, and its key
# slots: {slot: suffix}, the secrets.env key being the target's name upper-cased (- as _) plus the suffix (a target udm's
# api_key is UDM_API_KEY), unless targets.<name>.keys names another. optional: slots that turn something on once an admin
# saves them, and that nothing asks for.
TYPES = {
    "unifi-network": {"url_list": False, "keys": {"site"}, "slots": {"api_key": "_API_KEY"}},
    "unifi-protect": {"url_list": False, "keys": set(), "slots": {"api_key": "_API_KEY"},
                      "optional": {"username": "_USERNAME", "password": "_PASSWORD"}},
    "unifi-access": {"url_list": False, "keys": {"cert_sha256"}, "slots": {"token": "_TOKEN"}},
    "proxmox-ve": {"url_list": True, "keys": set(),
                   "slots": {"token_id": "_TOKEN_ID", "token_secret": "_TOKEN_SECRET"}},
    "proxmox-backup": {"url_list": False, "keys": set(),
                       "slots": {"token_id": "_TOKEN_ID", "token_secret": "_TOKEN_SECRET"}},
    "home-assistant": {"url_list": False, "keys": set(), "slots": {"token": "_TOKEN"}, "ws": True},
    "frigate": {"url_list": False, "keys": {"cert_sha256"},
                "slots": {"username": "_USERNAME", "password": "_PASSWORD"}},
}

GATEWAY_NAME = re.compile(r"[a-z][a-z0-9]{1,15}")
ROLE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
TARGET_NAME = re.compile(r"[a-z][a-z0-9-]{1,30}")
# The secret-refs file's name (gateway.refs_file), never another file labgate reads or runs there
REFS_NAME = re.compile(r"(?!(?:instance|targets|max-writes-per-window|setkey-keys|source-keys|slack-webhook"
                       r"|slack-webhook-routine|lib|modules|hl|hl-ssh|labgate-api|labgate-ssh)$)[a-z][a-z0-9-]{1,31}")
UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,99}\.service")   # @: a template's instance
# A host the boot fetch waits for (a source's wait_for): a DNS name, no scheme, port or path
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
WAIT_HOST = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*")
SITE = re.compile(r"[A-Za-z0-9_-]+")
# A certificate's SHA-256 (unifi-access's and frigate's cert_sha256): 64 hex digits, either case, bare or in colon-separated pairs as
# openssl x509 -fingerprint prints them (the part after "="); kept lower case without colons
CERT_SHA256 = re.compile(r"[0-9A-Fa-f]{64}|[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}")
KEY_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")   # a secrets.env key a targets.<name>.keys entry names
# Keys no target's slot may be: the enabled-targets list (labgate.gateway), the 1Password service account's token
# (an older labgate's fixed name, kept reserved) and, checked once the whole file is read, any secret source's token
# (secret_sources.<name>.token), none of which may ever be sent to a device. A key with SLACK in it, or ending _URL or
# _TLS_INSECURE, isn't a credential either (secrets.py's rule).
RESERVED_KEYS = {"HL_TARGETS", "OP_SERVICE_ACCOUNT_TOKEN"}
# secret_sources: a source's name (the <source> of a <source>:<ref> reference in the secret-refs file), the one
# argument of its command that the reference replaces (a whole argument, exactly once), and what a reference may be:
# letters, digits and . _ / : @ + = , -, starting with a letter, digit or / (never -, so never an option), at most
# 256 characters; spaces too only for a source with ref_spaces: true. A source's ref_pattern narrows it further.
SOURCE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
REF_SLOT = "{ref}"
SECRET_REF = re.compile(r"[A-Za-z0-9/][A-Za-z0-9._/:@+=,-]{0,255}")
SECRET_REF_SPACES = re.compile(r"[A-Za-z0-9/][A-Za-z0-9 ._/:@+=,-]{0,255}")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
ENV_PREFIX = re.compile(r"[A-Z][A-Z0-9]{1,30}_")
# A source's environment is an allowlist (labgate.secrets.source_run sets PATH, HOME, TMPDIR and LANG itself): a
# name in ENV_CORE, one starting with the source's env_prefix, or one its env_allow lists. Never, even listed: the
# fixed ones, and the loader's, shells' and interpreters' code-loading variables (ENV_NEVER). An env_prefix may not
# start like a name that steers a library or runtime (STEERING: proxies, TLS trust, OpenSSL, Java, Go, git, XDG,
# locale...): such a name is settable only by listing it in env_allow.
ENV_CORE = {"TZ", "NO_COLOR"}
ENV_FIXED = {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "PS4", "SHELL"}
ENV_NEVER = ("LD_", "DYLD_", "PYTHON", "PERL", "RUBY", "NODE_", "BASH_FUNC_", "GCONV_", "LOCPATH", "GLIBC_TUNABLES",
             "LUA_", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "MALLOC_", "OPENSSL_CONF",
             "OPENSSL_MODULES", "OPENSSL_ENGINES", "SSLKEYLOGFILE", "DOTNET_STARTUP_HOOKS", "CORECLR_", "CLASSPATH",
             "GEM_", "GIT_EXEC_PATH", "GIT_SSH", "GIT_CONFIG", "PAGER", "EDITOR", "VISUAL", "BROWSER")
STEERING = ENV_NEVER + ("HTTP", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SSL", "OPENSSL", "CURL", "REQUESTS", "GIT",
                        "XDG", "GO", "JAVA", "JDK", "LC_", "LANG", "TZ", "TERM", "TMP", "TEMP", "HOME", "PATH",
                        "SHELL", "USER", "LOGNAME", "BASH", "SSH", "GNUPG", "GPG", "KRB5", "DBUS", "SYSTEMD",
                        "NOTIFY", "LISTEN", "CREDENTIALS", "NIX", "DOTNET", "CORECLR", "NSS", "GNUTLS", "GCONV")
MAX_REFS = 32   # secret-refs lines at most: with MAX_VALUE-byte values the boot fetch's copy stays under its cap
# https, then a DNS name, an IPv4 address or a bracketed IPv6 one, then an optional port; nothing after it (each
# device's API root is added by its module)
URL = re.compile(r"https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}"
                 r"[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?")
ZONE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}")
ZONE_OFFSET = re.compile(r"([+-])([01][0-9]|2[0-3]):([0-5][0-9])")
TEXT = re.compile(r"[^\x00-\x1f\x7f]*")   # one line, no control characters

# Public defaults. The caller fills in what depends on the machine (the gateway's name).
DEFAULTS = {
    "caller_role": "agent",
    "secrets_file": "~/.config/labgate/secrets.env",
    "state_dir": "~/.local/state/labgate",
    "timezone": "UTC",
    "check_hour": 10,
    "min_days": 14,
    "hints": {"log": "journalctl -t {name}", "log_unit": "journalctl -u {unit}", "client_ssh": "ssh {name}",
              "admin_ssh": "ssh -t {name}-admin"},
    "run_dir": "/run/labgate",
    "refs_file": "secret-refs",
    "units": {"secrets": "labgate-secrets.service", "actions": "labgate-actions.service"},
    "max_writes_per_window": 30,
    "max_response_mib": 32,
    "max_download_mib": 1024,
    "max_upload_mib": 1024,
    "max_listeners": 2,   # leaves the MCP server half of its four calls at a time
    "max_listen_seconds": 300,
    "max_listen_events": 100,
    "alerts_label": "the alerts channel",
    "routine_label": "the routine channel",
    "webhook_source": "the installer's webhook file",
}
# The fields each hint template may name: {name} the gateway, {id} its instance id, {unit} a systemd unit
HINT_FIELDS = {"log": {"name", "id"}, "log_unit": {"name", "id", "unit"}, "client_ssh": {"name"},
               "admin_ssh": {"name"}}


class ConfigError(Exception):
    """labgate.yaml can't be used. str() is "<file>:<line>: <what>" (no line when the file can't be read)."""


class Config:
    """The loaded settings. gateway: name (None: the caller decides), caller_role, secrets_file and state_dir
    (expanded), tz (a tzinfo) and tz_name, check_hour, min_days, hints {log, log_unit, client_ssh, admin_ssh}.
    notify: None (no notifier) or {"slack": {webhook_file, routine_webhook_file (None if unset)}}, and notifier its
    name, "none" or "slack"; alerts_label, routine_label and webhook_source are set either way (their public
    defaults without Slack). secret_sources: {name: SecretSource}. targets: {name: Target} in file order. plugins:
    {plugin: {key: value}}, every registered key, with its default if unset."""

    def __init__(self, path):
        self.path = path
        self.name = None
        self.caller_role = DEFAULTS["caller_role"]
        self.secrets_file = os.path.expanduser(DEFAULTS["secrets_file"])
        self.state_dir = os.path.expanduser(DEFAULTS["state_dir"])
        self.tz_name, self.tz = "UTC", timezone.utc
        self.check_hour, self.min_days = DEFAULTS["check_hour"], DEFAULTS["min_days"]
        self.hints = dict(DEFAULTS["hints"])
        self.run_dir = DEFAULTS["run_dir"]
        self.refs_file = DEFAULTS["refs_file"]
        self.units = dict(DEFAULTS["units"])
        self.max_writes_per_window = DEFAULTS["max_writes_per_window"]
        self.max_response_mib = DEFAULTS["max_response_mib"]
        self.max_download_mib = DEFAULTS["max_download_mib"]
        self.max_upload_mib = DEFAULTS["max_upload_mib"]
        self.max_listeners = DEFAULTS["max_listeners"]
        self.max_listen_seconds = DEFAULTS["max_listen_seconds"]
        self.max_listen_events = DEFAULTS["max_listen_events"]
        self.notify = None
        self.notifier = "none"
        self.alerts_label = DEFAULTS["alerts_label"]
        self.routine_label = DEFAULTS["routine_label"]
        self.webhook_source = DEFAULTS["webhook_source"]
        self.secret_sources = {}
        self.targets = {}
        self.plugins = {}
        self._later = {}   # plugins.<name> sections left for add_plugins (parse's later=True)

    def hint(self, which, **fields):
        """A hint template filled in: hint("log", name="gw1", id="7"). Fields it doesn't name are ignored."""
        return self.hints[which].format(**{k: fields.get(k, "") for k in HINT_FIELDS[which]})

    def add_plugins(self, plugin_keys, skip=(), skip_all=False):
        """The plugins.<name> sections parse(later=True) left, checked now that the plugins have said which keys they
        take (plugin_keys, as parse's). A section of a plugin in skip (one left out) is ignored, not
        unknown; any other name no plugin takes is an error, as in parse. skip_all: every section no loaded plugin
        takes is skipped (the plugin directory couldn't be read, so which plugins exist isn't known). ConfigError
        names the file and line."""
        later, self._later = self._later, {}
        for name, keys in plugin_keys.items():
            self.plugins.setdefault(name, {k: default for k, (_, default) in keys.items()})
        known = dict(plugin_keys)
        for name, (knode, vnode) in later.items():
            if (skip_all or name in skip) and name not in known:
                continue
            _plugin(self, self.path, name, knode, vnode, known)


class Target:
    """One targets.<name> entry: type, url (a string, or a list for a type that takes one; None: the target is off),
    site (unifi-network), cert_sha256 (its certificate's pin, lower-case hex; None when unset, and then
    unifi-access refuses every connection, and frigate checks by chain and name), writes (None: read-only, the default; "open": any write; else a writes.Spec,
    its presets looked up when the target's module makes it: labgate.writes.resolve), downloads (None: no line, so
    any file may be downloaded, as with "open"; "none": no file; else a writes.Spec whose rules are DownloadRules),
    keys ({slot: secrets.env key},
    the overrides only: key() works out the rest), line (for messages)."""

    def __init__(self, name, line):
        self.name, self.line = name, line
        self.type, self.url, self.site, self.writes, self.keys = name, None, None, None, {}
        self.cert_sha256 = None
        self.downloads = None
        self.unset = set()   # optional slots without a key: the name theirs would have is something else's

    @property
    def urls(self):
        """url as a list (empty when off)."""
        return [] if self.url is None else self.url if isinstance(self.url, list) else [self.url]

    @property
    def prefix(self):
        """The name as a secrets.env prefix: udm → UDM, home-assistant → HOME_ASSISTANT (its _TLS_INSECURE key,
        and every key slot keys doesn't name; a <NAME>_URL is never read)."""
        return self.name.upper().replace("-", "_")

    def key(self, slot):
        """The secrets.env key of one of the type's key slots: keys' override, else prefix + the slot's suffix. None for
        an optional one that's unset."""
        kind = TYPES[self.type]
        if slot in self.unset:
            return None
        return self.keys.get(slot) or self.prefix + {**kind["slots"], **kind.get("optional", {})}[slot]

    def slots(self):
        """The key slots this target has for sure: its type's, and the optional ones its keys: line names. Only these
        can make a file wrong."""
        return [*TYPES[self.type]["slots"], *(s for s in self.implied(all=True) if s in self.keys)]

    def implied(self, all=False):
        """The optional slots whose key's name labgate made up itself (all: every optional slot). One that's taken is
        unset, not an error: a file from before the slot existed must still load."""
        return [s for s in TYPES[self.type].get("optional", ()) if all or (s not in self.keys and s not in self.unset)]


class SecretSource:
    """One secret_sources.<name> entry: command (a tuple: an absolute path, then its arguments, exactly one of them
    REF_SLOT), token (the secrets.env key of its token, or None), token_env (the environment variable the child gets
    it in; token's name by default), env ({name: value}: fixed, non-secret settings for the child; env_prefix and
    env_allow say which names), timeout (seconds), ref_spaces (a reference may hold spaces), ref_pattern (None, or a
    compiled regex every reference must fullmatch too), wait_for (None, or a host name the boot fetch waits for DNS to
    resolve before its reads), line (for messages)."""

    def __init__(self, name, line):
        self.name, self.line = name, line
        self.command, self.token, self.token_env, self.env, self.timeout = (), None, None, {}, 20
        self.env_prefix, self.env_allow, self.ref_spaces, self.ref_pattern = None, (), False, None
        self.wait_for = None

    def ref_ok(self, ref):
        """True when ref is a reference this source takes: the charset (spaces only with ref_spaces) and its
        ref_pattern."""
        base = SECRET_REF_SPACES if self.ref_spaces else SECRET_REF
        return (isinstance(ref, str) and bool(base.fullmatch(ref))
                and (self.ref_pattern is None or bool(self.ref_pattern.fullmatch(ref))))

    def definition(self):
        """What the boot fetch's copy records of this source (its hash): a value fetched under another definition
        isn't served."""
        return {"command": list(self.command), "env": sorted(self.env.items()), "token": self.token,
                "token_env": self.token_env, "ref_spaces": self.ref_spaces,
                "ref_pattern": self.ref_pattern.pattern if self.ref_pattern else None}


# --- value checks: each takes (path, node) and returns the value or raises ConfigError -----------------------------

def _err(path, node, what):
    line = f":{node.start_mark.line + 1}" if node is not None else ""
    return ConfigError(f"{path}{line}: {what}")


def _scalar(path, node, key):
    if not isinstance(node, yaml.ScalarNode):
        raise _err(path, node, f"{key}: expected a single value")
    return node.value


def _mapping(path, node, key):
    """{key: (key node, value node)}, in file order; scalar keys only, no duplicates."""
    if not isinstance(node, yaml.MappingNode):
        raise _err(path, node, f"{key}: expected a mapping (key: value lines)")
    out = {}
    for k, v in node.value:
        if not isinstance(k, yaml.ScalarNode):
            raise _err(path, k, f"{key}: keys must be plain names")
        if k.value in out:
            raise _err(path, k, f"{key}.{k.value}: set twice")
        out[k.value] = (k, v)
    return out


def _check_keys(path, entries, allowed, where):
    for name, (k, _) in entries.items():
        if name not in allowed:
            raise _err(path, k, f"unknown key {where + '.' if where else ''}{name} "
                                f"(known: {', '.join(sorted(allowed)) or 'none'})")


def _matching(regex, what):
    def check(path, node, key):
        v = _scalar(path, node, key)
        if not regex.fullmatch(v):
            raise _err(path, node, f"{key}: {what}")
        return v
    return check


def _int_range(lo, hi):
    def check(path, node, key):
        v = _scalar(path, node, key)
        if not re.fullmatch(rf"[0-9]{{1,{max(3, len(str(hi)))}}}", v) or not lo <= int(v) <= hi:
            raise _err(path, node, f"{key}: a whole number from {lo} to {hi}")
        return int(v)
    return check


def _file_path(path, node, key, home=True):
    """An absolute path, or (home) one starting ~/, expanded to the gateway user's home."""
    v = _scalar(path, node, key)
    if (not (v.startswith("/") or home and v.startswith("~/")) or not TEXT.fullmatch(v) or "/../" in v + "/"
            or len(v) > 200):
        raise _err(path, node, f"{key}: an absolute path" + (", or one starting ~/ (the gateway user's home)"
                                                              if home else ""))
    return os.path.expanduser(v)


def _own_path(path, node, key):
    """A path strictly below the gateway user's home (~/..., or that home spelled out: /var/lib/labgate/... on a
    gateway), with no empty, . or .. component and no trailing /. The gateway user owns what's there and install.sh
    makes it the gateway user's (as root), so nothing outside its home: not /etc, not /, not another user's files.
    The same rule as install.sh's (which also refuses a symlink on the way, at install time)."""
    p = _file_path(path, node, key)
    home = os.path.expanduser("~")
    if (home == "/" or not home.startswith("/") or os.path.normpath(p) != p or p.startswith("//")
            or not p.startswith(home.rstrip("/") + "/")):
        raise _err(path, node, f"{key}: a path under the gateway user's home (~/...), not {p[:80]!r}")
    return p


def _text(limit):
    def check(path, node, key):
        v = _scalar(path, node, key)
        if not TEXT.fullmatch(v) or len(v) > limit:
            raise _err(path, node, f"{key}: one line of text, at most {limit} characters")
        return v
    return check


def template(fields, limit=200):
    """A check for a one-line template naming only {field}s from fields (no format specs, no attributes)."""
    def check(path, node, key):
        v = _text(limit)(path, node, key)
        try:
            parts = list(Formatter().parse(v))
        except ValueError:
            raise _err(path, node, f"{key}: unbalanced {{ or }} (write {{{{ or }}}} for a literal one)") from None
        for _, field, spec, conv in parts:
            if field is not None and (field not in fields or spec or conv):
                raise _err(path, node, f"{key}: {{{field}}} isn't a field it takes "
                                       f"(it takes {', '.join('{' + f + '}' for f in sorted(fields))})")
        return v
    return check


def ipv4_list(path, node, key):
    """A list of IPv4 addresses (or one address)."""
    items = node.value if isinstance(node, yaml.SequenceNode) else [node]
    out = []
    for n in items:
        v = _scalar(path, n, key)
        try:
            out.append(str(ipaddress.IPv4Address(v)))
        except ValueError:
            raise _err(path, n, f"{key}: {v[:40]!r} isn't an IPv4 address") from None
    return tuple(out)


def _timezone(path, node, key):
    v = _scalar(path, node, key)
    m = ZONE_OFFSET.fullmatch(v)
    if m:
        off = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
        return v, timezone(-off if m.group(1) == "-" else off)
    if v == "UTC":
        return v, timezone.utc
    if ZONE_NAME.fullmatch(v) and ".." not in v:
        try:
            return v, ZoneInfo(v)
        except Exception:   # ZoneInfoNotFoundError, or a file under /usr/share/zoneinfo that isn't a zone
            pass
    raise _err(path, node, f"{key}: an IANA time zone (Europe/Berlin) or an offset (+01:00), not {v[:40]!r}")


def _url(path, node, key):
    v = _scalar(path, node, key)
    if not URL.fullmatch(v):
        raise _err(path, node, f"{key}: https:// and a host name or address, with an optional :port and nothing "
                               f"after it (https://unifi.home.arpa, https://192.0.2.1, https://proxmox.home.arpa:8006)")
    return v


# --- the file --------------------------------------------------------------------------------------------------------

def read(path, owner):
    """The file's text, checked: a regular file of at most MAX_BYTES, owned by root or owner, not writable by group
    or other. ConfigError otherwise."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise ConfigError(f"{path}: can't be opened ({type(e).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"{path}: not a regular file")
        if st.st_uid not in (0, owner):
            raise ConfigError(f"{path}: owned by uid {st.st_uid}, not root")
        if st.st_mode & 0o022:
            raise ConfigError(f"{path}: writable by group or other (mode {st.st_mode & 0o777:o}; chmod 644)")
        data = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise ConfigError(f"{path}: over {MAX_BYTES // 1024} KiB")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: not UTF-8 text") from None


def parse(text, path, plugin_keys=None, later=False):
    """A Config from labgate.yaml's text. plugin_keys: {plugin: {key: (check, default)}}, the keys each loaded plugin
    takes under plugins.<plugin>; check is one of this module's checks (or any f(path, node, key) -> value). later:
    a plugins.<name> section plugin_keys doesn't name is kept for Config.add_plugins, which checks it once the
    plugins are loaded (lib/plugins/ loads after the core's settings), not an error yet."""
    plugin_keys = plugin_keys or {}
    cfg = Config(path)
    for name, keys in plugin_keys.items():
        cfg.plugins[name] = {k: default for k, (_, default) in keys.items()}
    try:
        depth = 0
        for tok in yaml.scan(text, Loader=yaml.BaseLoader):
            if isinstance(tok, (yaml.BlockMappingStartToken, yaml.BlockSequenceStartToken, yaml.FlowMappingStartToken,
                                yaml.FlowSequenceStartToken)):
                depth += 1
                if depth > MAX_DEPTH:
                    raise ConfigError(f"{path}:{tok.start_mark.line + 1}: nested more than {MAX_DEPTH} deep")
            elif isinstance(tok, (yaml.BlockEndToken, yaml.FlowMappingEndToken, yaml.FlowSequenceEndToken)):
                depth -= 1
            if isinstance(tok, (yaml.AnchorToken, yaml.AliasToken, yaml.TagToken)):
                kind = {yaml.AnchorToken: "an anchor (&)", yaml.AliasToken: "an alias (*)",
                        yaml.TagToken: "a tag (!)"}[type(tok)]
                raise ConfigError(f"{path}:{tok.start_mark.line + 1}: {kind}: not allowed here")
        root = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.MarkedYAMLError as e:
        mark = e.problem_mark or e.context_mark
        line = f":{mark.line + 1}" if mark else ""
        raise ConfigError(f"{path}{line}: not valid YAML ({e.problem or e.context})") from None
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: not valid YAML ({str(e).splitlines()[0][:120]})") from None
    if root is None:   # empty, or comments only: every default
        return cfg
    top = _mapping(path, root, "the file")
    _check_keys(path, top, {"gateway", "notify", "secret_sources", "targets", "plugins"}, "")
    if "gateway" in top:
        _gateway(cfg, path, top["gateway"][1])
    if "notify" in top:
        _notify(cfg, path, top["notify"][1])
    if "secret_sources" in top:
        _secret_sources(cfg, path, top["secret_sources"][1])
    if "targets" in top:
        _targets(cfg, path, top["targets"][1])
    tokens = {s.token: s.name for s in cfg.secret_sources.values() if s.token}
    for t in cfg.targets.values():   # in either order in the file: a source's token is never a device key
        for slot in t.slots():
            if t.key(slot) in tokens:
                raise ConfigError(f"{path}:{t.line}: targets.{t.name}: its {slot} would be secrets.env's "
                                  f"{t.key(slot)}, secret_sources.{tokens[t.key(slot)]}'s token (another name, or a "
                                  "keys: line)")
    taken = {t.key(s) for t in cfg.targets.values() for s in t.slots()} | set(tokens)
    for t in cfg.targets.values():
        t.unset |= {s for s in t.implied() if t.key(s) in taken or _not_a_device_key(t.key(s))}
    if "plugins" in top:
        _plugins(cfg, path, top["plugins"][1], plugin_keys, later)
    return cfg


def load(path, owner, plugin_keys=None, later=False):
    """read() then parse(): the Config, or ConfigError."""
    return parse(read(path, owner), path, plugin_keys, later)


def defaults(path, plugin_keys=None):
    """Every default, for a caller that must keep going far enough to refuse (a file that didn't load)."""
    return parse("", path, plugin_keys)


def _gateway(cfg, path, node):
    g = _mapping(path, node, "gateway")
    _check_keys(path, g, {"name", "caller_role", "secrets_file", "state_dir", "timezone", "certs", "hints",
                          "refs_file", "run_dir", "units",
                          "max_download_mib", "max_listen_events", "max_listen_seconds", "max_listeners",
                          "max_response_mib", "max_upload_mib", "max_writes_per_window"}, "gateway")
    v = lambda k: g[k][1]
    if "name" in g:
        cfg.name = _matching(GATEWAY_NAME, "a lower-case name, 2 to 16 letters and digits")(path, v("name"),
                                                                                             "gateway.name")
    if "caller_role" in g:
        role = _matching(ROLE_NAME, "a lower-case role name")(path, v("caller_role"), "gateway.caller_role")
        if role == "admin":
            raise _err(path, v("caller_role"), "gateway.caller_role: admin is the admin key's role, not a caller's")
        cfg.caller_role = role
    if "secrets_file" in g:
        cfg.secrets_file = _own_path(path, v("secrets_file"), "gateway.secrets_file")
    if "state_dir" in g:
        cfg.state_dir = _own_path(path, v("state_dir"), "gateway.state_dir")
    s, d = cfg.secrets_file, cfg.state_dir
    if s == d or s.startswith(d + "/") or d.startswith(s + "/"):
        # The state dir's files are named by the gateway (seq, secrets.lock, the Slack spool...): the secrets file
        # can't be one of them, and state is what's safe to clear or copy
        raise _err(path, v("secrets_file") if "secrets_file" in g else v("state_dir"),
                   "gateway.secrets_file and gateway.state_dir overlap: keep the secrets file out of the state dir")
    if "timezone" in g:
        cfg.tz_name, cfg.tz = _timezone(path, v("timezone"), "gateway.timezone")
    if "certs" in g:
        c = _mapping(path, v("certs"), "gateway.certs")
        _check_keys(path, c, {"check_hour", "min_days"}, "gateway.certs")
        if "check_hour" in c:
            cfg.check_hour = _int_range(0, 23)(path, c["check_hour"][1], "gateway.certs.check_hour")
        if "min_days" in c:
            cfg.min_days = _int_range(1, 90)(path, c["min_days"][1], "gateway.certs.min_days")
    if "hints" in g:
        h = _mapping(path, v("hints"), "gateway.hints")
        _check_keys(path, h, set(HINT_FIELDS), "gateway.hints")
        for k, (_, n) in h.items():
            cfg.hints[k] = template(HINT_FIELDS[k])(path, n, f"gateway.hints.{k}")
    if "refs_file" in g:   # its name only: it stays beside labgate.yaml, in root's directory
        cfg.refs_file = _matching(REFS_NAME, "a file name of a-z, 0-9 and - (secret-refs), not one of labgate's own")(
            path, v("refs_file"), "gateway.refs_file")
    if "run_dir" in g:   # the boot fetch's copy goes in it: tmpfs, so never on a disk or in a backup
        d = _file_path(path, v("run_dir"), "gateway.run_dir", home=False)
        if os.path.normpath(d) != d or not d.startswith("/run/"):
            raise _err(path, v("run_dir"), f"gateway.run_dir: a directory under /run (/run/labgate), not {d[:80]!r}")
        cfg.run_dir = d
    if "units" in g:   # the names of the units you wrote for the boot fetch and the actions timer
        u = _mapping(path, v("units"), "gateway.units")
        _check_keys(path, u, set(DEFAULTS["units"]), "gateway.units")
        for k, (_, n) in u.items():
            cfg.units[k] = _matching(UNIT_NAME, "a systemd service's name, ending in .service")(
                path, n, f"gateway.units.{k}")
    if "max_writes_per_window" in g:   # a caller's writes per 5-minute window, 0 none
        cfg.max_writes_per_window = _int_range(0, 999)(path, v("max_writes_per_window"),
                                                        "gateway.max_writes_per_window")
    if "max_response_mib" in g:   # http.rest stops reading a device's answer past this
        cfg.max_response_mib = _int_range(1, 999)(path, v("max_response_mib"), "gateway.max_response_mib")
    if "max_download_mib" in g:   # http.download stops passing on a file past this, 0 no limit
        cfg.max_download_mib = _int_range(0, 99999)(path, v("max_download_mib"), "gateway.max_download_mib")
    if "max_upload_mib" in g:   # a call sending more than this is refused (cli), 0 no limit
        cfg.max_upload_mib = _int_range(0, 99999)(path, v("max_upload_mib"), "gateway.max_upload_mib")
    if "max_listeners" in g:   # labgate.listen: how many may listen to events at once, 0 none
        cfg.max_listeners = _int_range(0, 20)(path, v("max_listeners"), "gateway.max_listeners")
    if "max_listen_seconds" in g:
        cfg.max_listen_seconds = _int_range(1, 3600)(path, v("max_listen_seconds"), "gateway.max_listen_seconds")
    if "max_listen_events" in g:
        cfg.max_listen_events = _int_range(1, 10000)(path, v("max_listen_events"), "gateway.max_listen_events")


def _notify(cfg, path, node):
    if isinstance(node, yaml.ScalarNode):
        if node.value != "none":
            raise _err(path, node, "notify: none, or a slack: mapping")
        return
    n = _mapping(path, node, "notify")
    _check_keys(path, n, {"slack"}, "notify")
    if not n:
        raise _err(path, node, "notify: none, or a slack: mapping")
    s = _mapping(path, n["slack"][1], "notify.slack")
    _check_keys(path, s, {"webhook_file", "routine_webhook_file", "alerts_label", "routine_label", "webhook_source"},
                "notify.slack")
    if "webhook_file" not in s:
        raise _err(path, n["slack"][0], "notify.slack: webhook_file is required (the file holding the webhook URL)")
    slack = {"webhook_file": None, "routine_webhook_file": None}
    for k in ("webhook_file", "routine_webhook_file"):
        if k in s:
            slack[k] = _file_path(path, s[k][1], f"notify.slack.{k}", home=False)
    for k, limit in (("alerts_label", 40), ("routine_label", 40), ("webhook_source", 120)):
        if k in s:
            setattr(cfg, k, _text(limit)(path, s[k][1], f"notify.slack.{k}"))
    cfg.notify = {"slack": slack}
    cfg.notifier = "slack"


def _secret_sources(cfg, path, node):
    """secret_sources: {name: {command, token, token_env, env, timeout}}. Strict, as every key here: the command runs
    with a token, so it must be exactly what the file says (labgate.secrets.source_run)."""
    for name, (knode, vnode) in _mapping(path, node, "secret_sources").items():
        if not SOURCE_NAME.fullmatch(name):
            raise _err(path, knode, f"secret_sources.{name[:40]}: a source's name is lower-case letters, digits and "
                                    "-, at most 32, starting with a letter or digit (1password, vault)")
        where = f"secret_sources.{name}"
        s = SecretSource(name, knode.start_mark.line + 1)
        e = _mapping(path, vnode, where)
        _check_keys(path, e, {"command", "token", "token_env", "env", "env_prefix", "env_allow", "timeout",
                              "ref_spaces", "ref_pattern", "wait_for"}, where)
        if "command" not in e:
            raise _err(path, knode, f"{where}: command is required")
        cnode = e["command"][1]
        if not isinstance(cnode, yaml.SequenceNode) or not 2 <= len(cnode.value) <= 32:
            raise _err(path, cnode, f"{where}.command: a list: the program's absolute path, then its arguments, one "
                                    f"of them exactly {REF_SLOT} (2 to 32 items)")
        argv = []
        for i, n in enumerate(cnode.value):
            if i == 0:
                v = _file_path(path, n, f"{where}.command's program", home=False)
                if os.path.normpath(v) != v or v.startswith("//"):   # //, a trailing /, . or ..: its real path is
                    raise _err(path, n, f"{where}.command's program: a plain absolute path (no //, trailing /, . "
                                        f"or .. part), not {v[:80]!r}")   # what's run, and it must match as written
            else:
                v = _text(200)(path, n, f"{where}.command")
            if REF_SLOT in v and (i == 0 or v != REF_SLOT):
                raise _err(path, n, f"{where}.command: {REF_SLOT} must be a whole argument of its own, after the "
                                    f"program (not {v[:40]!r}): the reference is never joined to an option")
            argv.append(v)
        if argv.count(REF_SLOT) != 1:
            raise _err(path, cnode, f"{where}.command: {REF_SLOT} exactly once, as a whole argument "
                                    f"(found {argv.count(REF_SLOT)})")
        s.command = tuple(argv)
        if "token" in e:
            s.token = _matching(KEY_NAME, "a secrets.env key's name: A-Z, 0-9 and _, starting with a letter")(
                path, e["token"][1], f"{where}.token")
            # A secrets.env key's name, not a secret
            if (s.token == "HL_TARGETS"  # noqa: S105
                    or "SLACK" in s.token or s.token.endswith(("_URL", "_TLS_INSECURE"))):
                raise _err(path, e["token"][1], f"{where}.token: {s.token} isn't a key a token can be")
            s.token_env = s.token
        if "token_env" in e:
            if not s.token:
                raise _err(path, e["token_env"][1], f"{where}.token_env: only with a token: line")
            s.token_env = _matching(ENV_NAME, "an environment variable's name: A-Z, 0-9 and _")(
                path, e["token_env"][1], f"{where}.token_env")
        if s.token_env and (s.token_env in ENV_FIXED or s.token_env.startswith(ENV_NEVER)):
            raise _err(path, e.get("token_env", e["token"])[1], f"{where}.token_env: {s.token_env} is set by "
                                                                "labgate or loads code: another name")
        if "env_prefix" in e:
            s.env_prefix = _matching(ENV_PREFIX, "an environment variable prefix: A-Z and 0-9, at least 2, then _ "
                                                 "(OP_, BAO_)")(path, e["env_prefix"][1], f"{where}.env_prefix")
            if s.env_prefix.startswith(STEERING):
                raise _err(path, e["env_prefix"][1], f"{where}.env_prefix: {s.env_prefix} starts like variables "
                                                     "that steer libraries or runtimes (proxies, TLS, locale...): "
                                                     "list the names you need in env_allow instead")
        if "env_allow" in e:
            anode = e["env_allow"][1]
            if not isinstance(anode, yaml.SequenceNode):
                raise _err(path, anode, f"{where}.env_allow: a list of environment variable names")
            allow = []
            for n in anode.value:
                k = _matching(ENV_NAME, "an environment variable's name: A-Z, 0-9 and _")(path, n, f"{where}.env_allow")
                if k in ENV_FIXED or k.startswith(ENV_NEVER):
                    raise _err(path, n, f"{where}.env_allow: {k} is set by labgate or loads code: never settable")
                allow.append(k)
            s.env_allow = tuple(allow)
        if "env" in e:
            for k, (ek, ev) in _mapping(path, e["env"][1], f"{where}.env").items():
                if not ENV_NAME.fullmatch(k):
                    raise _err(path, ek, f"{where}.env.{k[:40]}: an environment variable's name: A-Z, 0-9 and _")
                if k in ENV_FIXED or k.startswith(ENV_NEVER):
                    raise _err(path, ek, f"{where}.env.{k}: set by labgate or loads code: not settable here")
                if k == s.token_env:
                    raise _err(path, ek, f"{where}.env.{k}: the token's variable: it comes from secrets.env "
                                         f"({s.token}), never from labgate.yaml")
                if not (k in ENV_CORE or (s.env_prefix and k.startswith(s.env_prefix)) or k in s.env_allow):
                    raise _err(path, ek, f"{where}.env.{k}: not allowed: a name the source's env_prefix starts, or "
                                         f"one its env_allow lists (or {', '.join(sorted(ENV_CORE))})")
                s.env[k] = _text(200)(path, ev, f"{where}.env.{k}")
        if "timeout" in e:
            s.timeout = _int_range(1, 120)(path, e["timeout"][1], f"{where}.timeout")
        if "ref_spaces" in e:
            v = _scalar(path, e["ref_spaces"][1], f"{where}.ref_spaces")
            if v not in ("true", "false"):
                raise _err(path, e["ref_spaces"][1], f"{where}.ref_spaces: true or false")
            s.ref_spaces = v == "true"
        if "ref_pattern" in e:
            v = _text(200)(path, e["ref_pattern"][1], f"{where}.ref_pattern")
            try:
                s.ref_pattern = re.compile(v)
            except (re.error, OverflowError) as x:   # OverflowError: a repeat count past re's limit (a{4294967296})
                raise _err(path, e["ref_pattern"][1], f"{where}.ref_pattern: not a regular expression ({x})") from None
        if "wait_for" in e:
            s.wait_for = _matching(WAIT_HOST, "a host name (vault.example.com), no scheme or port")(
                path, e["wait_for"][1], f"{where}.wait_for")
        cfg.secret_sources[name] = s


def _targets(cfg, path, node):
    for name, (knode, vnode) in _mapping(path, node, "targets").items():
        if not TARGET_NAME.fullmatch(name):
            raise _err(path, knode, f"targets.{name[:40]}: a target's name is lower-case letters, digits and -, "
                                    "starting with a letter (unifi-network, home-assistant)")
        t = Target(name, knode.start_mark.line + 1)
        where = f"targets.{name}"
        e = _mapping(path, vnode, where) if not (isinstance(vnode, yaml.ScalarNode) and vnode.value == "") else {}
        if "type" in e:
            t.type = _scalar(path, e["type"][1], f"{where}.type")
            if t.type not in TYPES:
                raise _err(path, e["type"][1], f"{where}.type: {t.type[:40]!r} isn't a target type "
                                               f"(known: {', '.join(TYPES)})")
        elif name not in TYPES:
            raise _err(path, knode, f"{where}: no type: line, and {name!r} isn't a type's name "
                                    f"(known: {', '.join(TYPES)})")
        kind = TYPES[t.type]
        _check_keys(path, e, {"type", "url", "writes", "downloads", "keys"} | kind["keys"], where)
        if "url" in e:
            u = e["url"][1]
            if isinstance(u, yaml.SequenceNode):
                if not kind["url_list"]:
                    raise _err(path, u, f"{where}.url: one URL for a {t.type} target")
                if not u.value:
                    raise _err(path, u, f"{where}.url: an empty list")
                t.url = [_url(path, n, f"{where}.url") for n in u.value]
            else:
                t.url = _url(path, u, f"{where}.url")
        if "site" in e:
            t.site = _matching(SITE, "the UniFi site's name: letters, digits, _ and -")(path, e["site"][1],
                                                                                         f"{where}.site")
        elif "site" in kind["keys"]:
            t.site = "default"
        if "cert_sha256" in e:
            t.cert_sha256 = _matching(CERT_SHA256, "the certificate's SHA-256: 64 hex digits, bare or in pairs "
                                      "with colons (openssl x509 -noout -fingerprint -sha256, the part after =)")(
                path, e["cert_sha256"][1], f"{where}.cert_sha256").replace(":", "").lower()
        if "keys" in e:
            for slot, (sk, sv) in _mapping(path, e["keys"][1], f"{where}.keys").items():
                if slot not in kind["slots"] and slot not in kind.get("optional", ()):
                    raise _err(path, sk, f"{where}.keys.{slot[:40]}: a {t.type} target's key slots are "
                                         f"{', '.join([*kind['slots'], *kind.get('optional', ())])}")
                t.keys[slot] = _matching(KEY_NAME, "a secrets.env key's name: A-Z, 0-9 and _, starting with a letter")(
                    path, sv, f"{where}.keys.{slot}")
        if "writes" in e:
            t.writes = _writes(path, e["writes"][1], f"{where}.writes", kind.get("ws", False))
        if "downloads" in e:
            t.downloads = _downloads(path, e["downloads"][1], f"{where}.downloads")
        for slot in t.slots():
            k = t.key(slot)
            if _not_a_device_key(k):
                raise _err(path, knode, f"{where}: its {slot} would be secrets.env's {k}, which isn't a device key "
                                        "(another name, or a keys: line)")
            other = next((o.name for o in cfg.targets.values() for s in o.slots() if o.key(s) == k), None)
            if other:
                raise _err(path, knode, f"{where}: its {slot} would be {k}, targets.{other}'s already (each target "
                                        "its own key)")
            if [t.key(s) for s in t.slots()].count(k) > 1:
                raise _err(path, knode, f"{where}: two of its key slots would be {k} (each slot its own key)")
        cfg.targets[name] = t


def _not_a_device_key(k):
    """Whether a secrets.env key's name is one that no target's slot may have (RESERVED_KEYS' comment)."""
    return k in RESERVED_KEYS or "SLACK" in k or k.endswith(("_URL", "_TLS_INSECURE"))


def _plain(path, node, key):
    """A YAML node as plain values (str, list, dict), for labgate.writes' rule parser."""
    if isinstance(node, yaml.SequenceNode):
        return [_plain(path, n, key) for n in node.value]
    if isinstance(node, yaml.MappingNode):
        return {k: _plain(path, v, f"{key}.{k}") for k, (_, v) in _mapping(path, node, key).items()}
    return _scalar(path, node, key)


def _writes(path, node, where, ws):
    """targets.<name>.writes: "open", or a writes.Spec (presets, rules and, ws: a target with a WebSocket method, ws
    rules); no line at all is None (read-only). Each rule is checked here (labgate.writes.rule); the presets and roles
    when the target's module resolves it."""
    if isinstance(node, yaml.ScalarNode):
        if node.value == "open":
            return "open"
        raise _err(path, node, f"{where}: open, a list of presets, or presets:/rules:"
                               + ("/ws:" if ws else "") + " lines (no writes: line is read-only)")
    if isinstance(node, yaml.SequenceNode):
        entries = {"presets": (None, node)}
    else:
        entries = _mapping(path, node, where)
        _check_keys(path, entries, {"presets", "rules"} | ({"ws"} if ws else set()), where)
    spec = writes.Spec(line=node.start_mark.line + 1)
    for key, (_, n) in entries.items():
        items = n.value if isinstance(n, yaml.SequenceNode) else None
        if items is None:
            raise _err(path, n, f"{where}.{key}: a list (- lines, or [a, b])")
        for item in items:
            line = item.start_mark.line + 1
            try:
                if key == "presets":
                    name = _matching(writes.PRESET, "a preset's name: lower-case letters, digits, - and _")(
                        path, item, f"{where}.presets")
                    spec.presets.append((name, line))
                elif key == "rules":
                    spec.rules.append(writes.rule(_plain(path, item, f"{where}.rules"), line, f"{where}.rules"))
                else:
                    spec.ws.append(writes.ws_rule(_plain(path, item, f"{where}.ws"), line, f"{where}.ws"))
            except writes.RuleError as e:
                raise ConfigError(f"{path}:{e.line or line}: {e}") from None
    return spec


def _downloads(path, node, where):
    """targets.<name>.downloads: "open", "none" (off), or a writes.Spec of DownloadRules (rules:); no line at all is
    None (open too). A line that's empty or anything else is an error, never taken for open. The roles are checked when
    the target is made, as writes:'s are."""
    if isinstance(node, yaml.ScalarNode) and node.value in ("open", "none"):
        return node.value
    if not isinstance(node, yaml.MappingNode):
        raise _err(path, node, f"{where}: open, none (no files), or rules: lines (no downloads: line is open)")
    entries = _mapping(path, node, where)
    _check_keys(path, entries, {"rules"}, where)
    spec = writes.Spec(line=node.start_mark.line + 1)
    for _, n in entries.values():
        if not isinstance(n, yaml.SequenceNode):
            raise _err(path, n, f"{where}.rules: a list (- lines, or [a, b])")
        for item in n.value:
            line = item.start_mark.line + 1
            try:
                spec.rules.append(writes.download_rule(_plain(path, item, f"{where}.rules"), line, f"{where}.rules"))
            except writes.RuleError as e:
                raise ConfigError(f"{path}:{e.line or line}: {e}") from None
    return spec


def _plugins(cfg, path, node, plugin_keys, later=False):
    for name, (knode, vnode) in _mapping(path, node, "plugins").items():
        if later and name not in plugin_keys:
            cfg._later[name] = (knode, vnode)
            continue
        _plugin(cfg, path, name, knode, vnode, plugin_keys)


def _plugin(cfg, path, name, knode, vnode, plugin_keys):
    if name not in plugin_keys:
        raise _err(path, knode, f"plugins.{name[:40]}: no plugin by that name takes settings "
                                f"(known: {', '.join(sorted(plugin_keys)) or 'none'})")
    e = _mapping(path, vnode, f"plugins.{name}")
    _check_keys(path, e, set(plugin_keys[name]), f"plugins.{name}")
    for k, (_, n) in e.items():
        cfg.plugins[name][k] = plugin_keys[name][k][0](path, n, f"plugins.{name}.{k}")
