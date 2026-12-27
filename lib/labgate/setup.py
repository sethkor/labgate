"""labgate.setup: the gateway's own admin commands, `init` and `allow suggest`.

- `labgate-api init [--add] [--out <path>]`: asks for the gateway's name, its caller role, the notifier and each
  target (name, type, URL, writes: absent or open), checks the answers load as labgate.yaml would, and writes the file
  read-only (0444). With one there already it asks the same with its settings as the defaults, then for new targets,
  and changes only the lines whose answers changed (labgate.edit), once it has shown them and been told yes; the old
  file stays beside it. --add: only the new targets.
- `labgate-api allow suggest <target> --since <when> [--uid <n>] [--journal-file <path>]`: reads the audit journal
  (journalctl -t <the gateway's name>, the identifier labgate.policy's audit lines carry, _UID labgate-api's user) and prints
  a writes: block for the device writes it saw sent to that target: a preset where one covers a write whose body the
  journal hasn't, else a rule that allows exactly that write, one exact path each; loaded back and
  checked against each of them before it's printed.

Both are for an admin on the gateway itself: from any SSH key (labgate-ssh sets HL_RESTRICTED and LABGATE_RESTRICTED,
admin's key too: gateway.restricted()) labgate.cli refuses them first (setup-not-local), so neither reads a key, a
journal or a terminal for a client. Every import at the top (install.sh swaps lib/ under running calls).
"""
import contextlib, difflib, json, os, pwd, re, signal, stat, subprocess, sys, time

from labgate import config, edit, gateway, policy, secrets, targets, writes
from labgate.targets import typemap

USAGE = ("usage: {prog} init [--add] [--out <path>]\n"
         "       {prog} allow suggest <target> --since <when> [--uid <n>] [--journal-file <path>]")
TRIES = 3   # a bad answer is asked again this many times, then init stops (nothing written)
SINCE = re.compile(r"[A-Za-z0-9 :.+-]{1,40}")   # what journalctl --since takes: 2026-11-01, "2 days ago", yesterday
FIELD = re.compile(r"([a-z]+)=(\S*)")
WRITES_CHOICES = ("absent", "open")


def usage():
    print(USAGE.format(prog=gateway.PROG), file=sys.stderr)
    return 2


# --- init ------------------------------------------------------------------------------------------------------------

class Stop(Exception):
    """An answer refused TRIES times, the input ended, or the file changed meanwhile: init writes nothing."""


def _ask(ask, prompt, check, default=None):
    """One answer: check(text) returns the value or raises ValueError (its text is said, the question asked again)."""
    for _ in range(TRIES):
        try:
            text = ask(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
        except EOFError:
            raise Stop("the input ended") from None
        except KeyboardInterrupt:
            raise Stop("interrupted") from None
        if not text and default is not None:
            text = default
        try:
            return check(text)
        except ValueError as e:
            print(f"  {e}", file=sys.stderr)
    raise Stop(f"no usable answer to {prompt!r} in {TRIES} tries")


def _matching(pattern, what):
    def check(text):
        if not pattern.fullmatch(text):
            raise ValueError(what)
        return text
    return check


def _choice(options):
    def check(text):
        if text not in options:
            raise ValueError(f"one of: {', '.join(options)}")
        return text
    return check


def _optional(check):
    """check, but an empty answer is taken as it is: the setting stays unset."""
    return lambda text: text and check(text)


def _yes_no(text):
    if text.lower() not in ("y", "yes", "n", "no"):
        raise ValueError("yes or no")
    return text.lower().startswith("y")


def _role(text):
    if not config.ROLE_NAME.fullmatch(text):
        raise ValueError("lower-case letters, digits, _ and -, a letter first")
    if text == "admin" or text != gateway.CALLER_ROLE and text in targets._known_roles()[0]:
        raise ValueError(f"{text} is another role's name")
    return text


def _path(text):
    if not text.startswith("/") or not text.isprintable() or len(text) > 200 or "/../" in text + "/":
        raise ValueError("a file's path, starting with / (no .. in it)")
    return text


def _urls(url_list):
    def check(text):
        urls = [u.strip() for u in text.split(",")] if url_list else [text]
        bad = [u for u in urls if not config.url_ok(u)]
        if not urls or bad:
            raise ValueError("https:// and a host name or address, with an optional :port and nothing after it"
                             + (" (several: comma-separated, in order)" if url_list else ""))
        return urls if url_list else urls[0]
    return check


def _q(v):
    """A YAML scalar: JSON's double-quoted string is YAML's too (and BaseLoader reads every scalar as a string)."""
    return json.dumps(v, ensure_ascii=False)


def _settings(t):
    """A target's settings as labgate.yaml has them, from init's answers for it."""
    out = {k: t[k] for k in ("type", "url", "site", "cert_sha256") if t.get(k)}
    return {**out, "writes": "open"} if t["writes"] == "open" else out


def render(answers):
    """labgate.yaml's text from init's answers ({name, caller_role, notify, webhook_file, targets: [{name, type, url,
    site, cert_sha256, writes}]}). Also the guided installer's (packaging/proxmox/labgate-install.sh)."""
    lines = [f"# labgate.yaml, written by `{gateway.PROG} init`. Read-only (0444): to change it, run that",
             "# again as root, or edit a copy and put it in place as root. Keys never go here: they stay in",
             "# secrets.env or a secret source.",
             "", "gateway:", f"  name: {_q(answers['name'])}", f"  caller_role: {_q(answers['caller_role'])}", ""]
    if answers["notify"] == "slack":
        lines += ["notify:", "  slack:", f"    webhook_file: {_q(answers['webhook_file'])}", ""]
    else:
        lines += [f"notify: none   {edit.UNNOTIFIED_NOTE}", ""]
    if answers["targets"]:
        lines.append("targets:")
        for t in answers["targets"]:
            lines += edit.target_lines(t["name"], _settings(t))
    else:
        lines.append(edit.NO_TARGETS_NOTE)
    return "\n".join(lines) + "\n"


def validate(text, path):
    """Raise config.ConfigError unless text loads as labgate.yaml does (gateway's extra checks included)."""
    cfg = config.parse(text, path, gateway.PLUGIN_KEYS, later=True)
    plugin_names = gateway._plugin_names()
    for t in cfg.targets.values():
        why = gateway.target_problem(t, plugin_names, policy.PLUGINS.secret_keys if policy.PLUGINS else ())
        if why:
            raise config.ConfigError(f"{path}:{t.line}: {why}")
    return cfg


@contextlib.contextmanager
def _gateway_home():
    """~ is the gateway user's home, as it is for every call, while root loads a file that may spell that path out."""
    old = os.environ.get("HOME")
    if os.geteuid() == 0:
        with contextlib.suppress(KeyError):   # no such user here: root's own
            os.environ["HOME"] = pwd.getpwnam(_gateway_uid()[0]).pw_dir
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = old


def _loads(text, path):
    """The Config of a file init changes, before or after: validate's checks, its size, the plugins' settings as
    labgate.cli checks them, and that each target's presets and roles exist, which a new caller_role can undo.
    config.ConfigError otherwise."""
    if len(text.encode()) > config.MAX_BYTES:
        raise config.ConfigError(f"{path}: over {config.MAX_BYTES // 1024} KiB")
    with _gateway_home():
        cfg = validate(text, path)
        if policy.PLUGINS:
            left_out = policy.PLUGINS.left_out
            cfg.add_plugins(policy.PLUGINS.config_keys, skip=set(left_out), skip_all="*" in left_out)
    known, blind = targets._known_roles()
    roles = None if blind else (known - {gateway.CALLER_ROLE}) | {cfg.caller_role}
    for t in cfg.targets.values():
        where = f"targets.{t.name}"
        try:
            writes.resolve(t.writes, _presets(t), roles, cfg.caller_role, f"{where}.writes",
                           ws="ws" in config.TYPES[t.type])
            writes.resolve_downloads(t.downloads, roles, cfg.caller_role, f"{where}.downloads")
        except writes.RuleError as e:
            raise config.ConfigError(f"{path}:{e.line or t.line}: {e}") from None
    return cfg


def _sync_dir(path):
    """path's new name on disk too; the file is there either way, so a failure is only a warning (its text, or None)."""
    try:
        dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as e:
        return f"its directory wasn't synced ({type(e).__name__}): run sync before relying on it"
    return None


def _write_new(path, text):
    """text into a new file at path, 0444; never over one that's there (a temporary file, then a hard link: the link
    fails if path exists, where a rename would replace it)."""
    tmp = f"{path}.init-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
    try:
        with os.fdopen(fd, "wb") as f:   # UTF-8, whatever the terminal's locale
            f.write(text.encode())
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o444)   # whatever the umask
        os.link(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return _sync_dir(path)


@contextlib.contextmanager
def _uninterrupted():
    """Ctrl-C ignored while the file is written and that is said, so one that stops init always comes before it."""
    old = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, old)


def _replace(path, before, after):
    """after in place of path's text (before), in one step, with the owner and mode it has: (where the old file is kept,
    beside it, _sync_dir's warning). Stop if the file isn't before any more."""
    st = os.lstat(path)
    tmp, kept = f"{path}.init-{os.getpid()}", f"{path}.before-init-{time.strftime('%Y%m%d-%H%M%S')}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:   # bytes: its line ends stay as they are
            f.write(after.encode())
            f.flush()
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))
            os.fsync(f.fileno())
        try:
            os.link(path, kept, follow_symlinks=False)   # the old file itself, and never over one that's there
        except FileExistsError:
            raise Stop(f"{kept} is there already (another init this second?): run it again") from None
        try:
            if config.read(kept, st.st_uid) != before:
                raise Stop(f"{path} was changed meanwhile")
            os.replace(tmp, path)
        except BaseException:
            if os.path.samestat(os.lstat(path), os.lstat(kept)):   # not replaced; else it's the only old one
                os.unlink(kept)
            raise
    finally:
        with contextlib.suppress(OSError):   # gone, once it's in place
            os.unlink(tmp)
    return kept, _sync_dir(path)


def init(args, ask=None):
    """labgate-api init [--add] [--out <path>]: 0 when the file was written or needs no change, 1 when it wasn't written
    (refused, stopped, not wanted), 2 usage."""
    out, add, args = None, False, list(args)
    while args:
        if args[0] == "--out" and len(args) > 1 and out is None:
            out, args = args[1], args[2:]
        elif args[0] == "--add" and not add:
            add, args = True, args[1:]
        else:
            return usage()
    out = os.path.abspath(out or gateway.CONFIG_FILE)
    there = os.path.lexists(out)
    why = None
    if there and not stat.S_ISREG(os.lstat(out).st_mode):
        why = f"{out} is there already and isn't a regular file"
    elif add and not there:
        why = f"there's no {out} to add to: run init without --add"
    elif ask is None and not (sys.stdin.isatty() and sys.stdout.isatty()):
        why = "init asks its questions on a terminal (ssh -t, or the console)"
    elif not os.access(os.path.dirname(out), os.W_OK):   # before the questions, not after them
        why = f"can't write in {os.path.dirname(out)}: run init as root"
    if why:
        print(f"{gateway.PROG}: {why}", file=sys.stderr)
        return 1
    with contextlib.suppress(AttributeError):   # a comment this terminal can't show is escaped, not a traceback
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        return _change(out, ask or input, add) if there else _new(out, ask or input)
    except KeyboardInterrupt:
        why = "init stopped: interrupted"
    except Stop as e:
        why = f"init stopped: {e}"
    except edit.ByHandError as e:
        why = f"init can't change this line of {out}, so do it by hand: {e}"
    except config.ConfigError as e:
        why = f"init's answers don't load ({e})"
    except OSError as e:
        why = f"{out} not written ({type(e).__name__}: {e.strerror})"
    print(f"{gateway.PROG}: {why}; nothing written", file=sys.stderr)
    return 1


def _new(out, ask):
    """init with no file there: a new one from the answers."""
    answers = _questions(ask)
    text = render(answers)
    cfg = validate(text, out)
    with _uninterrupted():
        warning = _write_new(out, text)
        if warning:
            print(f"{gateway.PROG}: WARNING: {out} written, but {warning}", file=sys.stderr)
        print(f"{out} written (read-only, 0444): {len(answers['targets'])} target(s); `{gateway.PROG} check` tests "
              "them once their keys are in secrets.env")
        _say_next(cfg, [t["name"] for t in answers["targets"]], out)
    return 0


def _change(out, ask, add):
    """init with a file there: the lines whose answers changed, and new targets."""
    try:
        before = config.read(out, gateway.OWNER if out == gateway.CONFIG_FILE else os.getuid())
        cfg = _loads(before, out)
    except config.ConfigError as e:
        raise Stop(f"{out} doesn't load as it is, so correct that by hand first ({e})") from None
    print(f"{out} is there already: " + ("adding to it." if add else
                                         "Enter keeps each setting as it is. Nothing is written until you say so."))
    said, changes = [], []
    if not add:
        said, changes = _changes(ask, cfg)

    def with_targets(new):
        return edit.change(before, changes + [(("targets", t["name"]), _settings(t)) for t in new])
    _loads(with_targets([]), "the new file")   # before the new targets, which would be blamed for it
    new = _new_targets(ask, set(cfg.targets), lambda ts: _loads(with_targets(ts), "the new file"))
    after = with_targets(new)
    if after == before:
        print(f"nothing to change: {out} is as it was")
        return 0
    now = _loads(after, "the new file")
    print("what would change:")
    for line in said + [f"new device {t['name']}: {', '.join(now.targets[t['name']].urls)}, "
                        + ("any write" if t["writes"] == "open" else "read-only") for t in new]:
        print(f"  {line}")
    print("the lines in the file (- taken out, + put in):")
    for line in list(difflib.unified_diff(before.splitlines(), after.splitlines(), lineterm="", n=1))[2:]:
        print("  ..." if line.startswith("@@") else f"  {line}")
    if not _ask(ask, "write them (yes or no)", _yes_no, "no"):
        raise Stop("not wanted")
    with _uninterrupted():
        kept, warning = _replace(out, before, after)
        if warning:
            print(f"{gateway.PROG}: WARNING: {out} written, but {warning}", file=sys.stderr)
        print(f"{out} written; the old one is {kept}")
        if now.caller_role != cfg.caller_role:
            print(f"The agent's line in authorized_keys must now run `labgate-ssh {now.caller_role}`: with "
                  f"{cfg.caller_role} its calls are refused")
        if now.name != cfg.name:
            print(f"The log and messages now say {now.name}, and `{gateway.PROG} allow suggest` sees only calls made "
                  "from now on. SSH aliases you've set up keep their names")
        _say_next(now, [t["name"] for t in new], out, slack=now.notify != cfg.notify,
                  moved=[n for n, t in cfg.targets.items() if now.targets[n].urls != t.urls])
    return 0


def _say_next(cfg, names, out, slack=True, moved=()):
    """What's left to do: the Slack webhook's file (slack: it's new), then for new targets (names) and those with
    another URL (moved) their keys and check. Only new ones may be missing from a gateway's own lists."""
    hook = cfg.notify["slack"]["webhook_file"] if cfg.notify and slack else None
    if hook and not os.path.exists(hook):
        print(f"Slack: put the webhook's URL in {hook} first (docs/slack.md, step 3). Until then "
              "setkey is refused")
    if not names and not moved:
        return

    def keys(names):
        return [cfg.targets[n].key(slot) for n in names for slot in config.TYPES[cfg.targets[n].type]["slots"]]
    # an instance file's name (then there's an id) wins over labgate.yaml's, as in gateway._instance
    who = {"name": gateway.GW if gateway.GW_VMID != "-" else cfg.name or gateway.GW, "id": gateway.GW_VMID}
    print("Next:")
    if names and out == gateway.CONFIG_FILE:   # the lists only some gateways have (docs/devices.md, "Before you start")
        for path, what in ((gateway.TARGETS_FILE, names), (secrets.SETKEY_KEYS_FILE, keys(names))):
            if os.path.exists(path):
                print(f"  add {' '.join(what)} to {path}")
    print("  save each key that isn't saved yet, from the computer with your admin key (docs/admin-keys.md):")
    for k in keys([*names, *moved]):
        print(f"    {cfg.hint('admin_ssh', **who)} setkey {k}")
    print(f"  then test: {cfg.hint('client_ssh', **who)} check")
    print(f"  (no SSH alias by that name? Use yours, or {GATEWAY_USERS[0]}@<this gateway's address>)")
    if names and out == gateway.CONFIG_FILE:
        print(f"  (only if your secrets.env has a {gateway.TARGETS_KEY} line, which most don't: add {' '.join(names)} "
              "to it)")


# The questions both a new file and a changed one ask
def _ask_name(ask, default=None):
    return _ask(ask, "gateway name (lower-case letters and digits)",
                _matching(config.GATEWAY_NAME, "2 to 16 lower-case letters and digits, a letter first"), default)


def _ask_role(ask, default):
    return _ask(ask, "the agents' role (its writes go through writes:)", _role, default)


def _ask_notify(ask, default):
    return _ask(ask, "notifier (none or slack)", _choice(("none", "slack")), default)


def _ask_webhook(ask, default="/etc/labgate/slack-webhook"):
    return _ask(ask, "the file that holds the Slack webhook's URL (the file's path, not the URL)", _path, default)


def _ask_site(ask, name, default):
    return _ask(ask, f"{name}'s site", _matching(config.SITE, "letters, digits, _ and -"), default)


def _ask_cert(ask, name, typ, default=None):
    check = _matching(config.CERT_SHA256, "64 hex digits, or 32 colon-separated pairs")
    if typ == "frigate" and default:   # its pin is optional; Enter keeps the one it has, so a word takes it out
        return _ask(ask, f"{name}'s certificate SHA-256 (none: no pin, it's checked by name)",
                    lambda text: "none" if text.lower() == "none" else check(text), default)
    if typ == "frigate":
        return _ask(ask, f"{name}'s certificate SHA-256, only if Frigate made its own certificate (docs/devices.md, "
                         "\"Frigate\", says how to read it; empty: it's checked by name)", _optional(check), default or "")
    unset = "; empty: it stays unset, and every call is refused" if default == "" else ""
    return _ask(ask, f"{name}'s certificate SHA-256 (docs/devices.md, \"UniFi Access\", says how to read it{unset})",
                check if default is None else _optional(check), default)


def _ask_writes(ask, name, typ, default="absent", rules=None):
    """rules: what the target's writes: line has now (_described), which keep keeps."""
    doors = ", unlocking every door included: a rule for one door is safer, docs/devices.md" \
        if typ == "unifi-access" else ""
    keep = f"keep: your {rules}; " if rules else ""
    return _ask(ask, f"{name}'s writes ({keep}absent: read-only; open: any write{doors})",
                _choice((("keep",) if rules else ()) + WRITES_CHOICES), default)


def _described(spec):
    """A writes: line's contents, counted: "2 presets and 1 rule"."""
    counts = ((len(spec.presets), "preset"), (len(spec.rules) + len(spec.ws), "rule"))
    return " and ".join(f"{n} {what}{'' if n == 1 else 's'}" for n, what in counts if n) or "empty list"


def _changes(ask, cfg):
    """The settings whose answers aren't what cfg has: ([what each change is, in words], [(keys, value)] for
    labgate.edit)."""
    said, out = [], []

    def setting(keys, old, new, value=None):
        """value: new as the file has it, where that's not new itself."""
        if new != old:
            said.append(f"{'.'.join(keys)}: {old or 'not set'} -> {new}")
            out.append((keys, new if value is None else value))
    if gateway.GW_VMID == "-":
        name = cfg.name or gateway.GW   # unset: the name it goes by
        setting(("gateway", "name"), name, _ask_name(ask, name))
    else:   # labgate.yaml's isn't used
        print(f"this gateway's name is {gateway.GW}: {gateway.INSTANCE_FILE} sets it, so it isn't asked here")
    setting(("gateway", "caller_role"), cfg.caller_role, _ask_role(ask, cfg.caller_role))
    notify = _ask_notify(ask, cfg.notifier)
    if notify == "slack":
        if cfg.notify:
            old = cfg.notify["slack"]["webhook_file"]
            setting(("notify", "slack", "webhook_file"), old, _ask_webhook(ask, old))
        else:
            setting(("notify",), "none", "slack", {"slack": {"webhook_file": _ask_webhook(ask)}})
    elif cfg.notify:
        print("  this takes out everything under notify.slack")
        setting(("notify",), "slack", "none")
    if cfg.targets:
        print("your devices (a name or type isn't changed here: another name means other key names, so add it as new)")
    for n, t in cfg.targets.items():
        kind, at = config.TYPES[t.type], ("targets", n)
        urls = _ask(ask, f"{n}'s URL" + ("" if t.urls else " (empty: it stays off)"),
                    _optional(_urls(kind["url_list"])), ", ".join(t.urls))
        urls = urls if isinstance(urls, list) else [urls] if urls else []
        if urls != t.urls:
            setting((*at, "url"), ", ".join(t.urls), ", ".join(urls),
                    urls if len(urls) > 1 or isinstance(t.url, list) else urls[0])
        if "site" in kind["keys"]:
            setting((*at, "site"), t.site, _ask_site(ask, n, t.site))
        if "cert_sha256" in kind["keys"]:
            old = t.cert_sha256 or ""
            new = _ask_cert(ask, n, t.type, old).replace(":", "").lower()
            if new == "none":
                said.append(f"{'.'.join(at)}.cert_sha256: {old} -> no pin")
                out.append(((*at, "cert_sha256"), None))
            else:
                setting((*at, "cert_sha256"), old, new)
        rules = _described(t.writes) if t.writes not in (None, "open") else None
        now = "keep" if rules else t.writes or "absent"
        new = _ask_writes(ask, n, t.type, now, rules)
        if new != now:
            if rules:
                print(f"  this takes out {n}'s {rules}. Comments above them may stay: check they're still true")
            words = {"absent": "read-only", "open": "open (any write)", "keep": rules}
            said.append(f"{'.'.join(at)}.writes: {words[now]} -> {words[new]}")
            out.append(((*at, "writes"), "open" if new == "open" else None))
    return said, out


def _questions(ask):
    a = {"name": _ask_name(ask), "caller_role": _ask_role(ask, config.DEFAULTS["caller_role"]),
         "notify": _ask_notify(ask, "none")}
    if a["notify"] == "slack":
        a["webhook_file"] = _ask_webhook(ask)
    a["targets"] = _new_targets(ask, set(), lambda ts: validate(render({**a, "targets": ts}), "labgate.yaml"))
    return a


def _new_targets(ask, names, load):
    """New targets, asked for until there are no more: [{name, type, url, site, cert_sha256, writes}]. names: the ones
    taken. load(targets): raises config.ConfigError unless the file loads with them."""
    out, plugin_names, p = [], gateway._plugin_names(), policy.PLUGINS
    # what plugins answer to besides their names: a device there would leave the plugin out and take its calls
    plugins_words = {*p.targets, *p.commands, *p.claims, *(r.prefix for r in p.roles.values())} if p else set()

    def name(text):
        if not text:
            return text
        if not config.TARGET_NAME.fullmatch(text):
            raise ValueError("lower-case letters, digits and -, a letter first, 2 to 31")
        if text in names:
            raise ValueError(f"{text} is there already: to change it, run `{gateway.PROG} init` again without --add")
        why = gateway.name_problem(text, plugin_names)   # whatever its type; the rest once it has one
        if not why and text in plugins_words:
            why = f"{text} is a plugin's word"
        if why:
            raise ValueError(why)
        return text
    refused = 0
    while True:
        n = _ask(ask, "a new device's name, such as its type (just Enter: no more)", name, "")
        if not n:
            return out
        typ = _ask(ask, f"{n}'s type ({', '.join(config.TYPES)})", _choice(tuple(config.TYPES)),
                   n if n in config.TYPES else None)
        t = {"name": n, "type": typ, "url": _ask(ask, f"{n}'s URL", _urls(config.TYPES[typ]["url_list"]))}
        if "site" in config.TYPES[typ]["keys"]:
            t["site"] = _ask_site(ask, n, "default")
        if "cert_sha256" in config.TYPES[typ]["keys"]:   # unifi-access: without its pin every connection is refused
            t["cert_sha256"] = _ask_cert(ask, n, typ)
        t["writes"] = _ask_writes(ask, n, typ)
        try:   # the file so far, with this target, as the gateway would load it (key slots, clashes): else ask again
            load([*out, t])
        except config.ConfigError as e:
            refused += 1
            print(f"  {str(e).split(': ', 1)[-1]}; that target again", file=sys.stderr)
            if refused >= TRIES:
                raise Stop(f"no usable target in {TRIES} tries") from None
            continue
        refused = 0
        names.add(n)
        out.append(t)


# --- allow suggest ---------------------------------------------------------------------------------------------------

# The user labgate-api runs as on a gateway (install.sh's, the timer's User=; hl: an older install's): its lines' _UID
GATEWAY_USERS = ("labgate", "hl")
BODY_METHODS = ("POST", "PUT", "PATCH")   # may have sent a body, which the journal doesn't record


def parse_line(line):
    """An audit line's fields ({key: value}); {} for a line that isn't one (labgate.common.Audit's logfmt)."""
    if not line.startswith("event="):
        return {}
    return dict(FIELD.findall(line))


class Seen:
    """What the journal shows for one target: rest {(method, path, body as JSON or None): {"roles", "ok", "failed",
    "body"}}, ws {type: {"roles", "ok", "failed"}}, notes {what: why} (seen, no rule), admin (a count) and roles
    {role: count} (lines whose role this gateway hasn't: renamed, or forged)."""

    def __init__(self):
        self.rest, self.ws, self.notes, self.admin, self.roles = {}, {}, {}, 0, {}

    @staticmethod
    def _count(entry, role, status):
        entry["roles"].add(role)
        entry["ok" if int(status) < 400 else "failed"] += 1


def _logged_as(path):
    """Why no rule can be made of a logged path, or None: labgate.common.clean cut it (then "…"; older versions cut
    a path at 200 characters), policy.path_only replaced its query string ("?…") or a webhook id ("/webhook/…"), or it's
    longer than a rule's path may be."""
    whole = path.endswith(("?…", "/webhook/…")) or ("?" in path and path.endswith("_…"))
    if path.endswith("…") and (not whole or len(path) == 201):   # 200 and the …: an older version's cut
        return "a logged field was cut, so it isn't the one sent"
    if len(path.partition("?")[0]) > writes.PATH_MAX:
        return f"it's over {writes.PATH_MAX} characters, too long for a rule"
    if path.endswith("?…"):
        return "it had a query string (not logged): write the rule by hand, naming its parameters in query:"
    if "/webhook/…" in path:
        return "a webhook id (not logged: it works as a credential): write the rule by hand, with the id in its path"
    return None


def _logged_query(path):
    """(a logged path without its query string, the parameter names policy.logged_path left in it, sorted). It logs
    ?purge=…&force=…, whose = the audit line has as _. Anything else after a ? stays in the path, with no names
    (seen_writes makes no rule of it)."""
    base, _, query = path.partition("?")
    parts = query.split("&")
    if not all(p.endswith("_…") and writes.KEY.fullmatch(p[:-2]) for p in parts):
        return path, []
    return base, sorted({p[:-2] for p in parts})


def seen_writes(lines, t):
    """The device writes the journal shows sent to t (a config.Target), as a Seen. A sent call's last line is
    event=call with a numeric status (start lines say status=start, errors error:…; refusals are event=refused and
    were never sent). A read (policy.is_read on the logged words, or a command its module lists in COMMAND_READS)
    isn't a write. A command logged by its name (udm's BACKUP) is the call its module's COMMAND_WRITES says it sends,
    the one writes: sees; another name isn't a REST call. Admin isn't limited by writes:, and a role this gateway
    hasn't can't be in a rule, so their calls are left out (counted)."""
    mod = typemap.TYPE_MODULES[t.type]
    cmd_writes, cmd_reads = getattr(mod, "COMMAND_WRITES", {}), getattr(mod, "COMMAND_READS", set())
    roles = policy.ROLES - {"admin"}
    seen = Seen()
    for line in lines:
        f = parse_line(line.strip())
        if f.get("event") != "call" or f.get("target") != t.name or not re.fullmatch(
                r"[0-9]{3}", f.get("status", "")):
            continue
        method, path, role = f.get("method", ""), f.get("path", ""), f.get("role", "")
        if not method or not path:
            continue
        if method in cmd_reads:
            continue
        if len(method) > 200 or len(role) > 200:
            seen.notes[f"{method[:40]} {path[:80]}"] = "a logged field was cut at 200 characters"
            continue
        if method == "LISTEN" and not path.startswith("type:"):   # a UniFi feed: always a read
            continue
        if method in ("WS", "LISTEN"):   # a listen's message is a WebSocket one, to the ws: rules
            typ, event = path[5:] if path.startswith("type:") else path, ""
            if method == "LISTEN":   # type:<type>, and for a read its event type
                typ, _, event = typ.partition(":")
            if policy.is_read(t.name, method, "", {"type": typ, "event_type": event}):
                continue
            if role == "admin":
                seen.admin += 1
            elif role not in roles:
                seen.roles[role] = seen.roles.get(role, 0) + 1
            elif typ == "supervisor/api":   # a read with method get, which isn't logged
                seen.notes[f"WS {path}"] = "may be a read (its method isn't logged), so no rule"
            else:
                Seen._count(seen.ws.setdefault(typ, {"roles": set(), "ok": 0, "failed": 0}), role, f["status"])
            continue
        body = None
        if method in cmd_writes:
            method, path, body = cmd_writes[method](t)
        elif method not in writes.METHODS:
            seen.notes[f"{method} {path}"] = f"a command {gateway.PROG} logs by its name, not a REST call: no rule"
            continue
        elif policy.is_read(t.name, method, path):
            continue
        if role == "admin":
            seen.admin += 1
            continue
        if role not in roles:
            seen.roles[role] = seen.roles.get(role, 0) + 1
            continue
        why = _logged_as(path)
        if why:
            seen.notes[f"{method} {path[:120]}"] = why
            continue
        base, names = _logged_query(path)
        if names:   # as a request path again, in one order, so suggest() can check its rule with it
            path = policy.path_only(base, names)
        elif "?" in path:
            seen.notes[f"{method} {path[:120]}"] = "not a query string as this gateway logs one, so no rule"
            continue
        key = (method, path, None if body is None else json.dumps(body, sort_keys=True))
        e = seen.rest.setdefault(key, {"roles": set(), "ok": 0, "failed": 0, "body": body})
        Seen._count(e, role, f["status"])
    return seen


def _rule_text(spec):
    """One rule as a YAML list item's text."""
    if isinstance(spec, str):
        return _q(spec)
    parts = [f"method: {spec['method']}", f"path: {_q(spec['path'])}"]
    if "query" in spec:
        parts.append(_query_part(spec["query"]))
    if "body" in spec:
        parts.append(f"body: [{', '.join(spec['body'])}]")
    if spec.get("values"):
        parts.append("values: {" + ", ".join(f"{k}: {_q(v)}" for k, v in spec["values"].items()) + "}")
    if "roles" in spec:
        parts.append(f"roles: [{', '.join(spec['roles'])}]")
    return "{" + ", ".join(parts) + "}"


def _query_part(names):
    return f"query: [{', '.join(_q(n) for n in names)}]"   # quoted: YAML reads a bare on or no as true or false


def _roles_part(roles):
    return f", roles: [{', '.join(roles)}]" if roles != [gateway.CALLER_ROLE] else ""


def _presets(t):
    """The write presets of t's type ({name: {"rules", "note"}}), or {}."""
    return getattr(typemap.TYPE_MODULES[t.type], "PRESETS", {})


def _preset_for(presets, method, path):
    """The name of the first preset with a rule for this call, its body apart (the journal hasn't it), or None."""
    for name in sorted(presets):
        w = writes.resolve(writes.Spec(presets=[(name, None)]), presets, None, gateway.CALLER_ROLE)
        if w.refusal(method, path, writes.UNKNOWN_BODY, gateway.CALLER_ROLE) is None:
            return name
    return None


def suggest(t, seen, since, source):
    """(the writes: block's text, [(method, path, body, roles)]: each write a printed rule must allow). A rule is
    printed only where it allows exactly the call seen: a DELETE (no body), a command's call (its body exactly).
    The exception, said in the header: a query: rule takes any value for the logged names, and the call without them.
    A POST, PUT or PATCH may have sent a body the journal doesn't record, and a one-line rule allows only the call
    without one, so it gets the preset that covers it, if there is one (which allows more: the header says so, and has
    the rule to finish instead); the rest are printed commented out, needing body: keys, as is a ws write (only its type
    is logged); what can't be a rule at all is said in comments."""
    rules, checks, needs_body, notes = [], [], [], dict(seen.notes)
    presets, fits = _presets(t), {}   # fits: {a preset's name: the rules to finish instead of it}
    for (method, path, _), s in sorted(seen.rest.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] or "")):
        what, body = f"{method} {path}", s["body"]
        roles = sorted(s["roles"])
        base, _, query = path.partition("?")
        names = [p.split("=", 1)[0] for p in query.split("&") if p]
        segs = base.split("/")[1:]
        if not s["ok"]:
            notes[what] = "every one failed (status 400 or more), so no rule"
            continue
        if any(g in (".", "..") for g in segs):
            notes[what] = "not a rule (. or .. in the path)"
            continue
        if any("{" in g or "}" in g for g in segs):   # a literal {x} would be read as a {name}: any value
            notes[what] = "not a rule (a { or } in the path would be read as a {name}, which takes any value)"
            continue
        spec = {"method": method, "path": base}
        if names:
            spec["query"] = names
        if body is not None:   # a command's call (udm backup): exactly its body
            spec["body"] = sorted(body)
            spec["values"] = {k: re.escape(writes._value_text(v) or "") for k, v in sorted(body.items())}
        if roles != [gateway.CALLER_ROLE]:
            spec["roles"] = roles
        try:
            writes.rule(spec)
        except writes.RuleError as e:
            notes[what] = f"not a rule ({e})"
            continue
        rewritten = ("   # a _ may be a space, quote, = or \\ the audit log rewrote: check the path" if "_" in base
                     else "")
        if body is None and method in BODY_METHODS:
            todo = (f"- {{method: {method}, path: {_q(base)}, " + (_query_part(names) + ", " if names else "")
                    + f"body: [<key>, …]{_roles_part(roles)}}}" + rewritten)
            # a preset is for the caller role only
            name = _preset_for(presets, method, path) if roles == [gateway.CALLER_ROLE] else None
            if name:
                fits.setdefault(name, []).append(f"#       {todo}")
                checks.append((method, path, writes.UNKNOWN_BODY, roles))
            else:
                needs_body.append(f"#   {todo}")
            continue
        rules.append(f"    - {_rule_text(what if set(spec) == {'method', 'path'} else spec)}" + rewritten)
        checks.append((method, path, body, roles))
    head = [f"# {gateway.PROG} allow suggest {t.name} --since {since!r}: {len(rules)} rule(s) "
            + (f"and {len(fits)} preset(s) " if fits else "") + "for the device writes seen sent,",
            f"# read from {source}.",
            "# The journal isn't signed: a process running as that user could have written a line, so read each",
            "# rule before you use it. Paste under targets." + t.name + ": in place of its writes: line. Each rule",
            "# allows exactly the call seen (a DELETE without a body, a command's call with its body), with an exact",
            "# path (no {name}): widen one by hand only where you mean to."]
    if any("query: [" in r for r in rules + needs_body):
        head += ["# The exception is a rule with query:. The journal has only the parameters' names, so the rule takes",
                 "# any value for them, and the call without them."]
    if seen.admin:
        head.append(f"# {seen.admin} admin call(s) left out: admin isn't limited by writes:")
    for role, n in sorted(seen.roles.items()):
        head.append(f"# {n} call(s) as role {policy._clean(role)[:32]} left out: not a role this gateway has "
                    "(renamed, or not this gateway's line)")
    if fits:
        head += ["# Presets that cover writes seen. Each allows MORE than those: everything it says here. It takes only",
                 "# the JSON keys it lists, and the journal doesn't record what was sent, so a call may still be refused.",
                 "# To allow less, take the preset out and finish the rules under it (body: keys, and values: to narrow):"]
        for name, todo in sorted(fits.items()):
            head += [f"#   {name}: {presets[name]['note']}", *todo]
    if needs_body:
        head += ["# Writes seen that may send a body (POST, PUT, PATCH), not made rules: the journal doesn't record",
                 "# bodies, and a rule without body: allows only the call without one. Each needs its body: keys:",
                 "# (a call that sent a file has size= and no type= in its journal line: its rule needs files:)"]
        head += needs_body
    if seen.ws:
        head += ["# WebSocket writes seen, not made rules: a ws rule with only the type allows every message of it",
                 "# (any service, any entity), and the journal has only the type. Each needs values: to narrow it:"]
        for typ, s in sorted(seen.ws.items()):
            head.append(f"#   - {{type: {_q(typ)}, values: {{<key>: <pattern>}}{_roles_part(sorted(s['roles']))}}}"
                        + ("   # values: {event_type: …}, or it allows call_service's events, which can hold codes"
                           if typ == "subscribe_events" else "")
                        + ("" if s["ok"] else "   # every one failed"))
    if notes:
        head += ["# Seen, but no rule:"] + [f"#   {w}: {why}" for w, why in sorted(notes.items())]
    if not rules and not fits:
        head.append("# No write here can be a rule as it is: leaving writes: out keeps the target read-only")
        return "\n".join(head) + "\n", []
    block = ["writes:"] + ([f"  presets: [{', '.join(sorted(fits))}]"] if fits else [])
    return "\n".join(head + block + (["  rules:", *rules] if rules else [])) + "\n", checks


def load_back(text, t):
    """The resolved writes.Writes of a suggested block, loaded as labgate.yaml would load it under t's name."""
    body = "".join("    " + line + "\n" for line in text.splitlines() if line and not line.startswith("#"))
    doc = f"targets:\n  {t.name}:\n    type: {t.type}\n    url: https://device.invalid\n{body}"
    cfg = config.parse(doc, "suggest", gateway.PLUGIN_KEYS, later=True)
    return writes.resolve(cfg.targets[t.name].writes, _presets(t), policy.ROLES - {"admin"}, gateway.CALLER_ROLE,
                          f"targets.{t.name}.writes", ws="ws" in config.TYPES[t.type])


def _gateway_uid():
    """(name, uid) of the first of GATEWAY_USERS there is here, or KeyError."""
    for name in GATEWAY_USERS:
        with contextlib.suppress(KeyError):
            return name, pwd.getpwnam(name).pw_uid
    raise KeyError(GATEWAY_USERS[0])


def _journal(since, uid):
    cmd = ["journalctl", "-q", "--no-pager", "-o", "cat", "-t", gateway.GW, f"_UID={uid}", f"--since={since}"]
    try:
        # Fixed journalctl command, no shell
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as e:
        sys.exit(f"{gateway.PROG}: journalctl didn't run ({type(e).__name__})")
    if p.returncode != 0:
        sys.exit(f"{gateway.PROG}: journalctl failed (exit {p.returncode}): {p.stderr.strip()[:200]}")
    return p.stdout.splitlines()


def allow(args):
    """labgate-api allow suggest <target> --since <when> [--uid <n>] [--journal-file <path>]: prints the block, 0; 1 can't,
    2 usage."""
    if args[:1] != ["suggest"] or len(args) < 2:
        return usage()
    target, rest, opts = args[1], args[2:], {}
    while rest:
        if rest[0] in ("--since", "--journal-file", "--uid") and len(rest) >= 2 and rest[0] not in opts:
            opts[rest[0]], rest = rest[1], rest[2:]
        else:
            return usage()
    if "--since" not in opts or not SINCE.fullmatch(opts["--since"]) or opts["--since"].startswith("-"):
        print(f"{gateway.PROG}: allow suggest needs --since <when>, as journalctl takes it "
              "(2026-11-01, \"7 days ago\")",
              file=sys.stderr)
        return 2
    if "--uid" in opts and not re.fullmatch(r"[0-9]{1,10}", opts["--uid"]):
        return usage()
    t = gateway.CFG.targets.get(target)
    if t is None:
        print(f"{gateway.PROG}: {policy._clean(target)[:40]} isn't one of labgate.yaml's targets "
              "(writes: is only theirs)",
              file=sys.stderr)
        return 1
    if "--journal-file" in opts:
        source = f"{opts['--journal-file']} (a file: its lines' origin not checked)"
        try:
            with open(opts["--journal-file"]) as f:
                lines = f.read().splitlines()
        except OSError as e:
            sys.exit(f"{gateway.PROG}: {opts['--journal-file']}: {type(e).__name__}")
    else:
        try:
            user, uid = ("", int(opts["--uid"])) if "--uid" in opts else _gateway_uid()
        except KeyError:
            sys.exit(f"{gateway.PROG}: no user {' or '.join(GATEWAY_USERS)} here: "
                     f"give --uid <the uid {gateway.PROG} runs as>")
        who = f"user {user}" if user else "that uid"
        source = f"journalctl -t {gateway.GW} _UID={uid} (only lines logged as {who})"
        lines = _journal(opts["--since"], uid)
    text, checks = suggest(t, seen_writes(lines, t), opts["--since"], source)
    if checks:   # what it prints must load back and allow each write it was made from
        try:
            w = load_back(text, t)
        except (config.ConfigError, writes.RuleError) as e:
            sys.exit(f"{gateway.PROG}: the suggested rules don't load back ({e}); a bug, nothing printed")
        for method, path, body, roles in checks:
            for role in roles:
                why = w.refusal(method, path, body, role)
                if why is not None:
                    sys.exit(f"{gateway.PROG}: the suggested rules wouldn't allow {method} {path} for role "
                             f"{role} ({why}); a bug, nothing printed")
    print(text, end="")
    return 0
