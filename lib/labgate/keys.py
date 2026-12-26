"""labgate.keys: setkey and delkey: secrets.env changed from the admin key's terminal, posted before and after; and
--import-keys: keys a secret source delivered as files, checked against the devices and then put in secrets.env.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import fcntl, getpass, os, pwd, re, stat, sys, tempfile

from labgate import config, gateway, http, policy, secrets, targets

def _admin_key_name(cmd, name):
    """Checks shared by setkey and delkey: admin only through labgate-ssh, a valid key name, no *_URL (a device's URL is
    labgate.yaml's, so the admin key can't point a credential elsewhere:) and no Slack credential
    in secrets.env (the gateway's webhook lives outside it, so nothing set here can redirect or silence its posts). Both
    refused as <cmd>-reserved: posted (SECURITY_REFUSALS), exit 3."""
    if gateway.restricted() and gateway.role() != "admin":
        policy.refuse(f"{cmd}-not-admin", f"{gateway.PROG}: {cmd} is only allowed from the admin key",
               name if re.fullmatch(r"[A-Z][A-Z0-9_]*", name) else "")
    _name_rules(cmd, name)
    delivered = secrets.source_keys()
    if delivered is None or name in delivered:   # a file that can't be read, or too long: every name (fail closed)
        policy.refuse(f"{cmd}-from-source", f"{gateway.PROG}: {cmd} {name}: "
                      + (f"{secrets.SOURCE_KEYS_FILE} can't be read (or is over {secrets.SOURCE_KEYS_MAX} "
                         "characters), so no key can be changed here until root fixes it"
                         if delivered is None else
                         f"{name} comes from a secret source ({secrets.SOURCE_KEYS_FILE}): change it there, then "
                         f"have the source deliver it again (refresh the gateway), which imports it"), name)


def _name_rules(cmd, name):
    """The name rules setkey, delkey and --import-keys share: a valid key name, no *_URL, no Slack credential."""
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
        policy.refuse(f"{cmd}-bad-name", f"{gateway.PROG}: key names are A-Z, 0-9 and _, starting with a letter")
    if name.endswith("_URL"):   # a device's URL is labgate.yaml's only: labgate-api never reads it
        policy.refuse(f"{cmd}-reserved", f"{gateway.PROG}: {name}: device URLs live in {gateway.CONFIG_FILE} "
                                         f"(targets.<name>.url), never in secrets.env, which "
                                         f"{gateway.PROG} doesn't read them from", name)
    if "SLACK" in name:
        policy.refuse(f"{cmd}-reserved", f"{gateway.PROG}: {name}: no Slack credential goes in secrets.env "
                                         f"({gateway.GW}'s webhook is "
                                  f"deployed separately: {gateway.CFG.webhook_source}). To remove "
                                  "one that's already there: edit secrets.env as root on the gateway", name)


def _icon(cmd, name):
    """:no_entry: for a setkey that stops verifying a device (<NAME>_TLS_INSECURE), so it reads
    as the emergency it is; :key: for everything else, its delkey included (it takes the override away). A *_URL never
    gets here: _admin_key_name refuses it."""
    return ":no_entry:" if cmd == "setkey" and name.endswith("_TLS_INSECURE") else ":key:"


def _key_start(cmd, name):
    """setkey/delkey announce themselves before touching anything, and are refused if they can't (fail closed:
    a key change nobody hears about is the thing to prevent). With notify: none there's nobody to tell: the change
    goes ahead, its start line marked reason=unnotified."""
    restricted = gateway.restricted()
    line_id = policy.audit(cmd, target=name, reason=policy.unnotified() if restricted else "", status="start")
    if not restricted or not policy.notifying():
        return
    if not policy.post(f"{_icon(cmd, name)} {gateway.GW}: {policy.slack_text(policy.who())}: `{cmd} {name}` starting "
                       f"({line_id})"):
        policy.refuse(f"{cmd}-no-slack", f"{gateway.PROG}: {cmd} refused: couldn't post to Slack "
                      f"{gateway.ALERTS_LABEL} first (fail closed). Check {gateway.GW}'s webhook "
                      f"({gateway.WEBHOOK_FILE or 'none set: notify'}) and the internet, then try again", name)


def _key_end(cmd, name, status):
    """The outcome, logged and posted; the change is already made (or not), so a lost post is only logged."""
    line_id = policy.audit(cmd, target=name, status=status)
    if gateway.restricted() and policy.post_or_spool(
            f"{_icon(cmd, name)} {gateway.GW}: {policy.slack_text(policy.who())}: `{cmd} {name}` "
            f"{policy.slack_text(status)} "
            f"({line_id})") == "lost":
        policy.audit("unreported", target=name, status=f"{cmd}:{status}")


class secrets_lock:
    """Hold an exclusive lock from reading secrets.env to writing it, so two setkey/delkey runs can't lose a key.
    If the lock itself can't be taken, the outcome is logged (not a lone status=start in the journal)."""
    def __init__(self, cmd, name):
        self.cmd, self.name = cmd, name
    def __enter__(self):
        try:
            path = os.path.join(os.path.dirname(gateway.SEQ_FILE), "secrets.lock")
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            self.f = open(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            fcntl.flock(self.f, fcntl.LOCK_EX)
        except OSError as e:
            _key_end(self.cmd, self.name, f"failed:{type(e).__name__}")
            raise
    def __exit__(self, *exc):
        self.f.close()


def _read_secrets():
    return open(gateway.SECRETS).read().splitlines() if os.path.exists(gateway.SECRETS) else []


def _unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _stage(lines):
    """The new secrets.env written whole beside the old one (fsynced, mode 600, the gateway user's): its path."""
    d = os.path.dirname(gateway.SECRETS)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".secrets.env.")   # random name, mode 600
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        _unlink(tmp)
        raise
    return tmp


def _commit(tmp):
    """The staged file renamed over secrets.env, then the directory fsynced."""
    try:
        os.replace(tmp, gateway.SECRETS)
    except BaseException:
        _unlink(tmp)
        raise
    dfd = os.open(os.path.dirname(gateway.SECRETS), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _write_secrets(lines):
    """Replace secrets.env atomically: a new file next to it, fsync, rename, fsync the directory.
    A crash or error at any point leaves the old file whole (it's the only copy)."""
    _commit(_stage(lines))


def _setkey_name(name):
    """setkey's checks on the name: _admin_key_name's, then the setkey-keys file, where one is installed (the only
    names setkey takes there)."""
    _admin_key_name("setkey", name)
    allowed = secrets.setkey_names()
    if allowed is not None and name not in allowed:
        policy.refuse("setkey-not-allowed", f"{gateway.PROG}: setkey {name}: {gateway.GW}'s setkey takes only "
                                     f"{' '.join(sorted(allowed)) or 'no key'} (the setkey-keys file). A credential "
                                     f"goes in a secret source, its reference in the secret-refs file "
                                     f"({name}=<source>:<ref>)", name)


def _save(name, value):
    """name=value into secrets.env: read-modify-write under the lock, the write and its line together."""
    with secrets_lock("setkey", name), policy.no_hangup():
        lines = [l for l in _read_secrets() if not l.split("=", 1)[0].strip() == name] + [f"{name}={value}"]
        try:
            _write_secrets(lines)
        except BaseException as e:
            _key_end("setkey", name, f"failed:{type(e).__name__}"); raise
        _key_end("setkey", name, "saved")


def store(name, value):
    """setkey with the value given rather than typed: the guided installer's (packaging/proxmox/labgate-install.sh),
    run as the gateway user through `pct exec` by root on the Proxmox VE node. No SSH verb reaches it, so no SSH key
    can set a key without a terminal. The same checks and lock as setkey, and its audit lines when run through
    labgate-ssh (the installer's run isn't, so it writes none: it logs a notice itself); returns the value's length."""
    _setkey_name(name)
    value = value.strip()
    if not value:
        sys.exit(f"{gateway.PROG}: {name}: no value given, unchanged")
    _key_start("setkey", name)
    _save(name, value)
    return len(value)


def setkey(name):
    """Prompt for a secret without echo and store it in secrets.env."""
    # Through labgate-ssh only the admin key may set keys (labgate-ssh checks too), and only at a real terminal: without
    # one, getpass falls back to reading stdin, which a script could fill.
    _setkey_name(name)
    if not sys.stdin.isatty():
        policy.refuse("setkey-no-terminal", f"{gateway.PROG}: setkey needs a terminal (ssh -t)")
    _key_start("setkey", name)
    try:
        value = getpass.getpass(f"{name}: ").strip()
    except (EOFError, KeyboardInterrupt):
        _key_end("setkey", name, "aborted")
        sys.exit(f"\n{gateway.PROG}: aborted, unchanged")
    if not value:
        _key_end("setkey", name, "aborted")
        sys.exit(f"{gateway.PROG}: nothing entered, unchanged")
    _save(name, value)
    print(f"{name} saved ({len(value)} chars)")
    return 0


def delkey(name):
    """Remove a key from secrets.env (e.g. a test key). secrets.env has no backup, so this needs a terminal and
    the name typed again: a typo guard, not access control (only the admin key gets here)."""
    _admin_key_name("delkey", name)
    if not sys.stdin.isatty():
        policy.refuse("delkey-no-terminal", f"{gateway.PROG}: delkey needs a terminal (ssh -t)")
    _key_start("delkey", name)
    try:
        typed = input(f"Remove {name} from secrets.env? Type the key name to confirm: ").strip()
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed != name:
        _key_end("delkey", name, "aborted")
        sys.exit(f"{gateway.PROG}: not confirmed, unchanged")
    with secrets_lock("delkey", name), policy.no_hangup():
        lines = _read_secrets()
        kept = [l for l in lines if not l.split("=", 1)[0].strip() == name]
        if len(kept) == len(lines):
            _key_end("delkey", name, "absent")
            sys.exit(f"{gateway.PROG}: {name} isn't set, unchanged")
        try:
            _write_secrets(kept)
        except BaseException as e:
            _key_end("delkey", name, f"failed:{type(e).__name__}"); raise
        for t in policy.TARGETS.values():   # a session made with it goes too
            if t.login and name in t.login.key_names():
                t.login.forget()
        _key_end("delkey", name, "removed")
    print(f"{name} removed")
    return 0


# --import-keys <dir>: keys from a secret source (docs/admin-keys.md, "Keys from a secret source"). Whatever deploys
# the gateway (an image pipeline's launch hook, a configuration tool) reads each key from its source, writes it to
# <dir>/<KEY> (the whole file the value, root's, 0600) and runs this as root. It takes every file or none: each name
# must be one setkey takes here, and no secret-refs one. The keys that differ from secrets.env are put in a copy of
# it, and the devices those keys belong to are probed with the copy (check's probe) before it replaces secrets.env,
# under setkey's lock and by its atomic rename (as the gateway user: _as_owner), so calls never see an unchecked key.
# Keys it wasn't given stay. Then the delivered names go in the source-keys file (root's, 0644), which setkey and
# delkey refuse, and the files are removed. Posts name keys and devices, never values. Exit 0 imported or unchanged,
# 1 a probe failed (secrets.env unchanged), 3 refused (unchanged).

class _as_owner:
    """Run as root, the secrets.env part of --import-keys runs as the gateway user (the owner of secrets.env's
    directory: its effective uid, gid and groups, put back after), so its lock, the new file and every path it opens
    are that user's, and a link that user planted leads nowhere root could reach. Not root: nothing to do. The
    directory must be there, not a link, and (run as root) not root's, and its real path under HOME's (labgate.yaml
    keeps it under the gateway user's home: a linked parent leading elsewhere, another user's, is refused)."""
    def __enter__(self):
        d = os.path.dirname(gateway.SECRETS)
        try:
            st = os.lstat(d)
        except OSError as e:
            _import_refuse("no-secrets-dir", f"{gateway.PROG}: --import-keys: {d} can't be read "
                                             f"({type(e).__name__})")
        if not stat.S_ISDIR(st.st_mode):
            _import_refuse("no-secrets-dir", f"{gateway.PROG}: --import-keys: {d} isn't a directory")
        self.saved = None
        if os.geteuid() == 0:
            if st.st_uid == 0:   # root's HOME, say, so labgate.yaml's ~/ paths are root's: never written as root
                _import_refuse("no-secrets-dir", f"{gateway.PROG}: --import-keys: {d} is root's, not the gateway "
                                                 "user's: run it with that user's HOME (HOME=~<user>)")
            home = os.path.realpath(os.path.expanduser("~"))
            if not os.path.realpath(d).startswith(home.rstrip("/") + "/"):
                _import_refuse("no-secrets-dir", f"{gateway.PROG}: --import-keys: {d} leads outside {home}")
            pw = pwd.getpwuid(st.st_uid)
            self.saved = os.getegid(), os.getgroups()
            os.setgroups(os.getgrouplist(pw.pw_name, pw.pw_gid))
            os.setegid(pw.pw_gid)
            os.seteuid(pw.pw_uid)
    def __exit__(self, *exc):
        if self.saved is not None:
            os.seteuid(0)
            os.setegid(self.saved[0])
            os.setgroups(self.saved[1])


def _post(text):
    """One post for --import-keys, sent now, and always a journal line too (key names only, as the post): the import
    runs unrestricted, so policy.audit writes nothing, and with Slack down the journal is its only lasting trace. Not
    spooled: run as root, the spool's files would be root's and the gateway user's flush couldn't send them; a post
    Slack didn't take is said on stderr, for the deploy's log."""
    policy.journal_notice(text)
    if policy.notifying() and not policy.post(text):
        print(f"{gateway.PROG}: couldn't post to Slack {gateway.ALERTS_LABEL}: {text}", file=sys.stderr)


def _import_refuse(reason, message, name=""):
    """Refused, nothing changed: posted (⛔, the name only), then exit 3."""
    shown = policy.slack_text(policy._clean(name)[:64])
    _post(f":no_entry: {gateway.GW}: `--import-keys` refused ({reason}{': ' + shown if shown else ''}): "
          "secrets.env unchanged")
    policy.refuse(f"import-keys-{reason}", message, name)


def _loose(st):
    """True for a delivered file or directory someone else could have written: not this user's (root's, as the
    import runs), or writable by group or other."""
    return st.st_uid != os.geteuid() or bool(st.st_mode & 0o022)


def _delivered(src):
    """{name: value} for every file in src, read through the directory's descriptor (no link followed); None when
    src doesn't exist or is empty (nothing delivered). Any file that isn't a key setkey takes here, or whose value
    isn't one line of printable text, refuses the import."""
    try:
        dfd = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as e:
        _import_refuse("bad-dir", f"{gateway.PROG}: --import-keys: {src} isn't a directory that can be read "
                                  f"({type(e).__name__})")
    try:
        if _loose(os.fstat(dfd)):
            _import_refuse("bad-dir", f"{gateway.PROG}: --import-keys: {src} must be this user's, writable by it "
                                      "alone (mode 700)")
        names = sorted(os.listdir(dfd))
        allowed = secrets.setkey_names()
        try:
            refs = secrets.read_refs_file() or {}
        except SystemExit as e:   # a secret-refs file labgate-api can't use: refused, not exit 1
            _import_refuse("bad-refs", str(e.code))
        got = {}
        for name in names:
            try:
                _name_rules("import-keys", name)
            except policy.Refused as e:
                _import_refuse("bad-name", str(e), name)
            if not secrets.KEY_NAME.fullmatch(name):   # over 64 characters: source_keys() would drop it on read
                _import_refuse("bad-name", f"{gateway.PROG}: --import-keys: a key name is at most 64 characters",
                               name)
            if allowed is not None and name not in allowed:
                _import_refuse("not-allowed", f"{gateway.PROG}: --import-keys {name}: setkey doesn't take it here (the "
                                              "setkey-keys file), so neither does the import", name)
            if name in refs:
                _import_refuse("in-refs", f"{gateway.PROG}: --import-keys {name}: it's in {secrets.REFS_FILE}, which "
                                          "the boot fetch reads; a key comes from one place", name)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            except OSError as e:
                _import_refuse("bad-file", f"{gateway.PROG}: --import-keys {name}: can't be read "
                                           f"({type(e).__name__})", name)
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or _loose(st):
                    _import_refuse("bad-file", f"{gateway.PROG}: --import-keys {name}: not a regular file of this "
                                               "user's that only it can write (mode 600)", name)
                data = f.read(secrets.MAX_VALUE + 1)
            try:
                value = data.decode("utf-8").strip()
            except UnicodeDecodeError:
                value = None
            if (len(data) > secrets.MAX_VALUE or not value or not value.isprintable()
                    or value[0] in "\"'" or value[-1] in "\"'"):   # secrets.env's reader strips quotes
                _import_refuse("bad-value", f"{gateway.PROG}: --import-keys {name}: the value must be one line of "
                                            f"printable UTF-8 text, at most {secrets.MAX_VALUE} bytes, not starting "
                                            "or ending with a quote", name)
            got[name] = value
        if len("".join(f"{n}\n" for n in got)) > secrets.SOURCE_KEYS_MAX:   # the source-keys file's whole list
            _import_refuse("too-many", f"{gateway.PROG}: --import-keys: the delivered names come to over "
                                       f"{secrets.SOURCE_KEYS_MAX} characters, the source-keys file's limit")
        return (got or None), dfd
    except BaseException:
        os.close(dfd)
        raise


def _probe(path, changed):
    """The copy at path checked as check would: each enabled labgate.yaml target whose key (or TLS override) changed,
    every one when HL_TARGETS did, probed with the copy's keys. ([failures], [changed keys no target uses])."""
    try:
        env = secrets.load_env(path)
        ts = targets.connections(env)
    except SystemExit as e:   # a refusal: a value that's a reference, a key also in secret-refs, a bad url
        return [f"secrets.env: {policy._clean(e)[:200]}"], []
    failed, used = [], set()
    for name in ts:
        t = gateway.CFG.targets.get(name)
        if t is None:   # a plugin's: its keys aren't known here
            continue
        login = policy.TARGETS[name].login
        both = set(login.key_names()) if login else set()
        mine = {t.key(slot) for slot in t.slots()} | both | {t.prefix + "_TLS_INSECURE"}
        used |= mine
        if not (mine & changed or gateway.TARGETS_KEY in changed):
            continue
        try:
            status, _ = http.rest(*ts[name], *policy.TARGETS[name].probe, None)
            if status >= 400:
                failed.append(f"{name}: HTTP {status}")
        except Exception as e:   # its credential unavailable, unreachable, a certificate it refused
            failed.append(f"{name}: {type(e).__name__}")
        # not for a new API key alone: the local user's trouble isn't its. One of the two alone: the other may come later
        theirs = both | {t.prefix + "_TLS_INSECURE", gateway.TARGETS_KEY}
        if both and theirs & changed and all(k in env for k in both):
            said = login.check(env)
            if said != "ok":
                failed.append(f"{name}: local user {policy._clean(said)[:200]}")
    return failed, sorted(changed - used - {gateway.TARGETS_KEY})


def _stage_record(names):
    """The delivered names for the source-keys file (root's, 0644, one name a line), written beside it before
    secrets.env changes, so a directory that can't be written refuses the import with nothing changed: its path."""
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(secrets.SOURCE_KEYS_FILE), prefix=".source-keys.")
    except OSError as e:
        _import_refuse("no-record", f"{gateway.PROG}: --import-keys: {secrets.SOURCE_KEYS_FILE} can't be written "
                                    f"({type(e).__name__})")
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o644)
            f.write("".join(f"{n}\n" for n in names))
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        _unlink(tmp)
        raise
    return tmp


def import_keys(src):
    """labgate-api --import-keys <dir> (above): its exit code."""
    found = _delivered(src)
    if found is None or found[0] is None:
        if found is not None:
            os.close(found[1])
        print(f"{gateway.PROG}: --import-keys: nothing delivered in {src}, unchanged")
        return 0
    got, dfd = found
    record = None
    try:
        record = _stage_record(sorted(got))
        with _as_owner(), secrets_lock("import-keys", ""), policy.no_hangup():
            lines = _read_secrets()
            have = {}
            for line in lines:   # as load_env reads them
                k, sep, v = line.strip().partition("=")
                if sep and not k.startswith("#"):
                    have[k.strip()] = v.strip().strip('"').strip("'")   # the last one, as load_env
            changed = {k for k, v in got.items() if have.get(k) != v}
            if changed:
                new, done = [], set()
                for line in lines:
                    k = line.split("=", 1)[0].strip()
                    if k in got and "=" in line and not k.startswith("#"):
                        if k not in done:
                            new.append(f"{k}={got[k]}")
                            done.add(k)
                        continue
                    new.append(line)
                new += [f"{k}={got[k]}" for k in sorted(got) if k not in done]
                tmp = _stage(new)
                try:
                    failed, unprobed = _probe(tmp, changed)
                except BaseException:
                    _unlink(tmp)
                    raise
                if failed:
                    _unlink(tmp)
                    _post(f":no_entry: {gateway.GW}: `--import-keys` stopped: {', '.join(sorted(changed))} failed "
                          f"the check ({policy.slack_text('; '.join(failed))}): secrets.env unchanged, the old keys "
                          "kept")
                    print(f"{gateway.PROG}: --import-keys: the new keys failed the check, secrets.env unchanged: "
                          + "; ".join(failed), file=sys.stderr)
                    return 1
                _commit(tmp)
        # secrets.env is changed now: what's left can't undo that, so a failure here is said, never raised
        try:
            os.replace(record, secrets.SOURCE_KEYS_FILE)
            record = None
        except OSError as e:
            print(f"{gateway.PROG}: --import-keys: secrets.env set, but {secrets.SOURCE_KEYS_FILE} couldn't be "
                  f"replaced ({type(e).__name__}): setkey and delkey go by the last list", file=sys.stderr)
        for name in got:
            try:
                os.unlink(name, dir_fd=dfd)
            except OSError as e:
                if not isinstance(e, FileNotFoundError):
                    print(f"{gateway.PROG}: --import-keys: {name} couldn't be removed ({type(e).__name__})",
                          file=sys.stderr)
    finally:
        os.close(dfd)
        if record:
            _unlink(record)
    if not changed:
        policy.journal_notice(f"{gateway.GW}: `--import-keys`: {len(got)} key(s) delivered, none changed")
        print(f"{gateway.PROG}: --import-keys: {len(got)} key(s) delivered, none changed")
        return 0
    names = ", ".join(sorted(changed))
    # :no_entry: as setkey's for a key that stops verifying a device, or one that changes which targets are enabled
    icon = (":no_entry:" if any(k.endswith("_TLS_INSECURE") or k == gateway.TARGETS_KEY for k in changed)
            else ":key:")
    _post(f"{icon} {gateway.GW}: `--import-keys` set {names} from the secret source")
    print(f"{gateway.PROG}: --import-keys: set {names}"
          + (f" (not probed, no enabled labgate.yaml target uses them: {', '.join(unprobed)})" if unprobed else ""))
    return 0
