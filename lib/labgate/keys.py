"""labgate.keys: setkey and delkey: secrets.env changed from the admin key's terminal, posted before and after.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import fcntl, getpass, os, re, sys, tempfile

from labgate import gateway, policy, secrets

def _admin_key_name(cmd, name):
    """Checks shared by setkey and delkey: admin only through labgate-ssh, a valid key name, no *_URL (a device's URL is
    labgate.yaml's, so the admin key can't point a credential elsewhere:) and no Slack credential
    in secrets.env (the gateway's webhook lives outside it, so nothing set here can redirect or silence its posts). Both
    refused as <cmd>-reserved: posted (SECURITY_REFUSALS), exit 3."""
    if gateway.restricted() and gateway.role() != "admin":
        policy.refuse(f"{cmd}-not-admin", f"{gateway.PROG}: {cmd} is only allowed from the admin key",
               name if re.fullmatch(r"[A-Z][A-Z0-9_]*", name) else "")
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


def _write_secrets(lines):
    """Replace secrets.env atomically: a new file next to it, fsync, rename, fsync the directory.
    A crash or error at any point leaves the old file whole (it's the only copy)."""
    d = os.path.dirname(gateway.SECRETS)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".secrets.env.")   # random name, mode 600
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, gateway.SECRETS)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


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
        _key_end("delkey", name, "removed")
    print(f"{name} removed")
    return 0
