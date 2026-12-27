"""labgate.secrets: credentials: secrets.env (literal values only), the secret-refs file's references read from a
secret source (labgate.yaml's secret_sources) by the boot fetch (labgate-api --fetch-secrets) into its tmpfs copy,
and check's lines for them.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import contextlib, ctypes, hashlib, json, os, re, resource, selectors, signal, socket, stat, subprocess, sys, tempfile
import time
from datetime import datetime

from labgate import common, config, gateway, policy

def unquote(v):
    """A secrets.env value without the quotes around it: only a pair, the same at both ends (then a ' pair inside a "
    one). One quote character alone is part of the value."""
    v = v.strip()
    for q in "\"'":
        while len(v) > 1 and v[0] == q == v[-1]:
            v = v[1:-1]
    return v


def load_env(path=None):
    """secrets.env's keys (path: another file in its place, --import-keys' copy), every value literal, with the
    secret-refs file's keys over them (Env). Refuses every call
    (secret-unavailable, posted through labgate-ssh) while the old hl-keys file exists, or while a secrets.env value
    is a reference: one starting op:// (an older labgate read those from 1Password) or <source>: for a source
    labgate.yaml defines. References go only in the secret-refs file, so neither is ever sent as a key."""
    _refuse_legacy()
    env = {}
    path = path or gateway.SECRETS
    try:   # the mode is checked on the file that was opened (fstat), not on the path before it's opened
        f = open(path)
    except FileNotFoundError:
        f = None
    except OSError as e:   # there, but not a file this user can read: said plainly, never a traceback
        sys.exit(f"{gateway.PROG}: {path} can't be read ({type(e).__name__}): "
                 "it must be a file of its user's, chmod 600")
    if f is not None:
        with f:
            if os.fstat(f.fileno()).st_mode & 0o077:
                sys.exit(f"{gateway.PROG}: {path} must be chmod 600")
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = unquote(v)
    for k, v in env.items():
        bare = v.strip("\"'")   # a stray quote doesn't make a reference a key
        if bare.startswith("op://") or (not _literal(k) and parse_reference(bare) is not None):
            policy.refuse("secret-unavailable",
                          f"{gateway.PROG}: secrets.env's {policy._clean(k)[:64]} holds a reference, and secrets.env "
                          f"values are only ever literal keys: every call refused until an admin removes it (delkey "
                          f"{policy._clean(k)[:64]}) and puts {policy._clean(k)[:64]}=<source>:<ref> in {REFS_FILE} "
                          "instead (docs/design.md, \"Secret sources\")")
    boot = read_refs_file()
    both = sorted(set(env) & set(boot or {}))
    if both:   # the literal would be used, unannounced, the moment the refs file went missing: never kept
        names = " ".join(policy._clean(k)[:64] for k in both[:8])
        policy.refuse("secret-unavailable",
                      f"{gateway.PROG}: {names}: in both secrets.env and {REFS_FILE}: every call refused until an "
                      f"admin removes the secrets.env one (delkey)")
    return Env(env, boot=boot)


# Secret sources (docs/design.md "Secret sources"). A gateway can keep a credential in any secrets manager that has a
# command-line tool instead of secrets.env: labgate.yaml's secret_sources names each one, a fixed command as an
# argument list whose one {ref} element is replaced by the reference, and optionally the secrets.env key of its token
# (set with setkey, like any key). References are only ever in the root-owned secret-refs file, as <source>:<ref>, and
# only the boot fetch (fetch_secrets, below) reads them; secrets.env's values are always literal. The fetch runs each
# command itself: no shell, the reference one whole argument (SecretSource.ref_ok: never an option), the program at
# its real path (no symlink in it) and checked like sshd's StrictModes, run from the file it opened, the token only
# in that child's environment (never its argv, never labgate-api's own environment, never a file), an allowlisted
# environment otherwise, a throwaway HOME, stdin closed, no core dumps, the source's time limit and MAX_VALUE bytes of answer, in
# a session of its own whose whole process group is killed when it's done. What the command writes to stderr goes
# to the journal only (the fetch's own output): a refusal, a post, the copy and check carry only the source's name
# and a fixed reason. Anything wrong raises SecretUnavailable and the key is refused (fail closed).
SOURCES = gateway.CFG.secret_sources   # {name: config.SecretSource}, labgate.yaml's secret_sources
MAX_VALUE = 64 * 1024   # bytes: a source's answer (stdout) longer than this is refused, not read on
MAX_ERROR = 16 * 1024   # bytes of its stderr kept for the journal line; the rest is read and dropped
CHILD_PATH = "/usr/bin:/bin"
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)   # blocked while a source's command is started
PR_SET_PDEATHSIG = 1
try:   # Linux: the child is killed when labgate-api dies (best effort; nothing elsewhere)
    _PRCTL = ctypes.CDLL(None, use_errno=True).prctl if sys.platform.startswith("linux") else None
except (OSError, AttributeError):
    _PRCTL = None


class SecretUnavailable(Exception):
    """A credential from a secret source couldn't be had. The text names the key and a fixed reason; never a value,
    a token, a reference or the source's own error text."""


def token_keys():
    """The secrets.env keys that hold a source's token, and the old 1Password one (always reserved)."""
    return {s.token for s in SOURCES.values() if s.token} | {"OP_SERVICE_ACCOUNT_TOKEN"}


def _literal(key):
    """True for a key that can never be a reference: a source's token, HL_TARGETS, a URL or a TLS override."""
    return key in token_keys() or key == gateway.TARGETS_KEY or key.endswith(("_URL", "_TLS_INSECURE"))


def parse_reference(value):
    """(source, ref) when value is <source>:<ref> for a source labgate.yaml defines, else None. The ref isn't checked
    here: SecretSource.ref_ok is."""
    if not isinstance(value, str):
        return None
    name, sep, ref = value.partition(":")
    src = SOURCES.get(name) if sep else None
    return (src, ref) if src is not None else None


def def_hash(src):
    """The hash of a source's definition (command, env, token and its variable, reference rules), kept with each
    value the boot fetch reads: a value fetched under another definition isn't served."""
    return hashlib.sha256(json.dumps(src.definition(), sort_keys=True).encode()).hexdigest()[:32]


# A source's error line, for the journal: anything shaped like a token (a long run without : or a space; a long path
# goes too) taken out
TOKEN_SHAPE = re.compile(r"[A-Za-z0-9_+=./-]{32,}")


def _scrub(text, token, out=b""):
    """A source's error line, for the journal only: the first line that says error, else its last line; a leading
    "[ERROR] <date> <time>" taken off (1Password's form); the token, every 8 characters in a row of it, each line of
    what it wrote to stdout (it failed: that may be a value) and anything shaped like a token taken out; printable
    characters only, bounded. Not taken out: secrets the tool prints that labgate can't know, which is why this line
    goes to the journal only."""
    for s in sorted((l.strip() for l in out.decode(errors="replace").splitlines() if len(l.strip()) >= 4), key=len,
                    reverse=True)[:64]:
        text = text.replace(s, "…")
    if token:
        text = text.replace(token, "…")
        for i in range(len(token) - 7):
            text = text.replace(token[i:i + 8], "…")
    text = TOKEN_SHAPE.sub("…", text)
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    line = next((l for l in lines if "error" in l.lower()), lines[-1] if lines else "no error text")
    line = re.sub(r"^\[ERROR\] (?:[0-9/]+ [0-9:]+ )?", "", line)
    return "".join(c if c.isprintable() else "?" for c in line)[:300]


def _safe(st):
    """True for a file or directory whose owner is root or the gateway user and that group and other can't write, as
    sshd's StrictModes has it: a sticky directory such as /tmp is refused like any other they can write."""
    return st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022


def _program(path):
    """(fd, path to exec) for a source's program, or SecretUnavailable: a path with no symlink anywhere in it, it and
    every directory above it each root's or the gateway user's and not writable by group or other (sshd's StrictModes,
    sticky directories included), the file a regular, executable one. The file is opened, checked again on the open
    descriptor, and run from it (/proc/self/fd/N where there is one, else its real path), so what was checked is what
    runs. The caller closes fd."""
    def above(p):
        out = []
        while True:
            out.append(p)
            up = os.path.dirname(p)
            if up == p:
                return list(reversed(out))
            p = up
    # No link anywhere in the path labgate.yaml names: each link in a chain, and the directories it sits in, would need
    # checking too, and whoever could change one could point it elsewhere. The admin names the real path instead.
    real = os.path.realpath(path)
    if not os.path.lexists(path):
        raise SecretUnavailable("its program isn't installed")
    if os.path.abspath(path) != real:
        raise SecretUnavailable(f"its program's path goes through a symlink (it is {real}): name the real path in "
                                "labgate.yaml")
    for p in above(real):
        try:
            st = os.lstat(p)
        except OSError:
            raise SecretUnavailable("its program isn't installed") from None
        if stat.S_ISLNK(st.st_mode) or not _safe(st) or (p == real and st.st_mode & 0o022):
            raise SecretUnavailable(f"its program or a directory above it ({p}) isn't root's or the gateway user's, "
                                    "or group or other can write it")
    if not stat.S_ISREG(os.lstat(real).st_mode):   # never opened: a FIFO would block the open
        raise SecretUnavailable("its program isn't an executable file that only root or the gateway user can change")
    try:   # O_NONBLOCK too, should it have been swapped for a FIFO since
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        raise SecretUnavailable(f"its program can't be opened ({type(e).__name__})") from None
    st, fst = os.lstat(real), os.fstat(fd)
    if ((st.st_dev, st.st_ino) != (fst.st_dev, fst.st_ino) or not stat.S_ISREG(fst.st_mode) or not _safe(fst)
            or fst.st_mode & 0o022 or not fst.st_mode & 0o111 or not os.access(real, os.X_OK)):
        os.close(fd)
        raise SecretUnavailable("its program isn't an executable file that only root or the gateway user can change")
    run = f"/proc/self/fd/{fd}" if os.path.isdir("/proc/self/fd") else real
    return fd, run


def _child_setup(parent):
    """In the source's child, between fork and exec: no core dump (it holds the token), killed when labgate-api dies
    (Linux; if it died before that was set, the child ends now), and an empty signal mask: a source never inherits a
    blocked SIGTERM, SIGHUP or SIGINT, from labgate-api or from whatever started it."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if _PRCTL is not None and (_PRCTL(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent):
        os._exit(127)
    signal.pthread_sigmask(signal.SIG_SETMASK, ())


@contextlib.contextmanager
def _open_to(mask):
    """STOP_SIGNALS let through (mask: the mask from before they were blocked) only while waiting, then blocked
    again, whatever happens: a stop lands only where its exception reaches _collect's cleanup with them blocked."""
    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)


def _exited(p, deadline, mask):
    """Wait until p has exited, without reaping it (WNOWAIT): its pid, and so its process group id, can't be taken by
    another process until p.wait(). Raises SecretUnavailable past deadline."""
    while True:
        if os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
            return
        if time.monotonic() >= deadline:
            raise SecretUnavailable("no answer in time")
        with _open_to(mask):
            time.sleep(0.01)


def _collect(src, argv, run, fd, env, cwd):
    """(exit status, stdout, stderr) of argv (run: the path executed, fd: the program's open file, passed to it), run
    without a shell in its own session, stdin closed. Raises SecretUnavailable past src.timeout seconds or MAX_VALUE
    bytes of stdout. Whatever happens, the child's whole process group is killed before the child is reaped (so a
    process it left behind dies too, and the group id is still its own), on success too. stderr is kept to MAX_ERROR
    bytes. STOP_SIGNALS are blocked for the whole of it but the waits (select, the poll for its exit), so a stop
    lands only there: never between the child's start and the cleanup, and never inside the cleanup. The boot fetch's
    handler (fetch_secrets) turns each into an exception, and blocks them itself, so after a stop they stay blocked."""
    late = f"no answer within {src.timeout} s"
    out, err, p, stopping = bytearray(), bytearray(), None, False
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    try:
        parent = os.getpid()
        try:   # preexec_fn: the fetch starts no thread before its reads (cli skips plugins_report for it; its Slack
            # posts come after), so the child is a copy of a single-threaded process
            # The admin's fetch command from config, no shell
            p = subprocess.Popen(argv, executable=run, env=env, cwd=cwd, stdin=subprocess.DEVNULL,  # noqa: S603
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, pass_fds=(fd,),
                                 start_new_session=True,
                                 preexec_fn=lambda: _child_setup(parent))  # noqa: PLW1509
        except (OSError, ValueError, TypeError, subprocess.SubprocessError) as e:
            raise SecretUnavailable(f"its command didn't run ({type(e).__name__})") from None
        deadline = time.monotonic() + src.timeout
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout, selectors.EVENT_READ, out)
            sel.register(p.stderr, selectors.EVENT_READ, err)
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise SecretUnavailable(late)
                with _open_to(mask):
                    ready = sel.select(left)
                for key, _ in ready:
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        sel.unregister(key.fileobj)
                    elif key.data is out:
                        if len(out) + len(chunk) > MAX_VALUE:
                            raise SecretUnavailable(f"an answer over {MAX_VALUE // 1024} KiB")
                        out += chunk
                    else:
                        err += chunk[:max(0, MAX_ERROR - len(err))]
        try:
            _exited(p, deadline, mask)
        except SecretUnavailable:
            raise SecretUnavailable(late) from None
        return p, bytes(out), bytes(err)
    except BaseException as e:
        stopping = isinstance(e, SystemExit)   # a stop: fetch_secrets keeps STOP_SIGNALS blocked from its handler
        raise
    finally:
        try:
            if p is not None:
                # Not reaped yet (only waited for with WNOWAIT, or not at all), so its group id is still its own
                with contextlib.suppress(OSError):
                    os.killpg(p.pid, signal.SIGKILL)
                with contextlib.suppress(OSError):
                    p.kill()   # the group couldn't be signalled: the child itself, at least
                with contextlib.suppress(Exception):
                    p.wait(timeout=5)
                p.stdout.close()
                p.stderr.close()
        finally:
            if not stopping:   # back to the mask from before, but not after a stop (see above)
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def source_run(src, token, ref):
    """stdout (bytes) of src's command with ref as its {ref} argument, the token in the child's environment and nowhere
    else, and its stderr for the journal: (stdout, None) on success, else SecretUnavailable with a fixed reason, the
    scrubbed error line in its .detail (journal only). The child gets a fixed environment (PATH, a throwaway HOME and
    TMPDIR that is also its cwd, LANG, the source's allowlisted env: lines, its token; nothing of labgate-api's)."""
    if src.token and not token:
        raise SecretUnavailable(f"no {src.token} in secrets.env")
    if not src.ref_ok(ref):
        raise SecretUnavailable("not a reference this source takes (labgate.yaml's charset and its ref_pattern)")
    argv = list(src.command)
    if argv.count(config.REF_SLOT) != 1:   # labgate.yaml's check, again: one whole argument, never more
        raise SecretUnavailable(f"its command hasn't exactly one {config.REF_SLOT}")
    fd, run = _program(argv[0])
    try:
        argv[argv.index(config.REF_SLOT)] = ref
        with tempfile.TemporaryDirectory(prefix="labgate-src-", ignore_cleanup_errors=True) as d:
            child = dict(src.env)
            child.update(PATH=CHILD_PATH, HOME=d, TMPDIR=d, LANG="C.UTF-8")
            if src.token:
                child[src.token_env] = token
            p, out, err = _collect(src, argv, run, fd, child, d)
    finally:
        os.close(fd)
    if p.returncode != 0:
        e = SecretUnavailable(f"exit status {p.returncode}" if p.returncode > 0 else f"killed by signal {-p.returncode}")
        e.detail = _scrub(err.decode(errors="replace"), token, out)
        raise e
    return out


def read_value(key, value, token):
    """One read of the refs file's value <source>:<ref> for key, logged (an audit line: the key's name, the source and
    ok or error, never the value). The value, or SecretUnavailable("<source>: <fixed reason>"): the source's failure,
    an empty value, one that isn't UTF-8 or has a line break or other control character (one line break at the end is
    dropped: most tools print one). The source's own error text goes to stderr (the fetch unit's journal) only."""
    src, ref = parse_reference(value)
    try:
        v = source_run(src, token, ref).decode()
        if v.endswith("\n"):
            v = v[:-2] if v.endswith("\r\n") else v[:-1]
        if not v:
            raise SecretUnavailable("an empty value")
        if not v.isprintable():   # a line break or other control character: an HTTP header would refuse it and
            raise SecretUnavailable("a value with a line break or other control character")   # echo it whole
    except (SecretUnavailable, UnicodeDecodeError) as e:
        _audit(src, key, "error")
        why = e if isinstance(e, SecretUnavailable) else "a value that isn't UTF-8"
        detail = getattr(e, "detail", "")
        if detail:   # the journal only: never a refusal, a post, the copy or check
            print(f"{gateway.PROG}: {key}: {src.name}: {why}: {detail}", file=sys.stderr)
        raise SecretUnavailable(f"{src.name}: {why}") from None
    _audit(src, key, "ok")
    return v


def _audit(src, key, status):
    """The read's audit line, as the gateway's others (facility auth, its identifier), role secrets-fetch: the fetch
    runs from a unit, not labgate-ssh, so policy.audit (labgate-ssh's runs only) would write nothing."""
    common.Audit(gateway.GW, gateway.SEQ_FILE, role="secrets-fetch", client="local", sink=gateway.audit_file())(
        "call", target=f"secret:{src.name}", method="READ", path=key, status=status)


# References fetched at boot: the secret-refs file beside labgate.yaml (REFS_FILE, root 0644, one
# <NAME>=<source>:<ref> line each, at most config.MAX_REFS; install.sh doesn't write it) names the references that a
# boot unit (not shipped: a deployment's own, named in gateway.units.secrets, KillMode=control-group) fetches with
# `labgate-api --fetch-secrets` as the gateway user at boot, when the file changes and daily: one source read per
# reference into CACHE_FILE (tmpfs, 0600). A call reads a key from there and never runs a source; a key the latest
# fetch didn't give (failed, not run yet, an older reference or source definition) refuses the calls that need it
# (fail closed, secret-unavailable): no earlier value is kept, but for a run in which every read failed (the copy is
# kept whole), and nothing falls back to secrets.env. The refs file's key wins over secrets.env's. No value is
# served or kept KEEP_MAX_S or more after it was fetched (a revoked or expired token makes every read fail, so
# without a limit the kept copy would outlive it: 48 hours), so revoking a source's token stops every credential it
# gives within 48 hours. No REFS_FILE: nothing here runs and nothing changes.
REFS_FILE = os.path.join(gateway.INSTALL, gateway.CFG.refs_file)   # gateway.refs_file, secret-refs by default
LEGACY_KEYS_FILE = os.path.join(gateway.INSTALL, "hl-keys")   # the refs file's old name (op:// lines): refused
SETKEY_KEYS_FILE = os.path.join(gateway.INSTALL, "setkey-keys")   # the only names setkey takes, where it exists
SETKEY_KEYS_MAX = 4096   # characters of that file: setkey_names() gives no name past it
SOURCE_KEYS_FILE = os.path.join(gateway.INSTALL, "source-keys")   # --import-keys' names: setkey and delkey refuse them
SOURCE_KEYS_MAX = 4096   # characters of that file: --import-keys refuses a longer list, source_keys() fails closed
UNIT = gateway.CFG.units["secrets"]   # its name, for messages
CACHE_FILE = os.path.join(gateway.CFG.run_dir, "secrets")   # the unit's RuntimeDirectory (the gateway user's 0700)
CACHE_VERSION = 2
CACHE_MAX = 8 * 1024 * 1024   # bytes: MAX_REFS values of MAX_VALUE, JSON-escaped (at most twice), fit in it
KEEP_MAX_S = 48 * 3600   # a value fetched this long ago is refused and not kept; fixed, not config
# The boot fetch can start before DNS answers (a container's network-online.target doesn't wait for it), and then every
# read fails and is posted. So a source's wait_for host is looked up every DNS_POLL_S until it resolves, for at most
# DNS_WAIT_S in all (plus one resolver timeout); then the reads run anyway, and their own errors say what's wrong.
DNS_WAIT_S = 60
DNS_POLL_S = 2
CLOCK_SLACK_S = 3600   # a fetch time this far ahead of the clock is refused (a time that would never expire)
KEY_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


def _legacy_left():
    """True while a file with the refs file's old name is there and isn't the refs file itself (gateway.refs_file)."""
    return REFS_FILE != LEGACY_KEYS_FILE and os.path.lexists(LEGACY_KEYS_FILE)


def _refuse_legacy():
    """Every call refused while the refs file's old name exists: its op:// lines are no longer read, and serving its
    keys from secrets.env instead would be a silent change."""
    if _legacy_left():
        policy.refuse("secret-unavailable",
                      f"{gateway.PROG}: {LEGACY_KEYS_FILE} exists: that's the secret-refs file's old name, and its "
                      f"lines are no longer read. Every call refused until an admin moves them to {REFS_FILE} as "
                      "NAME=<source>:<ref> (labgate.yaml's secret_sources: docs/design.md, \"Secret sources\") and "
                      "removes it")


def config_key_ok(key, value):
    """True when the refs file may declare key with value: <source>:<ref> for a source labgate.yaml defines and a ref
    that source takes, for any key but a source's token, HL_TARGETS, a URL, a TLS override or a Slack name. Whatever
    writes the refs file should check the same."""
    if not KEY_NAME.fullmatch(key) or _literal(key) or "SLACK" in key:
        return False
    got = parse_reference(value)
    return got is not None and got[0].ref_ok(got[1])


def read_refs_file():
    """REFS_FILE as {name: value}, or None when there's none. Checked as labgate.yaml is: a regular file (not a link),
    owned by root or the entry's owner, not writable by group or other, at most 64 KiB, UTF-8. A file that fails
    that, has a line labgate-api doesn't take, no reference at all, or more than config.MAX_REFS fails every call
    closed (an exit), as a bad targets file does: never a call with half the keys."""
    try:
        fd = os.open(REFS_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        sys.exit(f"{gateway.PROG}: {REFS_FILE} can't be read ({type(e).__name__}): every call refused")
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, gateway.OWNER) or st.st_mode & 0o022):
            sys.exit(f"{gateway.PROG}: {REFS_FILE} isn't a regular file owned by root that only root can write "
                     "(chown root: and chmod 644 it): every call refused")
        data = f.read(65537)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit(f"{gateway.PROG}: {REFS_FILE} isn't UTF-8: every call refused")
    if len(data) > 65536:
        sys.exit(f"{gateway.PROG}: {REFS_FILE} is over 64 KiB: every call refused")
    keys = {}
    for line in text.splitlines():
        if not line:
            continue
        k, sep, v = line.partition("=")
        if not sep or k in keys or not config_key_ok(k, v):
            sys.exit(f"{gateway.PROG}: {REFS_FILE}: a line {gateway.PROG} doesn't take "
                     f"({policy._clean(k)[:64]}): every call refused until an admin fixes the secret-refs file")
        keys[k] = v
    if len(keys) > config.MAX_REFS:
        sys.exit(f"{gateway.PROG}: {REFS_FILE}: more than {config.MAX_REFS} references: every call refused until an "
                 "admin fixes the secret-refs file")
    if not keys:   # an editor's truncate-then-write, caught in between: never "no references", which would be quiet
        sys.exit(f"{gateway.PROG}: {REFS_FILE} has no reference: every call refused until an admin fixes it or "
                 "removes it (write it whole, then rename it into place)")
    return keys


def _when(t):
    try:
        return datetime.fromtimestamp(float(t), gateway.LOCAL_TZ).strftime("%a %d %b %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def _age(t):
    """How long ago t was, for check: "40 min", "5 h", "2 d", or "?"."""
    try:
        return _span(time.time() - float(t))
    except (TypeError, ValueError, OverflowError):
        return "?"


def _span(s):
    """A duration in seconds, for check and posts: "40 min", "5 h", "2 d"."""
    m = max(0, int(s // 60))
    return f"{m} min" if m < 120 else f"{m // 60} h" if m < 2880 else f"{m // 1440} d"


def _stale(t, now=None):
    """Why a value fetched at t may no longer be served or kept, or "" while it may: fetched KEEP_MAX_S or more ago,
    t not a time, or more than CLOCK_SLACK_S ahead of the clock (a time that would otherwise never expire; an hour,
    so a fetch made before the clock was stepped back a few minutes still works, and expires that much later). Fails
    closed: anything it can't read is stale."""
    now = time.time() if now is None else now
    try:
        t = float(t)
    except (TypeError, ValueError, OverflowError):
        return "has no fetch time"
    if t != t:
        return "has no fetch time"
    if t - now > CLOCK_SLACK_S:
        return "has a fetch time ahead of the clock (the clock changed?)"
    if now - t >= KEEP_MAX_S:
        return f"is {KEEP_MAX_S // 3600} h or more old (no fetch has worked since)"
    return ""


def _expired(t, now=None):
    """True when _stale(t) says why: a value fetched at t is neither served nor kept."""
    return bool(_stale(t, now))


def read_cache():
    """CACHE_FILE as labgate-api --fetch-secrets wrote it (a dict), or a SecretUnavailable saying why none of it is used: not
    there (no fetch since the gateway started), not labgate-api's own regular file with mode 600, over CACHE_MAX, or
    not its JSON."""
    try:
        fd = os.open(CACHE_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return SecretUnavailable(f"not fetched since the gateway started ({UNIT})")
    except OSError as e:
        return SecretUnavailable(f"{CACHE_FILE} can't be read ({type(e).__name__}): not used")
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            return SecretUnavailable(f"{CACHE_FILE} isn't the gateway user's own file with mode 600: not used")
        data = f.read(CACHE_MAX + 1)
    if len(data) > CACHE_MAX:
        return SecretUnavailable(f"{CACHE_FILE} is over {CACHE_MAX // (1024 * 1024)} MiB: not used")
    try:
        c = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        c = None
    if not isinstance(c, dict) or c.get("version") != CACHE_VERSION or not isinstance(c.get("keys"), dict):
        return SecretUnavailable(f"{CACHE_FILE} isn't labgate's format: not used")
    return c


def _entry_current(e, ref):
    """True when the copy's entry e was fetched for ref under its source's current definition (def_hash)."""
    got = parse_reference(ref)
    return (isinstance(e, dict) and e.get("ref") == ref and got is not None
            and e.get("src") == def_hash(got[0]))


class Env(dict):
    """secrets.env's keys (load_env), every value literal, with the refs file's (boot: read_refs_file) over them. A
    key the refs file names comes from the fetch's copy (read_cache), never from its source: SecretUnavailable when
    the latest fetch didn't give it for that reference and that source definition. items() and values() give the raw
    text (the references, never a fetched value): only get() and [] read."""

    def __init__(self, *a, boot=None, **kw):
        super().__init__(*a, **kw)
        self._boot, self._shadowed, self._cache = {}, [], None
        for k, v in (boot or {}).items():
            if k in self:
                self._shadowed.append(k)
            dict.__setitem__(self, k, v)
            self._boot[k] = v

    def __getitem__(self, key):
        value = super().__getitem__(key)
        return self._fetched(key) if key in self._boot else value

    def get(self, key, default=None):
        return self[key] if key in self else default

    def boot_keys(self):
        """The refs file's references, fetched by the boot fetch, sorted."""
        return sorted(self._boot)

    def shadowed(self):
        """Keys in both secrets.env and the refs file (the refs file's is used), sorted."""
        return sorted(self._shadowed)

    def cache(self):
        """read_cache(), once per run."""
        if self._cache is None:
            self._cache = read_cache()
        return self._cache

    def fetched_at(self, key):
        """When the fetch's copy of key was read (its entry's time); only after self[key] worked."""
        return self.cache()["keys"][key].get("at")

    def _fetched(self, key):
        """The refs file's key from the fetch's copy, or SecretUnavailable: no usable copy, not fetched for the reference
        the refs file has now or its source's current definition, or its fetch failed. Never a source, never an older
        value."""
        c = self.cache()
        if isinstance(c, SecretUnavailable):
            raise SecretUnavailable(f"{key}: {c}")
        e = c["keys"].get(key)
        if not _entry_current(e, self._boot[key]):
            raise SecretUnavailable(f"{key}: not fetched for the secret-refs file's current reference and source "
                                    f"definition ({UNIT} runs at boot, when the file changes, and "
                                    "daily)")
        v = e.get("value")
        if e.get("status") != "ok" or not isinstance(v, str) or not v or not v.isprintable():
            why = "".join(ch for ch in str(e.get("error", "no value")) if ch.isprintable())[:300]
            raise SecretUnavailable(f"{key}: the fetch at {_when(e.get('at'))} failed: {why}")
        # Read time too, not only at the next fetch, for any copy: a kept one, or one no fetch has
        # replaced (the timer stopped). The entry's time and the copy's: either one stale refuses it.
        why = _stale(e.get("at")) or _stale(c.get("at"))
        if why:
            raise SecretUnavailable(f"{key}: the copy fetched {_when(e.get('at'))} {why}: not used until a fetch "
                                    "works")
        return v


def source_of(value):
    """The source's name in a reference, for messages ("?" when it names none)."""
    got = parse_reference(value)
    return got[0].name if got else "?"


def _resolves(host):
    """True when host resolves (any address), False on any resolver error. The resolver's own timeout bounds it."""
    try:
        return bool(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
    except (OSError, UnicodeError):
        return False


def wait_for_dns(hosts, clock=time.monotonic, sleep=time.sleep):
    """Wait until every one of hosts resolves, at most DNS_WAIT_S in all. True when they do, False when not in time; the
    unit's journal gets a line either way when it had to wait. It only delays the fetch, never skips it. clock and
    sleep are the tests'."""
    start = clock()
    for host in hosts:
        while not _resolves(host):
            waited = clock() - start
            if waited >= DNS_WAIT_S:
                print(f"{gateway.PROG}: --fetch-secrets: {host} didn't resolve within {DNS_WAIT_S} s; fetching anyway")
                return False
            sleep(min(DNS_POLL_S, max(0.0, DNS_WAIT_S - waited)))
    waited = clock() - start
    if waited >= 1:
        print(f"{gateway.PROG}: --fetch-secrets: waited {int(waited)} s for {', '.join(hosts)} to resolve")
    return True


def fetch_secrets():
    """labgate-api --fetch-secrets, the boot unit's (as the gateway user: at boot, when REFS_FILE changes,
    daily): each of the refs file's references read once from its source into CACHE_FILE, written whole (a key that
    failed has no value in it, so no earlier value survives). One exception (by design): when every
    read failed (an outage, a rate limit, a broken token) and the copy has a working value for a current reference,
    that copy's keys and times are kept as they are, with the failed run recorded beside them ("failed", for check),
    rather than leaving every key without a value, but only while that value was fetched less than KEEP_MAX_S (48 h)
    ago: past that the copy is dropped as if there were none, posted once as a security refusal (the
    token stays a kill switch); some keys failing alone (a deleted or moved item) is written as above. Posts to
    the alerts channel when a key fails, or every read did (again only when what fails changes), once when all work
    again, and each time a run that failed, or a stop that left no copy, ends before writing one (_post_unwritten;
    not a stop while it reads REFS_FILE, which changes nothing). Exit 1 when any key failed (the unit retries, backing
    off).
    Refused through labgate-ssh: no client starts a fetch. No REFS_FILE: removes any copy left and does nothing else."""
    if gateway.restricted():   # defence in depth: cli.main refuses it through labgate-ssh before it gets here
        policy.refuse("fetch-secrets-restricted", f"{gateway.PROG}: --fetch-secrets is for {UNIT} only")
    # systemd stops a fetch that runs past TimeoutStartSec (or a restart, a stop) with SIGTERM; a hangup sends SIGHUP,
    # Ctrl-C SIGINT. Each becomes an exception here (STOP_SIGNALS), so the cleanup runs (Python's default would end
    # the run without it): the running source's process group is killed (_collect), and the reads that finished are
    # written as any run's, the ones not reached as errors (so a stopped run never leaves a stale copy looking
    # current), then the stop is posted with them. A stop before any read leaves the copy as it was. Not covered:
    # SIGKILL (the unit's KillMode=control-group kills the sources with it, as they're in its cgroup), and a source
    # tool that leaves both its process group and the cgroup (docs/threat-model.md).
    class Stopped(SystemExit):
        pass

    stopping = []   # set by the first stop: any later one (SIGHUP after SIGTERM, say) returns without raising

    def stop(signum, _):
        signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)   # one stop: no second can cut the cleanup short
        if stopping:
            return
        stopping.append(signum)
        e = Stopped(f"{gateway.PROG}: --fetch-secrets: stopped ({signal.Signals(signum).name})")
        e.signame = signal.Signals(signum).name
        raise e
    for s in STOP_SIGNALS:
        signal.signal(s, stop)
    with contextlib.suppress(ValueError, OSError):   # no core of this process either: it holds tokens and values
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        _refuse_legacy()
        refs = read_refs_file() or {}
    except Stopped:   # nothing read or changed yet
        raise
    except BaseException:
        _post_unwritten("a file with the secret-refs file's old name (hl-keys) is still there" if _legacy_left() else
                        "the secret-refs file can't be used", FIX)
        raise
    if not refs:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(CACHE_FILE)
        print(f"{gateway.PROG}: no references in the secret-refs file: nothing to fetch")
        return 0
    hosts = sorted({s.wait_for for s, _ in map(parse_reference, refs.values()) if s.wait_for})
    if hosts:
        try:
            wait_for_dns(hosts)
        except Stopped as s:   # no read has run: the copy stays as it was. Posted every time, as one in the reads is
            policy.post_or_spool(
                f":warning: {gateway.GW}: the secrets fetch was stopped ({s.signame}) while waiting for "
                f"{policy.slack_text(', '.join(hosts))} to resolve, before any read, so any copy there was is left as it "
                f"was. Is {UNIT}'s TimeoutStartSec long enough for the wait (up to about {DNS_WAIT_S} s) and its sources? "
                f"`{gateway.hint('log_unit', unit=UNIT)}`")
            sys.exit(f"{s.code} while waiting for DNS, any copy left as it was")
    keep, expired, failing = None, False, ("secrets.env, or a key in it, can't be used", FIX)
    try:   # any way out before the new copy is in place removes the old one (but a stop's, above): no older value
        env = load_env()
        failing = ("an unexpected error",)
        prev = read_cache()
        was = {} if isinstance(prev, SecretUnavailable) else {
            k: str(e.get("error")) for k, e in prev["keys"].items() if isinstance(e, dict) and e.get("status") != "ok"}
        failed = None if isinstance(prev, SecretUnavailable) else prev.get("failed")
        if isinstance(failed, dict) and isinstance(failed.get("errors"), dict):
            was = {str(k): str(v) for k, v in failed["errors"].items()}   # a kept copy's failed run
        # What a run whose every read fails keeps: the copy's entries for the references the refs file has now, under
        # the sources' current definitions (a key removed or pointed elsewhere since isn't kept), when one of them has
        # a working value fetched less than KEEP_MAX_S ago, by its own time and the copy's. Past that the copy has
        # expired: dropped, as with no copy, and posted once (below).
        now = time.time()
        keep = None if isinstance(prev, SecretUnavailable) else {
            k: e for k, e in prev["keys"].items() if k in refs and _entry_current(e, refs[k])}
        had = any(e.get("status") == "ok" for e in (keep or {}).values())
        if keep and _expired(prev.get("at"), now):
            keep = {}
        keep = {k: e for k, e in (keep or {}).items() if e.get("status") != "ok" or not _expired(e.get("at"), now)}
        if not any(e.get("status") == "ok" for e in keep.values()):
            keep = None
        expired = had and not keep   # one assignment: a stop before it posts nothing
        out = {"version": CACHE_VERSION, "at": now, "keys": {}}
        stopped = None
        # The reads. The signal handling around them (here and in _collect) assumes no other thread is alive while
        # they run: nothing may post to Slack (common.Slack's thread) before them, which is why cli skips
        # plugins_report for --fetch-secrets and every post here comes after, or ends the run.
        try:
            try:
                for k, ref in sorted(refs.items()):
                    src, _ = parse_reference(ref)
                    token = dict.get(env, src.token, "") if src.token else ""
                    entry = {"ref": ref, "src": def_hash(src), "at": now}
                    try:
                        out["keys"][k] = {**entry, "status": "ok", "value": read_value(k, ref, token)}
                    except SecretUnavailable as e:
                        out["keys"][k] = {**entry, "status": "error", "error": str(e)}
            finally:   # blocked before leaving: a stop from here on is caught just below, never by the outer handler
                signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
        except Stopped as s:   # the reads so far stand; the rest are errors, written and posted below
            stopped = s
        for s in STOP_SIGNALS:   # from here on a stop waits: the write and the posts are short, and must happen
            signal.signal(s, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, STOP_SIGNALS)   # any pending one is ignored now
        read = len(out["keys"])
        for k, ref in sorted(refs.items()):
            if k not in out["keys"]:   # only after a stop
                src, _ = parse_reference(ref)
                out["keys"][k] = {"ref": ref, "src": def_hash(src), "at": now, "status": "error",
                                  "error": f"the fetch was stopped ({stopped.signame}) before reading it"}
        if any(e["status"] == "ok" for e in out["keys"].values()):
            expired = False   # a source works: this run's copy replaces the old one
        errors = {k: e["error"] for k, e in out["keys"].items() if e["status"] != "ok"}
        kept = None
        if len(errors) == len(refs) and keep:   # every read failed: the copy kept, its entries and times as they
            kept = prev                          # were, the failed run beside
            out = {"version": CACHE_VERSION, "at": prev.get("at"), "keys": keep, "failed": {"at": now, "errors": errors}}
        d = os.path.dirname(CACHE_FILE)
        failing = (f"{CACHE_FILE} can't be written",)
        try:
            fd, tmp = tempfile.mkstemp(dir=d, prefix=".secrets.")   # mode 600
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(out, f, ensure_ascii=False)
                os.replace(tmp, CACHE_FILE)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
        except OSError as e:   # no RuntimeDirectory (not run by the unit): nothing written, the calls stay refused
            sys.exit(f"{gateway.PROG}: --fetch-secrets: can't write {CACHE_FILE} ({type(e).__name__}); "
                     f"{UNIT} makes {d}")
    except Stopped as s:   # before any read finished (or while writing): nothing new learned
        if not keep:
            with contextlib.suppress(OSError):
                os.unlink(CACHE_FILE)   # first: a post is a network call, and SIGKILL may follow
            if expired:   # this run would have dropped it: say so, as below
                _post_expired(prev, refs, {})
            else:
                _post_unwritten(f"it was stopped ({s.signame}) before any read")
            sys.exit(f"{s.code}, no copy left")
        sys.exit(f"{s.code}, the copy fetched {_when(prev.get('at'))} left as it was")
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(CACHE_FILE)
        _post_unwritten(*failing)
        raise
    if kept:   # the unit's journal: names and outcomes, never a value
        print(f"{gateway.PROG}: every secret-source read failed; kept the copy fetched {_when(kept.get('at'))}")
        for k, why in sorted(errors.items()):
            print(f"{gateway.PROG}: {k} error: {why}")
    for k, e in [] if kept else sorted(out["keys"].items()):
        print(f"{gateway.PROG}: {k} " + ("ok" if e["status"] == "ok" else f"error: {e['error']}"))
    if expired:
        _post_expired(prev, refs, errors)
    elif stopped:   # every time: a fetch that keeps being stopped (a TimeoutStartSec too short) must be seen
        lines = "\n".join(policy.slack_text(f"{k}: {v}") for k, v in sorted(errors.items()))
        policy.post_or_spool(
            f":warning: {gateway.GW}: the secrets fetch was stopped ({stopped.signame}) after {read} of {len(refs)} "
            "reads, so the calls that need these keys are refused until a fetch works"
            + (f" (every finished read failed too, so the copy fetched {_when(kept.get('at'))} is kept until it "
               f"expires)" if kept else "")
            + f":\n```{lines}```\nIs {UNIT}'s TimeoutStartSec long enough for its sources? "
            f"`{gateway.hint('log_unit', unit=UNIT)}`")
    elif kept and errors != was:
        lines = "\n".join(policy.slack_text(f"{k}: {v}") for k, v in sorted(errors.items()))
        served = sorted(k for k, e in out["keys"].items() if e.get("status") == "ok")
        still = sorted(set(refs) - set(served))
        until = min([float(kept["at"])] + [float(out["keys"][k]["at"]) for k in served]) + KEEP_MAX_S
        policy.post_or_spool(
            f":warning: {gateway.GW}: every secret-source read failed (an outage, a rate limit or a token?), so the "
            f"copy fetched {_when(kept.get('at'))} was kept: the calls that need {', '.join(served)} keep "
            f"working on it until a fetch works or it expires at {_when(until)} ({KEEP_MAX_S // 3600} h after it was "
            f"fetched; then they're refused)"
            + (f" ({', '.join(still)} still refused: no value in that copy)" if still else "")
            + f", and a value rotated since then isn't picked up:\n```{lines}```\n{UNIT} "
            f"tries again in 5 minutes, then less often (at most 2 hours apart): "
            f"`{gateway.hint('log_unit', unit=UNIT)}`")
    elif errors and errors != was:
        lines = "\n".join(policy.slack_text(f"{k}: {v}") for k, v in sorted(errors.items()))
        policy.post_or_spool(
            f":warning: {gateway.GW}: secret-source keys not fetched, so the calls that need them are refused until a "
            f"fetch works (no older value is used):\n```{lines}```\n{UNIT} tries again in 5 "
            f"minutes, then less often (at most 2 hours apart), daily and at each change of "
            f"the secret-refs file: `{gateway.hint('log_unit', unit=UNIT)}`")
    elif was and not errors:
        policy.post_or_spool(
            f":white_check_mark: {gateway.GW}: secret-source keys fetched again: {', '.join(sorted(refs))}")
    if stopped:
        sys.exit(f"{stopped.code} after {read} of {len(refs)} reads; " + (
            f"the copy fetched {_when(kept.get('at'))} kept" if kept else "the reads so far written, the rest refused"))
    return 1 if errors else 0


FIX = "Every call is refused until that's fixed"   # load_env refuses them for the same file


def _post_unwritten(why, effect=None):
    """The post for a run that ended before it could write the copy: every time, as a stop is, since nothing
    records that it was posted. why is fixed text: the run's own message can quote a bad line, so it goes only to the
    unit's journal; stops are ignored from here (the post is short), so that message is the one the run ends with.
    effect: what it means for calls, when it isn't about the copy."""
    for s in STOP_SIGNALS:
        signal.signal(s, signal.SIG_IGN)
    effect = effect or ("The earlier copy is still there" if os.path.lexists(CACHE_FILE) else
            "No copy is left, so calls that need its keys are refused until a fetch works")
    policy.post_or_spool(
        f":warning: {gateway.GW}: the secrets fetch failed before it could write a new copy: {policy.slack_text(why)}. "
        f"{effect}. The reason: `{gateway.hint('log_unit', unit=UNIT)}`")


def _post_expired(prev, refs, errors):
    """The kept copy expired (KEEP_MAX_S): the journal line and one ⛔ post to the alerts channel, a
    security refusal. Posted with post_or_spool, not grouped: it's once per expiry (the next run has no working value
    to drop), and the calls refused since the 48 h mark (secret-unavailable) keep the "refused" group's window open,
    so grouped would fold it into a count."""
    print(f"{gateway.PROG}: the copy fetched {_when(prev.get('at'))} is {KEEP_MAX_S // 3600} h or more old with "
          "no fetch working since: dropped")
    lines = "\n".join(policy.slack_text(f"{k}: {v}") for k, v in sorted(errors.items()))
    if policy.post_or_spool(
            f":no_entry: {gateway.GW}: the secrets copy fetched {_when(prev.get('at'))} expired "
            f"({KEEP_MAX_S // 3600} h with no fetch working since: a revoked or expired token, or a long outage?), so "
            f"it's dropped and {gateway.GW} now refuses {', '.join(sorted(refs))} (secret-unavailable) until a fetch "
            f"works" + (f":\n```{lines}```\n" if lines else ". ") + f"{UNIT} tries again, at most 2 hours "
            f"apart: `{gateway.hint('log_unit', unit=UNIT)}`") == "lost":
        print(f"{gateway.PROG}: the expiry couldn't be posted or spooled (unreported)")


def setkey_names():
    """SETKEY_KEYS_FILE's names (the setkey-keys file), or None when there's no file
    (any name). A file that can't be read, or is over SETKEY_KEYS_MAX (cut short, its last name could be another
    key's), gives no name (fail closed)."""
    try:
        with open(SETKEY_KEYS_FILE) as f:
            text = f.read(SETKEY_KEYS_MAX + 1)
        return {n for n in text.split() if KEY_NAME.fullmatch(n)} if len(text) <= SETKEY_KEYS_MAX else set()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        return set()


def source_keys():
    """SOURCE_KEYS_FILE's names (the source-keys file, which --import-keys writes): the keys a secret source delivers,
    which setkey and delkey refuse. No file: none. A file that can't be read, or is over SOURCE_KEYS_MAX (a list cut
    short would let setkey take a delivered key), gives None, and setkey and delkey refuse every name (fail
    closed)."""
    try:
        with open(SOURCE_KEYS_FILE) as f:
            text = f.read(SOURCE_KEYS_MAX + 1)
        if len(text) > SOURCE_KEYS_MAX:
            return None
        return {n for n in text.split() if KEY_NAME.fullmatch(n)}
    except FileNotFoundError:
        return set()
    except (OSError, UnicodeDecodeError):
        return None


def source_check(env):
    """check's lines for the secret sources: the refs file's references from the fetch's copy, no source run: when
    the last fetch ran, then each key's fetch time or why it can't be used (a key secrets.env also has refuses every
    call in load_env). No lines on a gateway with no refs file. Never a value."""
    boot = env.boot_keys() if isinstance(env, Env) else []
    if not boot:
        return []
    lines = []
    c = env.cache()
    lines.append(f"secrets fetch: {c}" if isinstance(c, SecretUnavailable) else
                 f"secrets fetch {_when(c.get('at'))} ({UNIT})")
    failed = c.get("failed") if isinstance(c, dict) else None
    if isinstance(failed, dict):   # every read of a later run failed, so this copy was kept
        # The times a served value depends on, as the ⚠️ post's and the calls' checks: the copy's and each
        # working entry's; the first stale one, else the oldest
        ats = [c.get("at")] + [e.get("at") for k, e in c["keys"].items()
                               if k in boot and isinstance(e, dict) and e.get("status") == "ok"]
        why = next((_stale(t) for t in ats if _stale(t)), "")
        head = (f"secrets warning: every read failed at {_when(failed.get('at'))}, so the copy fetched "
                f"{_when(c.get('at'))} ")
        if why:
            lines.append(head + f"was kept, but it {why}: expired, its keys refused until a fetch works")
        else:
            at = min(float(t) for t in ats)
            lines.append(head + f"is kept ({_age(at)} old, expires {_when(at + KEEP_MAX_S)}, in "
                         f"{_span(at + KEEP_MAX_S - time.time())}) until a fetch works")
    for k in boot:
        try:
            env[k]
            lines.append(f"secret {k} ok, fetched {_when(env.fetched_at(k))} (from "
                         f"{source_of(dict.get(env, k))}, at boot)")
        except SecretUnavailable as e:
            lines.append(f"secret error: {e}")
    return lines
