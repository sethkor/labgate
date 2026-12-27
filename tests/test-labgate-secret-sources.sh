#!/usr/bin/env bash
# labgate's secret sources (docs/design.md "Secret sources"): labgate.yaml's secret_sources, the secret-refs file's
# <source>:<ref> lines read by the boot fetch (--fetch-secrets) with each source's command (its token only in the
# child's environment) into the tmpfs copy, with its 48-hour limit, and calls reading that copy. secrets.env's values
# are always literal: a reference there refuses every call, as the old hl-keys file does. A fake source (a Python
# script) stands in for every manager's CLI: it records its arguments, environment and pid and answers by the token
# and the reference it's given. 1Password is one source among others here, as in the docs.
# Device calls go to a patched http.rest: no network. Run: tests/test-labgate-secret-sources.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
S=
trap 'rm -rf "$T" ${S:+"$S"}' EXIT
# The programs live under S: labgate runs a source's program only where every directory above it is root's or ours
# and not writable by group or other (sticky ones such as /tmp included), so not under mktemp's. S is made in the
# first such directory this user can write to.
base=$(python3 -I -c '
import os, pwd, sys
def safe(d):
    while True:
        st = os.stat(d)
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            return False
        if os.path.dirname(d) == d:
            return True
        d = os.path.dirname(d)
for d in (pwd.getpwuid(os.geteuid()).pw_dir, os.environ.get("HOME", ""), os.getcwd(), "/var/lib", "/root"):
    if d and os.path.isdir(d) and os.access(d, os.W_OK) and safe(os.path.realpath(d)):
        print(os.path.realpath(d)); sys.exit(0)
sys.exit("no directory with safe parents to put the test programs in")') || exit 1
S=$(mktemp -d "$base/.labgate-test.XXXXXX") && chmod 700 "$S" || exit 1

# The fake source. Its environment is labgate's fixed one, so where it logs is written into it here, not passed. Its
# interpreter by full path: a wrapper on PATH (macOS's xcrun one) would add variables of its own to what it logs.
PY=$(command -v python3)
cat > "$S/fake-source" <<EOF
#!$PY -I
import json, os, sys, time
with open("$T/src.log", "a") as f:
    f.write(json.dumps({"argv": sys.argv, "env": dict(os.environ), "cwd": os.getcwd(), "pid": os.getpid()}) + "\n")
tok = os.environ.get("OP_SERVICE_ACCOUNT_TOKEN") or os.environ.get("FAKE_TOKEN") or ""
ref = sys.argv[2] if sys.argv[1:2] == ["decrypt"] else sys.argv[-1]
if tok.startswith("tok_slow"):
    time.sleep(30)
if tok.startswith("tok_linger"):   # answers and exits, but a child of its own keeps stdout open
    if os.fork() == 0:
        with open("$T/linger.pid", "w") as f:
            f.write(str(os.getpid()))
        time.sleep(60)
        os._exit(0)
    sys.stdout.write("s3cret-pve"); sys.stdout.flush(); os._exit(0)
if tok.startswith("tok_daemon"):   # answers and exits; a child of its own closes its output and stays behind
    if os.fork() == 0:
        for fd in (0, 1, 2):
            os.close(fd)
        with open("$T/daemon.pid", "w") as f:
            f.write(str(os.getpid()))
        time.sleep(60)
        os._exit(0)
    time.sleep(0.3)   # the child has its pid written
    sys.stdout.write("s3cret-pve"); sys.stdout.flush(); os._exit(0)
if tok.startswith("tok_bad"):
    sys.stderr.write("some warning first\n[ERROR] 2026/11/16 10:00:00 authorization failed for " + tok
                     + " (tok_abcdefghijklmnopqrstuvwxyz0123456789) LEAKME-s3cret-in-stderr '" + ref + "'\nmore\n")
    sys.exit(1)
if tok.startswith("tok_nonutf8"):
    sys.stdout.buffer.write(b"\xff\xfe"); sys.exit(0)
if tok.startswith("tok_big"):
    sys.stdout.write("x" * (65 * 1024)); sys.exit(0)
if tok.startswith("tok_noisy"):
    sys.stderr.write("e" * 200000 + "\n"); sys.exit(1)
if ref == "sigblk":   # the signals blocked in this process as it started (Linux): its value
    blk = [l.split()[1] for l in open("/proc/self/status") if l.startswith("SigBlk:")]
    sys.stdout.write("sigblk-" + blk[0]); sys.exit(0)
if ref.startswith("big/"):   # a value of the largest size, every character one JSON escapes
    sys.stdout.write('"' * (64 * 1024)); sys.exit(0)
values = {"op://Vault/pve item/credential": "s3cret-pve", "op://Vault/pbs/credential": "s3cret-pbs",
          "op://Vault/hass/token": "s3cret-hass", "op://Vault/empty/x": "", "op://Vault/multi/x": "s3cret-pve\r\nX: y",
          "op://Vault/nl/x": "s3cret-nl\n", "op://Vault/gh/token": "s3cret-gh", "op://Vault/gh2/token": "s3cret-gh2",
          "op://Vault/mail item/password": "s3cret-mail", "secret/labgate/pbs": "s3cret-vault",
          "/etc/labgate/creds/pbs.cred": "s3cret-creds"}
if ref in values:
    sys.stdout.write(values[ref]); sys.exit(0)
sys.stderr.write("[ERROR] 2026/11/16 10:00:00 could not read secret '" + ref + "': isn't an item\n")
sys.exit(1)
EOF
chmod 755 "$S/fake-source"

HOME=$T timeout 600 python3 -I - "$PWD/tests" "$T" "$S" <<'PY'
import contextlib, functools, io, json, os, shutil, signal, stat, subprocess, sys, time
sys.dont_write_bytecode = True
TESTS, T, S = sys.argv[1:4]
sys.path.insert(0, TESTS)
import labgatecore, stubhttp
FAKE = os.path.join(S, "fake-source")
YAML = stubhttp.with_urls({}) + f"""
secret_sources:
  1password:                    # how we run ours; here the fake answers as op would
    command: [{FAKE}, read, --no-newline, '{{ref}}']
    token: OP_SERVICE_ACCOUNT_TOKEN
    env_prefix: OP_
    env: {{OP_CACHE: 'false', OP_BIOMETRIC_UNLOCK_ENABLED: 'false'}}
    ref_spaces: 'true'
  vault:                        # its token under another variable's name; references narrowed by a pattern
    command: [{FAKE}, kv, get, -field=value, '{{ref}}']
    token: VAULT_GW_TOKEN
    token_env: FAKE_TOKEN
    timeout: 5
    ref_pattern: 'secret/labgate/[a-z]+'
  creds:                        # no token (systemd-creds' kind)
    command: [{FAKE}, decrypt, '{{ref}}', '-']
"""
hl = labgatecore.load(stubhttp.install(os.path.join(T, "gw"), {}, YAML), "hl")
from labgate import certs, cli, gateway, http, policy, secrets
fails = 0
def check(name, cond, got=""):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"\n     got: {str(got)[:600]}")); fails += 0 if cond else 1
check("labgate.yaml with secret_sources loads", gateway.CONFIG_ERROR is None and list(secrets.SOURCES)
      == ["1password", "vault", "creds"], gateway.CONFIG_ERROR)
gateway.SECRETS = os.path.join(T, "secrets.env")
gateway.TARGETS_FILE = os.path.join(T, "no-targets")
secrets.REFS_FILE = os.path.join(T, "secret-refs")
secrets.LEGACY_KEYS_FILE = os.path.join(T, "hl-keys")
secrets.SETKEY_KEYS_FILE = os.path.join(T, "setkey-keys")
os.makedirs(os.path.join(T, "run"), mode=0o700)
secrets.CACHE_FILE = os.path.join(T, "run", "secrets")
gateway.NOTIFIER = "slack"   # the tests' labgate.yaml has notify: none; refusals and fetch posts are checked here
posts = []
policy.grouped = lambda kind, text, item=None: posts.append(text) or "posted"   # no 5-minute grouping
policy.post_or_spool = lambda text: posts.append(text) or "posted"
certs.cert_statuses = lambda env, now: []
calls = []
def rest(base, headers, unwrap, ctx, method, path, body, timeout=None, redirects=False):
    calls.append((base, headers, method, path)); return 200, {"answer": 1}
http.rest = rest
AUDIT = os.path.join(T, "audit.log")
os.environ["HL_AUDIT_FILE"] = AUDIT
GOOD = "tok_goodTOKENabcdefghijklmnopqrstuvwxyz0123456789"
BAD = "tok_badTOKENzyxwvutsrqponmlkjihgfedcba9876543210"
VALUES = ("s3cret-pve", "s3cret-pbs", "s3cret-hass", "s3cret-gh", "s3cret-gh2", "s3cret-mail", "s3cret-vault",
          "s3cret-creds", "LEAKME")
DEVICE = {"HL_TARGETS": "pve pbs hass", "HASS_TOKEN": "h", "PVE_TOKEN_ID": "c@pve!x", "PVE_TOKEN_SECRET": "p",
          "PBS_TOKEN_ID": "c@pbs!x", "PBS_TOKEN_SECRET": "b"}
def write(path, text, mode=0o600):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
    os.chmod(path, mode)
def write_secrets(kv):
    write(gateway.SECRETS, "".join(f"{k}={v}\n" for k, v in kv.items()))
def refs(kv):
    if kv is None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(secrets.REFS_FILE)
    else:
        write(secrets.REFS_FILE, "".join(f"{k}={v}\n" for k, v in kv.items()), 0o644)
def srclog():
    try:
        return [json.loads(l) for l in open(os.path.join(T, "src.log"))]
    except FileNotFoundError:
        return []
def envkeys(r):   # macOS adds __CF_USER_TEXT_ENCODING to every process's environment itself
    return sorted(k for k in r["env"] if k != "__CF_USER_TEXT_ENCODING")
def argvs():
    return [r["argv"][1:] for r in srclog()]
def cache():
    with open(secrets.CACHE_FILE, encoding="utf-8") as f:
        return json.load(f)
def alive(pid):
    """True while pid runs (a zombie waiting for a parent that doesn't reap, a container's init, counts as gone)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(st) and not st.startswith("Z")
def run(*args, restricted=True, role="agent"):
    calls.clear(); posts.clear()
    for f in ("src.log", "audit.log"):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(T, f))
    for k in ("HL_RESTRICTED", "HL_ROLE"):
        os.environ.pop(k, None)
    if restricted:
        os.environ.update(HL_RESTRICTED="1", HL_ROLE=role)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.run(list(args))
        except SystemExit as e:
            rc = e.code if isinstance(e.code, int) else str(e.code)
    text = out.getvalue() + err.getvalue() + (rc if isinstance(rc, str) else "")
    try:
        log = open(AUDIT).read()
    except FileNotFoundError:
        log = ""
    return rc, text, log
def fetch():
    return run("--fetch-secrets", restricted=False)
def leaks(*texts, token=GOOD):
    """Any value, the token or the source's error text in what labgate-api printed, logged or posted."""
    blob = "\n".join(texts) + "\n".join(posts)
    return [s for s in VALUES + (token,) if s in blob]
def auth():
    return calls[0][1].get("Authorization") if calls else None
BOOT = {k: v for k, v in DEVICE.items() if k != "PVE_TOKEN_SECRET"}   # PVE_TOKEN_SECRET from the refs file
def one(ref, token=GOOD, key="OP_SERVICE_ACCOUNT_TOKEN"):
    """A fetch of PVE_TOKEN_SECRET=ref with that token, then a pve call: (fetch rc, fetch output, the entry, call)."""
    write_secrets({**BOOT, key: token})
    refs({"PVE_TOKEN_SECRET": ref})
    rc, out, _ = fetch()
    try:
        entry = cache()["keys"].get("PVE_TOKEN_SECRET")
    except (OSError, ValueError):
        entry = None
    runs = srclog()
    return rc, out, entry, runs, run("pve", "GET", "/version")

# --- no refs file: no source ever runs, as before -------------------------------------------------------------------
refs(None); write_secrets(DEVICE)
rc, out, log = run("pve", "GET", "/version")
check("no refs file: a literal key is used as before, no source runs",
      rc == 0 and auth() == "PVEAPIToken=c@pve!x=p" and srclog() == [] and "secret:" not in log, (out, calls))
rc, out, log = run("check")
check("no refs file: check prints no secret lines", "secret" not in out and srclog() == [], out)
check("no refs file: load_env gives every literal unchanged", dict(secrets.load_env()) == DEVICE
      and secrets.load_env().boot_keys() == [])
write(secrets.CACHE_FILE, '{"version": 2, "at": 0, "keys": {}}')
rc, out, log = fetch()
check("no refs file: --fetch-secrets runs no source and removes a copy left from before",
      rc == 0 and srclog() == [] and not os.path.exists(secrets.CACHE_FILE) and "nothing to fetch" in out, out)
check("no setkey-keys: setkey takes any name", secrets.setkey_names() is None)

# --- secrets.env is literal only; a reference there, or the old hl-keys file, refuses every call ----------------------
def all_refused(name, rc, out, log, why):
    check(f"{name}: refused, nothing sent, no source run", rc == 3 and calls == [] and why in out and srclog() == [],
          (rc, out))
    check(f"{name}: logged and posted as secret-unavailable", "reason=secret-unavailable" in log
          and any("refused `secret-unavailable`" in p for p in posts), (log, posts))
write_secrets({**DEVICE, "PBS_TOKEN_SECRET": "op://Vault/pbs/credential"})
for args in (("pve", "GET", "/version"), ("hass", "GET", "/states"), ("check",)):
    all_refused(f"secrets.env op:// value ({args[0]})", *run(*args), "secrets.env's PBS_TOKEN_SECRET holds a reference")
rc, out, log = run("pve", "GET", "/version")
check("secrets.env op:// value: the message points at the secret-refs file and delkey",
      "secret-refs" in out and "delkey PBS_TOKEN_SECRET" in out, out)
write_secrets({**DEVICE, "PBS_TOKEN_SECRET": "1password:op://Vault/pbs/credential", "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
all_refused("secrets.env <source>: value", *run("pve", "GET", "/version"), "holds a reference")
write_secrets({**DEVICE, "PVE_TOKEN_SECRET": "nosuch:x"})
rc, out, log = run("pve", "GET", "/version")
check("secrets.env: a value naming no defined source is the key itself", rc == 0 and auth() == "PVEAPIToken=c@pve!x=nosuch:x",
      (out, calls))
write_secrets(DEVICE)
write(secrets.LEGACY_KEYS_FILE, "PVE_TOKEN_SECRET=op://Vault/pve/credential\n", 0o644)
for args in (("pve", "GET", "/version"), ("check",)):
    all_refused(f"hl-keys present ({args[0]})", *run(*args), "hl-keys exists: that's the secret-refs file's old name")
rc, out, log = fetch()
check("hl-keys present: the fetch refuses too, no source run, any copy removed", rc not in (0, 1) and "hl-keys exists" in out
      and srclog() == [] and not os.path.exists(secrets.CACHE_FILE), out)
check("hl-keys present: the fetch's post says so, not that the refs file is at fault", len(posts) == 1
      and "old name (hl-keys) is still there" in posts[0] and "can't be used" not in posts[0], posts)
os.unlink(secrets.LEGACY_KEYS_FILE)
rc, out, log = run("pve", "GET", "/version")
check("hl-keys removed: calls work again", rc == 0, out)

# --- the fetch runs each command as labgate.yaml has it; the token only in the child's environment ---------------
rc, out, entry, runs, (crc, cout, clog) = one("1password:op://Vault/pve item/credential")
check("fetch: the call gets the source's value from the copy", rc == 0 and crc == 0
      and auth() == "PVEAPIToken=c@pve!x=s3cret-pve" and srclog() == [], (out, cout, calls))
check("fetch: one run, the command as labgate.yaml has it, the reference one whole argument",
      [r["argv"][1:] for r in runs] == [["read", "--no-newline", "op://Vault/pve item/credential"]], runs)
check("fetch: the token is never in the child's argv", runs and all(GOOD not in " ".join(r["argv"]) for r in runs))
check("fetch: the child's environment is the fixed one, the source's env: lines and the token, nothing else",
      runs and envkeys(runs[0]) == sorted(["PATH", "HOME", "TMPDIR", "LANG", "OP_CACHE", "OP_BIOMETRIC_UNLOCK_ENABLED",
                                           "OP_SERVICE_ACCOUNT_TOKEN"])
      and runs[0]["env"]["OP_SERVICE_ACCOUNT_TOKEN"] == GOOD and runs[0]["env"]["PATH"] == "/usr/bin:/bin"
      and runs[0]["env"]["OP_CACHE"] == "false", runs)
check("fetch: HOME and the cwd were a throwaway directory, gone after",
      runs and os.path.realpath(runs[0]["env"]["HOME"]) == os.path.realpath(runs[0]["cwd"])
      and not os.path.exists(runs[0]["env"]["HOME"]))
check("fetch: labgate-api's own environment never gets the token", GOOD not in "".join(os.environ.values()))
rc, out, log = fetch()
check("fetch: each read is an audit line (role secrets-fetch, the source, the key's name), never the value or token",
      "role=secrets-fetch target=secret:1password method=READ path=PVE_TOKEN_SECRET status=ok" in log
      and "s3cret" not in log and GOOD not in log, log)
check("fetch: the copy's entry has the reference and its source definition's hash, never the token",
      entry and entry["ref"] == "1password:op://Vault/pve item/credential"
      and entry["src"] == secrets.def_hash(secrets.SOURCES["1password"]) and GOOD not in json.dumps(cache()), entry)
rc, out, entry, runs, (crc, cout, clog) = one("vault:secret/labgate/pbs", key="VAULT_GW_TOKEN")
check("token_env: the token under the source's variable only, not its secrets.env name",
      rc == 0 and entry["value"] == "s3cret-vault" and runs[0]["env"].get("FAKE_TOKEN") == GOOD
      and "VAULT_GW_TOKEN" not in runs[0]["env"] and "OP_SERVICE_ACCOUNT_TOKEN" not in runs[0]["env"], runs)
rc, out, entry, runs, (crc, cout, clog) = one("creds:/etc/labgate/creds/pbs.cred")
check("no token: the source runs with the fixed environment only, the reference in its place",
      rc == 0 and entry["value"] == "s3cret-creds" and runs[0]["argv"][1:] == ["decrypt", "/etc/labgate/creds/pbs.cred", "-"]
      and envkeys(runs[0]) == ["HOME", "LANG", "PATH", "TMPDIR"], runs)
rc, out, entry, runs, _ = one("1password:op://Vault/nl/x")
check("one line break at the end of an answer is dropped", rc == 0 and entry["value"] == "s3cret-nl", entry)

# --- fail closed: the key gets no value, its calls are refused, and nothing of the source's text leaves the journal --
def failed(name, got, why, token=GOOD, detail=None):
    rc, out, entry, runs, (crc, cout, clog) = got
    check(f"fail closed: {name}: the fetch exits 1, the key has no value, a fixed reason",
          rc == 1 and entry and entry["status"] == "error" and "value" not in entry and entry["error"] == why, (out, entry))
    check(f"fail closed: {name}: the call refused, nothing sent, posted",
          crc == 3 and calls == [] and f"PVE_TOKEN_SECRET: the fetch at " in cout and why in cout
          and "reason=secret-unavailable" in clog, (cout, clog))
    blob = json.dumps(cache()) + cout + "".join(posts)
    check(f"fail closed: {name}: no value, token or source text in the refusal, the copy or the posts",
          not leaks(blob, token=token) and "could not read" not in blob and "authorization" not in blob, blob[:400])
    if detail:
        check(f"fail closed: {name}: the source's error line in the journal (the fetch's own output) only",
              detail in out and token not in out, out)
write_secrets({**BOOT, "OP_SERVICE_ACCOUNT_TOKEN": GOOD}); refs({"PVE_TOKEN_SECRET": "1password:op://Vault/pve item/credential"})
write_secrets(BOOT)
rc, out, _ = fetch()
check("fail closed: no token: the source isn't even run", srclog() == [] and cache()["keys"]["PVE_TOKEN_SECRET"]["error"]
      == "1password: no OP_SERVICE_ACCOUNT_TOKEN in secrets.env", (out, cache()))
failed("the source exits non-zero, its stderr holding secret-like text and the reference",
       one("1password:op://Vault/pve item/credential", BAD), "1password: exit status 1", BAD,
       detail="authorization failed for … (…) LEAKME-s3cret-in-stderr")
failed("an item that doesn't resolve", one("1password:op://Vault/nope/credential"), "1password: exit status 1",
       detail="could not read secret 'op://Vault/nope/credential'")
failed("an empty value", one("1password:op://Vault/empty/x"), "1password: an empty value")
failed("a value with a line break", one("1password:op://Vault/multi/x"),
       "1password: a value with a line break or other control character")
failed("a value that isn't UTF-8", one("1password:op://Vault/pve item/credential", "tok_nonutf8xxxxxxxx"),
       "1password: a value that isn't UTF-8", "tok_nonutf8xxxxxxxx")
failed("an answer over the size cap", one("1password:op://Vault/pve item/credential", "tok_bigxxxxxxxxxxxx"),
       "1password: an answer over 64 KiB", "tok_bigxxxxxxxxxxxx")
t0 = time.monotonic()
failed("an error over the stderr cap", one("1password:op://Vault/pve item/credential", "tok_noisyxxxxxxxxxx"),
       "1password: exit status 1", "tok_noisyxxxxxxxxxx")
check("fail closed: a long error is read and dropped, never a hang", time.monotonic() - t0 < 8)
real = secrets.SOURCES["1password"].command
def with_program(path, name, why):
    secrets.SOURCES["1password"].command = (path,) + real[1:]
    failed(name, one("1password:op://Vault/pve item/credential"), why)
    check(f"fail closed: {name}: never runs", not os.path.exists(os.path.join(T, "src.log")) or srclog() == [])
    secrets.SOURCES["1password"].command = real
with_program(os.path.join(S, "missing"), "the program not installed", "1password: its program isn't installed")
os.chmod(FAKE, 0o777)
failed("a program anyone can write", one("1password:op://Vault/pve item/credential"),
       f"1password: its program or a directory above it ({FAKE}) isn't root's or the gateway "
       "user's, or group or other can write it")
os.chmod(FAKE, 0o755)
sticky = os.path.join(S, "sticky")
os.mkdir(sticky); os.chmod(sticky, 0o1777)
shutil.copy(FAKE, os.path.join(sticky, "fake")); os.chmod(os.path.join(sticky, "fake"), 0o755)
with_program(os.path.join(sticky, "fake"), "a program under a sticky 1777 directory (as /tmp)",
             f"1password: its program or a directory above it ({sticky}) isn't root's or the gateway user's, or group "
             "or other can write it")
gw = os.path.join(S, "gwrite")
os.mkdir(gw); os.chmod(gw, 0o775)
shutil.copy(FAKE, os.path.join(gw, "fake")); os.chmod(os.path.join(gw, "fake"), 0o755)
with_program(os.path.join(gw, "fake"), "a program in a group-writable directory",
             f"1password: its program or a directory above it ({gw}) isn't root's or the gateway user's, "
             "or group or other can write it")
safe = os.path.join(S, "safe")
os.mkdir(safe, 0o755)
os.symlink(FAKE, os.path.join(safe, "link"))
with_program(os.path.join(safe, "link"), "a symlinked program, even in a safe directory",
             f"1password: its program's path goes through a symlink (it is {FAKE}): name the real path in labgate.yaml")
# A chain of links: /safe/hop1 -> /safe/mid/hop2 -> the program, through a directory nothing else checks
mid = os.path.join(safe, "mid")
os.mkdir(mid, 0o755)
os.symlink(FAKE, os.path.join(mid, "hop2"))
os.symlink(os.path.join(mid, "hop2"), os.path.join(safe, "hop1"))
with_program(os.path.join(safe, "hop1"), "a chain of symlinks to the program",
             f"1password: its program's path goes through a symlink (it is {FAKE}): name the real path in labgate.yaml")
os.symlink(safe, os.path.join(S, "dirlink"))
with_program(os.path.join(S, "dirlink", "fake-missing"), "a program path through a symlinked directory, missing",
             "1password: its program isn't installed")
shutil.copy(FAKE, os.path.join(safe, "fake")); os.chmod(os.path.join(safe, "fake"), 0o755)
with_program(os.path.join(S, "dirlink", "fake"), "a program path through a symlinked directory",
             f"1password: its program's path goes through a symlink (it is {os.path.join(safe, 'fake')}): name the "
             "real path in labgate.yaml")
secrets.SOURCES["1password"].command = (os.path.join(safe, "fake"),) + real[1:]
rc, out, entry, runs, _ = one("1password:op://Vault/pve item/credential")
check("the program at its real path in a safe directory: run, its value read",
      rc == 0 and entry["value"] == "s3cret-pve" and runs, (out, entry))
secrets.SOURCES["1password"].command = real
secrets.SOURCES["1password"].command = real[:-1] + ("{ref}", "{ref}")
failed("a command with {ref} twice (past the config check)", one("1password:op://Vault/pve item/credential"),
       "1password: its command hasn't exactly one {ref}")
secrets.SOURCES["1password"].command = real
try:
    secrets.source_run(secrets.SOURCES["creds"], "", "-o/tmp/x"); got = "ran"
except secrets.SecretUnavailable as e:
    got = str(e)
check("a reference the source doesn't take never reaches the command (past the refs file's check)",
      got.startswith("not a reference this source takes"), got)
secrets.SOURCES["1password"].timeout = 1
t0 = time.monotonic()
got = one("1password:op://Vault/pve item/credential", "tok_slowTOKENxxxxxxxxxx")
failed("the source times out", got, "1password: no answer within 1 s", "tok_slowTOKENxxxxxxxxxx")
check("fail closed: timeout: killed at the limit, not run to its end", time.monotonic() - t0 < 8)
check("fail closed: timeout: the source's process is gone", got[3] and not alive(got[3][0]["pid"]))
with contextlib.suppress(FileNotFoundError):
    os.unlink(os.path.join(T, "linger.pid"))
failed("a source whose child keeps its output open", one("1password:op://Vault/pve item/credential",
       "tok_lingerTOKENxxxxxxxx"), "1password: no answer within 1 s", "tok_lingerTOKENxxxxxxxx")
time.sleep(0.3)
check("fail closed: the source's whole process group is killed, its children too",
      not alive(int(open(os.path.join(T, "linger.pid")).read())))
secrets.SOURCES["1password"].timeout = 20
rc, out, entry, runs, _ = one("1password:op://Vault/pve item/credential", "tok_daemonTOKENxxxxxxxx")
time.sleep(0.3)
check("success: the value read, and a child the source left behind (output closed) is killed with its group",
      rc == 0 and entry["value"] == "s3cret-pve" and not alive(int(open(os.path.join(T, "daemon.pid")).read())), (out, entry))
check("an error line for the journal: the line saying error, its [ERROR] date taken off, the token scrubbed",
      secrets._scrub("a warning\n[ERROR] 2026/11/18 11:35:28 could not read " + GOOD + "\n", GOOD) == "could not read …"
      and secrets._scrub("first\nlast one\n\n", "") == "last one" and secrets._scrub("", "") == "no error text")
check("an error line for the journal: a split or partly printed token, a long path-like run and what the tool "
      "wrote to stdout all taken out",
      (lambda s, tok: s.startswith("error: bad token ") and not any(tok[i:i + 8] in s for i in range(len(tok) - 7)))(
          secrets._scrub("error: bad token ab+cdEF/ghij0123 and ghij0123456\n", "ab+cdEF/ghij0123456789"),
          "ab+cdEF/ghij0123456789")
      and secrets._scrub("error: aaaa/bbbb/cccc/dddd/eeee/ffff/gggg/hhhh/iiii\n", "") == "error: …"
      and secrets._scrub("error: parse error at 'hunter2-device-pw'\n", "", b"hunter2-device-pw\n") == "error: parse error at '…'")
try:
    secrets.source_run(secrets.SOURCES["1password"], "tok_nul\x00x", "op://Vault/pbs/credential"); got = "ran"
except secrets.SecretUnavailable as e:
    got = str(e)
check("a NUL byte in a token: refused with a fixed reason, no traceback", got == "its command didn't run (ValueError)", got)
for label, mk in (("a directory", lambda p: os.mkdir(p, 0o755)),
                  ("a FIFO", lambda p: os.mkfifo(p, 0o755)),
                  ("a file that isn't executable", lambda p: write(p, "#!/bin/sh\n", 0o644))):
    prog = os.path.join(safe, label.split()[-1].replace("'", ""))
    mk(prog)
    secrets.SOURCES["1password"].command = (prog,) + real[1:]
    try:
        secrets.source_run(secrets.SOURCES["1password"], GOOD, "op://Vault/pbs/credential"); got = "ran"
    except secrets.SecretUnavailable as e:
        got = str(e)
    check(f"a program that is {label}: refused, never run", got.startswith(("its program isn't an executable file",
                                                                            "its program can't be opened")), got)
secrets.SOURCES["1password"].command = real

# A stop (the unit's timeout: SIGTERM) right as a source starts: the signal waits until the cleanup is armed, and the
# running child is killed
write_secrets({**BOOT, "OP_SERVICE_ACCOUNT_TOKEN": "tok_slowTOKENxxxxxxxxxx"})
refs({"PVE_TOKEN_SECRET": "1password:op://Vault/pve item/credential"})
with contextlib.suppress(FileNotFoundError):
    os.unlink(secrets.CACHE_FILE)
real_popen = subprocess.Popen
class TermPopen(real_popen):
    def __init__(self, *a, **kw):
        os.kill(os.getpid(), signal.SIGTERM)   # inside Popen, before the caller has its object
        super().__init__(*a, **kw)
secrets.subprocess.Popen = TermPopen
t0 = time.monotonic()
rc, out, log = fetch()
secrets.subprocess.Popen = real_popen
signal.signal(signal.SIGTERM, signal.SIG_DFL)
time.sleep(1.5)   # a child left running would have logged its start by now
runs = srclog()
check("a SIGTERM inside Popen: the fetch stops at once, the child killed (before or after it started)",
      "stopped (SIGTERM) after 0 of 1 reads" in str(out) and time.monotonic() - t0 < 8
      and all(not alive(r["pid"]) for r in runs), (out, runs))
check("a SIGTERM inside Popen, no copy before: the key written as an error saying so, and the stop posted",
      cache()["keys"]["PVE_TOKEN_SECRET"]["error"] == "the fetch was stopped (SIGTERM) before reading it"
      and "value" not in cache()["keys"]["PVE_TOKEN_SECRET"]
      and len(posts) == 1 and "was stopped (SIGTERM) after 0 of 1 reads" in posts[0], (cache(), posts))
def stop_on(n, sig):
    """A Popen that sends sig to the fetch as the n-th source starts (1-based), after the child exists."""
    count = [0]
    class P(real_popen):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            count[0] += 1
            if count[0] == n:
                os.kill(os.getpid(), sig)
    return P
write_secrets({**BOOT, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
fetch()
before = cache()
secrets.subprocess.Popen = stop_on(1, signal.SIGHUP)
rc, out, log = fetch()
secrets.subprocess.Popen = real_popen
check("a SIGHUP during the only read, with a working copy: that copy kept, the failed run beside it, the stop posted",
      "stopped (SIGHUP) after 0 of 1 reads" in str(out) and cache()["keys"] == before["keys"] and "failed" in cache()
      and len(posts) == 1 and "copy fetched" in posts[0] and "is kept" in posts[0], (out, posts))
# A stop after some reads finished: those stand, written as any run's; the rest refused; posted; check says so
refs({"HASS_TOKEN": "1password:op://Vault/gh/token", "PBS_TOKEN_SECRET": "1password:op://Vault/pbs/credential"})
write_secrets({k: v for k, v in DEVICE.items() if k not in ("HASS_TOKEN", "PBS_TOKEN_SECRET")}
              | {"OP_SERVICE_ACCOUNT_TOKEN": GOOD})
fetch()
old = cache()
time.sleep(0.05)
secrets.subprocess.Popen = stop_on(2, signal.SIGTERM)
rc, out, log = fetch()
secrets.subprocess.Popen = real_popen
c = cache()
check("a SIGTERM after one of two reads: the finished read written fresh, the other an error, no old value kept",
      "after 1 of 2 reads" in str(out) and c["at"] > old["at"] and c["keys"]["HASS_TOKEN"]["value"] == "s3cret-gh"
      and c["keys"]["PBS_TOKEN_SECRET"]["status"] == "error" and "value" not in c["keys"]["PBS_TOKEN_SECRET"]
      and "failed" not in c, (out, c))
check("a SIGTERM after one of two reads: posted, naming the key not read", len(posts) == 1
      and "after 1 of 2 reads" in posts[0] and "PBS_TOKEN_SECRET: the fetch was stopped (SIGTERM)" in posts[0], posts)
rc, out, log = run("check")
check("a SIGTERM after one of two reads: check shows the fresh key ok and the other refused",
      "secret HASS_TOKEN ok, fetched " in out and "secret error: PBS_TOKEN_SECRET: the fetch at " in out
      and "stopped (SIGTERM) before reading it" in out, out)
rc, out, log = run("pbs", "GET", "/version")
check("a SIGTERM after one of two reads: the unread key's calls refused", rc == 3 and calls == [], out)
for s in secrets.STOP_SIGNALS:
    signal.signal(s, signal.SIG_DFL)
write_secrets({**BOOT, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
refs({"PVE_TOKEN_SECRET": "1password:op://Vault/pve item/credential"})

# A stop just as the reads end (the fetch's own SIG_BLOCK after the loop), one signal or two at once: every read
# stands, written fresh, and it's a stop "after N of N reads", never the outer handler's "copy left as it was"
real_mask = signal.pthread_sigmask
def stop_after_reads(*sigs):
    fired = []
    def mask(how, sigset):
        if how == signal.SIG_BLOCK and not fired and sys._getframe(1).f_code.co_name == "fetch_secrets":
            fired.append(1)
            real_mask(signal.SIG_BLOCK, sigs)   # every one pending at once, then let through
            for s in sigs:
                os.kill(os.getpid(), s)
            real_mask(signal.SIG_UNBLOCK, sigs)
        return real_mask(how, sigset)
    return mask
refs({"PVE_TOKEN_SECRET": "1password:op://Vault/pve item/credential", "PBS_TOKEN_SECRET": "1password:op://Vault/pbs/credential"})
write_secrets({k: v for k, v in DEVICE.items() if k not in ("PVE_TOKEN_SECRET", "PBS_TOKEN_SECRET")}
              | {"OP_SERVICE_ACCOUNT_TOKEN": GOOD})
for label, sigs in (("SIGTERM", (signal.SIGTERM,)), ("SIGTERM and SIGHUP together", (signal.SIGTERM, signal.SIGHUP))):
    fetch()
    old = cache()
    time.sleep(0.05)
    secrets.signal.pthread_sigmask = stop_after_reads(*sigs)
    try:
        rc, out, log = fetch()
    finally:
        secrets.signal.pthread_sigmask = real_mask
    for s in secrets.STOP_SIGNALS:
        signal.signal(s, signal.SIG_DFL)
    real_mask(signal.SIG_UNBLOCK, secrets.STOP_SIGNALS)
    c = cache()
    check(f"a stop ({label}) just as the reads end: every read written fresh, 'after 2 of 2 reads'",
          ") after 2 of 2 reads" in str(out) and str(out).count("--fetch-secrets: stopped (") == 1 and c["at"] > old["at"] and "failed" not in c
          and all(e["status"] == "ok" for e in c["keys"].values()) and "left as it was" not in str(out), (out, c))

# The source's signal mask and ours
src = secrets.SOURCES["creds"]
before = real_mask(signal.SIG_BLOCK, [])
got = secrets.source_run(src, "", "/etc/labgate/creds/pbs.cred")
check("the mask after a successful read is the mask from before it", real_mask(signal.SIG_BLOCK, []) == before
      and got == b"s3cret-creds")
secrets.SOURCES["1password"].timeout = 1
try:
    secrets.source_run(secrets.SOURCES["1password"], "tok_slowTOKENxxxxxxxxxx", "op://Vault/pve item/credential")
except secrets.SecretUnavailable:
    pass
secrets.SOURCES["1password"].timeout = 20
check("the mask after a timed-out read is the mask from before it", real_mask(signal.SIG_BLOCK, []) == before)
if os.path.exists("/proc/self/status"):
    real_mask(signal.SIG_BLOCK, secrets.STOP_SIGNALS)   # as if whatever started labgate-api had them blocked
    try:
        got = secrets.source_run(src, "", "sigblk").decode()
    finally:
        real_mask(signal.SIG_SETMASK, before)
    check("the source starts with no signal blocked, though its parent had SIGTERM, SIGHUP and SIGINT blocked",
          got.startswith("sigblk-") and int(got[7:], 16) == 0, got)
elif sys.platform.startswith("linux") or os.environ.get("CI"):
    check("the source's signal mask: /proc/self/status is there to read it (Linux, CI)", False, sys.platform)
else:
    print("skip the source's signal mask: no /proc here")

# --- the copy: each entry under its source's definition; its size bounded -------------------------------------------
refs({"PVE_TOKEN_SECRET": "1password:op://Vault/pve item/credential"}); fetch()
rc, out, log = run("pve", "GET", "/version")
check("definition: the copy's value served while the source's definition is the same", rc == 0 and auth().endswith("=s3cret-pve"))
for label, change in (("its command", lambda s: setattr(s, "command", s.command[:1] + ("read", "{ref}"))),
                      ("its env", lambda s: setattr(s, "env", {**s.env, "OP_CACHE": "true"})),
                      ("its token key", lambda s: setattr(s, "token", "OTHER_TOKEN")),
                      ("its token variable", lambda s: setattr(s, "token_env", "OP_OTHER"))):
    src = secrets.SOURCES["1password"]
    saved = dict(vars(src))
    change(src)
    rc, out, log = run("pve", "GET", "/version")
    check(f"definition: {label} changed since the fetch: refused until the next fetch (a stale hash)",
          rc == 3 and calls == [] and "not fetched for the secret-refs file's current reference and source definition" in out
          and "reason=secret-unavailable" in log, out)
    vars(src).update(saved)
c = cache(); c["keys"]["PVE_TOKEN_SECRET"]["src"] = "0" * 32; write(secrets.CACHE_FILE, json.dumps(c))
rc, out, log = run("pve", "GET", "/version")
check("definition: an entry with another hash is refused", rc == 3 and "source definition" in out, out)
fetch()
write(secrets.CACHE_FILE, json.dumps(dict(cache(), pad="x" * secrets.CACHE_MAX)))
rc, out, log = run("pve", "GET", "/version")
check("size: a copy over the cap is refused, not read whole", rc == 3 and f"is over {secrets.CACHE_MAX // 1048576} MiB" in out, out)
from labgate import config as lgconfig
many = {f"KEY_{i:02d}": f"creds:big/{i:02d}" for i in range(lgconfig.MAX_REFS)}
refs(many)
rc, out, log = fetch()
env = secrets.load_env()
check(f"size: {lgconfig.MAX_REFS} references of the largest value, each escaped by JSON, fit in the copy and are served",
      rc == 0 and os.path.getsize(secrets.CACHE_FILE) <= secrets.CACHE_MAX
      and all(env[k] == '"' * secrets.MAX_VALUE for k in many), (out[-300:], os.path.getsize(secrets.CACHE_FILE)))
refs({**many, "KEY_XX": "creds:big/xx"})
rc, out, log = run("pve", "GET", "/version")
check(f"size: more than {lgconfig.MAX_REFS} references refuse every call", rc not in (0, 2) and calls == []
      and f"more than {lgconfig.MAX_REFS} references" in str(out), out)

# --- calls read the copy and never run a source ----------------------------------------------------------------------
GH, MAIL = "1password:op://Vault/gh/token", "1password:op://Vault/mail item/password"
def hass(n=1):
    for _ in range(n):
        r = run("hass", "GET", "/states")
    return r
BOOT2 = {k: v for k, v in DEVICE.items() if k not in ("HASS_TOKEN", "PBS_TOKEN_SECRET")}   # those in the refs file
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})
rc, out, log = fetch()
st = os.stat(secrets.CACHE_FILE)
c = cache()
check("fetch: exit 0, each reference read once", rc == 0 and argvs() == [["read", "--no-newline", "op://Vault/gh/token"],
      ["read", "--no-newline", "op://Vault/mail item/password"]], (out, argvs()))
check("fetch: the copy is labgate-api's own regular file, mode 600", stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
      and stat.S_IMODE(st.st_mode) == 0o600, oct(st.st_mode))
check("fetch: each key's value, reference, status and time", c["version"] == 2 and c["keys"]["HASS_TOKEN"]["value"] == "s3cret-gh"
      and c["keys"]["PBS_TOKEN_SECRET"]["value"] == "s3cret-mail" and c["keys"]["PBS_TOKEN_SECRET"]["ref"] == MAIL
      and all(e["status"] == "ok" and e["at"] for e in c["keys"].values()), c)
check("fetch: the journal lines name the keys, never a value; nothing posted when all worked",
      "HASS_TOKEN ok" in out and "PBS_TOKEN_SECRET ok" in out and not leaks(out) and posts == [], (out, posts))
check("fetch: no temp file left beside the copy", os.listdir(os.path.join(T, "run")) == ["secrets"])
rc, out, log = hass(3)
check("calls: three calls, the token from the copy, no source run", rc == 0 and auth() == "Bearer s3cret-gh"
      and srclog() == [], (out, calls, argvs()))
env = secrets.load_env()
check("calls: the refs file's keys from the copy, no source run", env["PBS_TOKEN_SECRET"] == "s3cret-mail"
      and env.boot_keys() == ["HASS_TOKEN", "PBS_TOKEN_SECRET"] and srclog() == [])
check("calls: items() give the references, never a value", dict(env.items())["HASS_TOKEN"] == GH
      and not any(v in VALUES for v in env.values()))
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD, "PBS_TOKEN_SECRET": "old-literal"})
all_refused("a key in both secrets.env and the refs file (pve)", *run("pve", "GET", "/version"),
            "PBS_TOKEN_SECRET: in both secrets.env and")
rc, out, log = run("pve", "GET", "/version")
check("a key in both files: the message says to delkey the secrets.env one", "delkey" in out, out)
os.rename(secrets.REFS_FILE, secrets.REFS_FILE + ".away")
rc, out, log = run("pbs", "GET", "/version")
check("(the old literal is used only once the refs file is gone: so both at once is refused)",
      rc == 0 and auth().endswith(":old-literal"), out)
os.rename(secrets.REFS_FILE + ".away", secrets.REFS_FILE)
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
write(secrets.REFS_FILE, "", 0o644)
rc, out, log = run("pve", "GET", "/version")
check("an empty refs file (a write caught halfway) refuses every call", rc not in (0, 2) and calls == []
      and "has no reference" in str(out), out)
write(secrets.REFS_FILE, "\n\n", 0o644)
check("a refs file of blank lines too", "has no reference" in str(run("pve", "GET", "/version")[1]))
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})
os.chmod(secrets.REFS_FILE, 0o664)
rc, out, log = run("pve", "GET", "/version")
check("a refs file group can write refuses every call", rc not in (0, 2) and "only root can write" in str(out), out)
os.chmod(secrets.REFS_FILE, 0o644)
os.rename(secrets.REFS_FILE, secrets.REFS_FILE + ".real"); os.symlink(secrets.REFS_FILE + ".real", secrets.REFS_FILE)
rc, out, log = run("pve", "GET", "/version")
check("a refs file that's a link refuses every call", rc not in (0, 2) and "can't be read" in str(out), out)
os.unlink(secrets.REFS_FILE); os.rename(secrets.REFS_FILE + ".real", secrets.REFS_FILE)
write(secrets.REFS_FILE, f"HASS_TOKEN={GH}\n" + "\n" * 70000 + f"PBS_TOKEN_SECRET={MAIL}\n", 0o644)
rc, out, log = run("pve", "GET", "/version")
check("a refs file over 64 KiB refuses every call, not cut short", rc not in (0, 2) and "over 64 KiB" in str(out), out)
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})

# --- check: fetch times and status, never a value, no source run ---------------------------------------------------
rc, out, log = run("check")
lines = [l for l in out.splitlines() if not l.startswith(("writes ", "downloads ", "notify"))]
check("check: the fetch line, no source run",
      lines[0].startswith("secrets fetch ") and lines[0].endswith("(labgate-secrets.service)") and srclog() == [], out)
check("check: each key ok with its fetch time and source", lines[1].startswith("secret HASS_TOKEN ok, fetched ")
      and lines[1].endswith("(from 1password, at boot)") and lines[2].startswith("secret PBS_TOKEN_SECRET ok, fetched "), out)
check("check: then the targets, and no value or token anywhere", [l.split()[0] for l in lines[3:]] == ["hass", "pve", "pbs"]
      and not leaks(out, log), out)

# --- the boot fetch fails closed ------------------------------------------------------------------------------------
def brefused(name, rc, out, log, why):
    check(f"boot: {name}: refused, nothing sent", rc not in (0, 2) and calls == [] and why in out, out)
    check(f"boot: {name}: logged and posted as secret-unavailable, no source run",
          "reason=secret-unavailable" in log and any("secret-unavailable" in p for p in posts) and srclog() == [], (log, posts))
    check(f"boot: {name}: no value or token anywhere", not leaks(out, log), (out, posts))
os.unlink(secrets.CACHE_FILE)
brefused("no fetch since boot", *hass(), "HASS_TOKEN: not fetched since the gateway started")
fetch()
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": "1password:op://Vault/nope/password"})
rc, out, log = fetch()
c = cache()
check("fetch, one key fails: exit 1, the failed key has no value (the earlier one isn't kept), the other has its own",
      rc == 1 and "value" not in c["keys"]["PBS_TOKEN_SECRET"] and c["keys"]["PBS_TOKEN_SECRET"]["status"] == "error"
      and c["keys"]["HASS_TOKEN"]["value"] == "s3cret-gh" and "s3cret-mail" not in json.dumps(c), c)
check("fetch, one key fails: the copy has a fixed reason; the source's line is in the journal only",
      c["keys"]["PBS_TOKEN_SECRET"]["error"] == "1password: exit status 1" and "could not read secret" in out, (c, out))
check("fetch, one key fails: posted with the key and the fixed reason, never the source's text or a value",
      len(posts) == 1 and "secret-source keys not fetched" in posts[0] and "PBS_TOKEN_SECRET: 1password: exit status 1" in posts[0]
      and "could not read" not in posts[0] and not leaks(out), posts)
env = secrets.load_env()
try:
    env["PBS_TOKEN_SECRET"]; got = "no error"
except secrets.SecretUnavailable as e:
    got = str(e)
check("fetch, one key fails: that key refuses with the fetch's reason and time", got.startswith("PBS_TOKEN_SECRET: the fetch at ")
      and got.endswith("failed: 1password: exit status 1"), got)
rc, out, log = hass()
check("fetch, one key fails: the other key's calls still work", rc == 0 and auth() == "Bearer s3cret-gh")
rc, out, log = fetch()
check("fetch, the same failure again: not posted again", rc == 1 and posts == [], posts)
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})
rc, out, log = fetch()
check("fetch works again: posted once, OK again", rc == 0 and len(posts) == 1 and "fetched again" in posts[0]
      and "PBS_TOKEN_SECRET" in posts[0], posts)
refs({"HASS_TOKEN": "1password:op://Vault/gh2/token", "PBS_TOKEN_SECRET": MAIL})
brefused("a reference changed since the fetch", *hass(), "not fetched for the secret-refs file's current reference")
fetch()
rc, out, log = hass()
check("after its fetch, the new reference's value", rc == 0 and auth() == "Bearer s3cret-gh2")
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL}); fetch()
os.chmod(secrets.CACHE_FILE, 0o644)
brefused("a copy that isn't mode 600", *hass(), "isn't the gateway user's own file with mode 600")
os.chmod(secrets.CACHE_FILE, 0o600)
os.rename(secrets.CACHE_FILE, secrets.CACHE_FILE + ".real"); os.symlink(secrets.CACHE_FILE + ".real", secrets.CACHE_FILE)
brefused("a copy that's a link", *hass(), "can't be read")
os.unlink(secrets.CACHE_FILE); os.rename(secrets.CACHE_FILE + ".real", secrets.CACHE_FILE)
good = open(secrets.CACHE_FILE).read()
write(secrets.CACHE_FILE, "not json")
brefused("a copy that isn't labgate's JSON", *hass(), "isn't labgate's format")
write(secrets.CACHE_FILE, json.dumps(dict(json.loads(good), version=1)))
brefused("a copy of another format version (1Password-only labgate's)", *hass(), "isn't labgate's format")
write(secrets.CACHE_FILE, good)

# Every read fails with a working copy: the copy's keys and times kept as they were, the failed run beside them.
before = cache()
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": BAD})
rc, out, log = fetch()
c = cache()
check("fetch, every read fails with a copy: exit 1, the copy's keys and time kept unchanged",
      rc == 1 and c["keys"] == before["keys"] and c["at"] == before["at"]
      and c["failed"]["errors"].keys() == {"HASS_TOKEN", "PBS_TOKEN_SECRET"}, (c, out))
check("fetch, every read fails with a copy: the journal and the post say so, never the token",
      "every secret-source read failed; kept the copy fetched " in out and "HASS_TOKEN error: " in out
      and len(posts) == 1 and posts[0].startswith(":warning:") and "was kept" in posts[0]
      and secrets._when(before["at"]) in posts[0] and BAD not in out + "".join(posts), (out, posts))
rc, out, log = hass()
check("fetch, every read fails with a copy: the calls keep working on the kept copy, no source run",
      rc == 0 and auth() == "Bearer s3cret-gh" and srclog() == [], (out, calls))
rc, out, log = run("check")
wl = [l for l in out.splitlines() if l.startswith("secrets warning")]
check("check: a kept copy says every read failed, when, and the copy's age",
      wl and wl[0].startswith("secrets warning: every read failed at ") and " is kept (" in wl[0]
      and " min old, expires " in wl[0] and wl[0].endswith(") until a fetch works") and not leaks(out), out)
rc, out, log = fetch()
c = cache()
check("fetch, every read fails again: still the first copy's keys and time, not posted again",
      rc == 1 and c["keys"] == before["keys"] and c["at"] == before["at"] and posts == [], (c, posts))
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
rc, out, log = fetch()
c = cache()
check("fetch works after a kept copy: a new copy without the failed record, posted OK again once",
      rc == 0 and "failed" not in c and c["at"] > before["at"] and len(posts) == 1 and "fetched again" in posts[0], (c, posts))

# The kept copy's 48-hour limit, measured from when its values were fetched
H = 3600
def age(hours):   # the copy and each entry fetched that many hours ago
    c = cache(); t = c["at"] - hours * H
    c["at"] = t
    for e in c["keys"].values():
        e["at"] = t
    write(secrets.CACHE_FILE, json.dumps(c))
check("48 h: the limit is fixed in code", secrets.KEEP_MAX_S == 48 * H)
age(47)
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": BAD})
rc, out, log = fetch()
c = cache()
check("48 h: a copy 47 h old, every read fails: kept, the post says when it expires",
      rc == 1 and "failed" in c and c["keys"]["HASS_TOKEN"]["value"] == "s3cret-gh" and len(posts) == 1
      and posts[0].startswith(":warning:") and f"expires at {secrets._when(c['at'] + 48 * H)}" in posts[0], (c, posts))
rc, out, log = hass()
check("48 h: under the limit the kept copy is served", rc == 0 and auth() == "Bearer s3cret-gh", out)
rc, out, log = run("check")
check("48 h: check shows the kept copy's age and the time left", "is kept (47 h old, expires " in out
      and " min) until a fetch works" in out, out)
age(2)   # now 49 h old, no fetch since: refused at read time, before the next fetch
brefused("a kept copy 49 h old at read time", *hass(), "h or more old")
rc, out, log = run("check")
check("48 h: check says the kept copy expired and its keys are refused",
      "was kept, but it is 48 h or more old (no fetch has worked since): expired" in out
      and "secret error: HASS_TOKEN: the copy fetched " in out and not leaks(out), out)
rc, out, log = fetch()
c = cache()
check("48 h: an all-fail fetch past the limit drops the copy: every key an error, no value",
      rc == 1 and "failed" not in c and all("value" not in e and e["status"] == "error" for e in c["keys"].values())
      and "s3cret" not in json.dumps(c), c)
check("48 h: posted once as a security refusal (⛔), naming the keys now refused, never a value or the token",
      len(posts) == 1 and posts[0].startswith(":no_entry:") and "expired" in posts[0]
      and "HASS_TOKEN, PBS_TOKEN_SECRET" in posts[0] and "secret-unavailable" in posts[0]
      and BAD not in posts[0] and not leaks(token=BAD), posts)
brefused("after the expired copy was dropped", *hass(), "HASS_TOKEN: the fetch at ")
rc, out, log = fetch()
check("48 h: the next all-fail fetch posts nothing more", rc == 1 and posts == [], posts)
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
rc, out, log = fetch()
check("48 h: a fetch that works after the expiry: values again, posted OK once",
      rc == 0 and cache()["keys"]["HASS_TOKEN"]["value"] == "s3cret-gh" and len(posts) == 1 and "fetched again" in posts[0], posts)
c = cache(); c["keys"]["HASS_TOKEN"]["at"] = "x"; write(secrets.CACHE_FILE, json.dumps(c))
brefused("an entry whose fetch time isn't a time", *hass(), "has no fetch time")
c = cache(); c["keys"]["HASS_TOKEN"]["at"] = time.time() + 10 * H; write(secrets.CACHE_FILE, json.dumps(c))
brefused("an entry fetched 10 h ahead of the clock (it would never expire)", *hass(), "ahead of the clock")
fetch()
age(49)   # a copy no fetch replaced for 49 h (the timer stopped), never kept: refused at read time too
brefused("a copy 49 h old that was never kept", *hass(), "48 h or more old (no fetch has worked since)")
fetch()
os.unlink(secrets.CACHE_FILE)
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": BAD})
rc, out, log = fetch()
c = cache()
check("fetch, every read fails with no copy: every key an error, no value, no failed record",
      rc == 1 and all("value" not in e for e in c["keys"].values()) and "failed" not in c and BAD not in out + "".join(posts)
      and len(posts) == 1 and "secret-source keys not fetched" in posts[0], (c, out, posts))
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
fetch()
real_cache = secrets.CACHE_FILE
secrets.CACHE_FILE = os.path.join(T, "no-such-dir", "secrets")
rc, out, log = fetch()
check("fetch, no directory: exits saying so", rc not in (0, 1) and "can't write" in str(out), out)
def unwritten(why):   # one post, of a fixed reason and where to read the rest
    return len(posts) == 1 and posts[0].startswith(":warning:") and why in posts[0] and "labgate-secrets.service" in posts[0]
check("fetch, no directory: posted, saying no copy is left", unwritten("no-such-dir/secrets can't be written")
      and "No copy is left" in posts[0], posts)
secrets.CACHE_FILE = real_cache
write(gateway.SECRETS, "OP_SERVICE_ACCOUNT_TOKEN=x\n", 0o644)   # load_env refuses it: not 600
rc, out, log = fetch()
check("fetch, any failure before the new copy is in place: the earlier copy is removed (never an older value)",
      rc != 0 and not os.path.exists(secrets.CACHE_FILE), out)
check("fetch, secrets.env not 600: posted", unwritten("secrets.env, or a key in it, can't be used"), posts)
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD, "HASS_TOKEN": "literal"})
rc, out, log = fetch()
check("fetch, a key in both files: posted (the run isn't through labgate-ssh, so its refusal isn't)",
      rc == 3 and unwritten("secrets.env, or a key in it, can't be used")
      and "Every call is refused until that's fixed" in posts[0], (rc, posts))
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
write(secrets.REFS_FILE, f"HASS_TOKEN={GH}\nLEAKME\n", 0o644)
rc, out, log = fetch()
check("fetch, a bad secret-refs line: posted, without the line, which only the unit's journal has",
      rc not in (0, 1) and "LEAKME" in out and unwritten("secret-refs file can't be used") and "LEAKME" not in posts[0], (out, posts))
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})
fetch()
write(secrets.REFS_FILE, "LEAKME\n", 0o644)
fetch()
check("... with a copy from before: the post still says every call is refused", os.path.exists(secrets.CACHE_FILE)
      and unwritten("Every call is refused until that's fixed"), posts)
def stop_in_post(text):
    os.kill(os.getpid(), signal.SIGTERM); time.sleep(0.05)
    return posts.append(text) or "posted"
real_post, policy.post_or_spool = policy.post_or_spool, stop_in_post
rc, out, log = fetch()
policy.post_or_spool = real_post
check("... a stop during that post: the run still ends with its own reason", unwritten("secret-refs file can't be used")
      and "a line labgate-api doesn't take" in out and "stopped (" not in out, (out, posts))
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})
real_load = secrets.load_env
def stopped_load():
    os.kill(os.getpid(), signal.SIGTERM); time.sleep(5)
secrets.load_env = stopped_load
rc, out, log = fetch()
secrets.load_env = real_load
for s in secrets.STOP_SIGNALS:
    signal.signal(s, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_UNBLOCK, secrets.STOP_SIGNALS)
check("fetch, stopped before any read: no copy left, and posted", "no copy left" in out
      and not os.path.exists(secrets.CACHE_FILE) and unwritten("stopped (SIGTERM) before any read"), (out, posts))
fetch()
# every read fails, and the kept copy has one key without a value: the post says that, not that the key isn't there
c = cache(); c["keys"]["HASS_TOKEN"] = {k: v for k, v in c["keys"]["HASS_TOKEN"].items() if k != "value"} | {
    "status": "error", "error": "exit status 1"}; write(secrets.CACHE_FILE, json.dumps(c))
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": BAD})
fetch()
check("fetch, every read fails: a key the kept copy has no value for is said so", len(posts) == 1
      and "(HASS_TOKEN still refused: no value in that copy)" in posts[0], posts)
write_secrets({**BOOT2, "OP_SERVICE_ACCOUNT_TOKEN": GOOD})
fetch()

# --- --fetch-secrets is the unit's: refused over SSH, for every role ------------------------------------------------
for role in ("agent", "admin"):
    rc, out, log = run("--fetch-secrets", role=role)
    check(f"--fetch-secrets refused over SSH (role {role}), posted, no source run",
          rc not in (0, 1, 2) and "reason=fetch-secrets-restricted" in log and posts and srclog() == [], (out, log))
rc, out, log = run("--raw", "--fetch-secrets")
check("--fetch-secrets after an option refused over SSH too", "reason=fetch-secrets-restricted" in log and srclog() == [], (out, log))
rc, out, log = run("--fetch-secrets", "x", restricted=False)
check("--fetch-secrets takes nothing else", rc not in (0, 1) and "takes nothing else" in str(out) and srclog() == [], out)

# --- refs-file lines labgate-api doesn't take: every call refused (as a bad targets file), no source run -------------
for bad in ("OP_SERVICE_ACCOUNT_TOKEN=1password:op://Vault/a/b", "VAULT_GW_TOKEN=vault:secret/labgate/x",
            "HL_TARGETS=1password:op://Vault/a/b", "HASS_URL=1password:op://Vault/a/b",
            "UDM_TLS_INSECURE=1password:op://Vault/a/b", "MY_SLACK_HOOK=1password:op://Vault/a/b", "MAIL_USER=box@example.com",
            "HASS_TOKEN=op://Vault/a/b", "HASS_TOKEN=nosuch:x", "HASS_TOKEN=1password:-o/tmp/x",
            "HASS_TOKEN=1password:op://Vault/x?attribute=otp", "lower=1password:op://Vault/a/b", "HASS_TOKEN",
            "HASS_TOKEN=creds:/etc/labgate/creds/a b.cred", "HASS_TOKEN=vault:secret/labgate/Upper",
            "HASS_TOKEN=vault:secret/other/x", "HASS_TOKEN=vault:secret/labgate/x/y"):
    write(secrets.REFS_FILE, bad + "\n", 0o644)
    rc, out, log = hass()
    check(f"secret-refs line refused, every call too: {bad[:44]}", rc not in (0, 2) and calls == []
          and "a line labgate-api doesn't take" in str(out) and srclog() == [], out)
    rc, out, log = fetch()
    check(f"secret-refs line refused by the fetch too, no source run: {bad[:30]}", rc not in (0, 1) and srclog() == [], out)
write(secrets.REFS_FILE, f"HASS_TOKEN={GH}\n" * 2, 0o644)
check("secret-refs: a key twice refused", "a line labgate-api doesn't take" in str(hass()[1]))
check("config_key_ok agrees: a reference the source takes, for a key labgate takes, nothing else",
      secrets.config_key_ok("MAIL_PASSWORD", MAIL) and secrets.config_key_ok("GITHUB_TOKEN", "creds:/etc/labgate/creds/gh.cred")
      and secrets.config_key_ok("GITHUB_TOKEN", "vault:secret/labgate/gh")
      and not secrets.config_key_ok("GITHUB_TOKEN", "vault:secret/labgate/gh2")
      and not secrets.config_key_ok("GITHUB_TOKEN", "creds:/etc/a b") and not secrets.config_key_ok("MAIL_USER", "box@example.com")
      and not secrets.config_key_ok("OP_SERVICE_ACCOUNT_TOKEN", GH) and not secrets.config_key_ok("GITHUB_TOKEN", "1password:-x"))
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})

# --- setkey: only the setkey-keys file's names, where there is one ----------------------------------------------------
write(secrets.SETKEY_KEYS_FILE, "OP_SERVICE_ACCOUNT_TOKEN\n", 0o644)
rc, out, log = run("setkey", "GITHUB_TOKEN", role="admin")
check("setkey: a name the setkey-keys file doesn't list refused before the prompt, pointing at the refs file",
      rc not in (0, 2) and "reason=setkey-not-allowed" in log and "takes only OP_SERVICE_ACCOUNT_TOKEN" in str(out)
      and "GITHUB_TOKEN=<source>:<ref>" in str(out) and posts and "event=setkey" not in log, (out, log))
rc, out, log = run("setkey", "OP_SERVICE_ACCOUNT_TOKEN", role="admin")
check("setkey: the token passes the list (then needs a terminal, as before)", "reason=setkey-no-terminal" in log
      and "setkey-not-allowed" not in log, log)
os.unlink(secrets.SETKEY_KEYS_FILE)

# --- gateway.refs_file: hl-keys, the old name on purpose: its lines are read as any refs file's ------------------------
name = secrets.REFS_FILE
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL}); fetch()
os.rename(name, secrets.LEGACY_KEYS_FILE)
secrets.REFS_FILE = secrets.LEGACY_KEYS_FILE
rc, out, log = hass()
check("refs_file: hl-keys: the calls read it, not refused as the old file", rc == 0 and auth() == "Bearer s3cret-gh", (rc, out))
write(secrets.REFS_FILE, "LEAKME\n", 0o644)
rc, out, log = fetch()
check("refs_file: hl-keys: a failed fetch's post doesn't call it an old name", rc not in (0, 1)
      and unwritten("secret-refs file can't be used") and "old name" not in posts[0], (out, posts))
refs({"HASS_TOKEN": GH, "PBS_TOKEN_SECRET": MAIL})
os.rename(secrets.LEGACY_KEYS_FILE, name)
secrets.REFS_FILE = name

# --- wait_for: the fetch waits for a source's host to resolve, then reads ----------------------------------------------
resolved, sleeps, answers, clock = [], [], [], [1000.0]
def fake_resolves(host):
    resolved.append((host, len(srclog())))   # with how many reads had run by then: none
    return answers.pop(0) if answers else True
def fake_sleep(s):
    sleeps.append(s); clock[0] += s
real_dns = (secrets._resolves, secrets.wait_for_dns)
def waits(*ans):
    """A fetch in which the host's lookups answer ans, then True."""
    resolved.clear(); sleeps.clear(); answers[:] = ans
    return fetch()
secrets._resolves = fake_resolves   # a fake clock for the wait alone
secrets.wait_for_dns = functools.partial(real_dns[1], clock=lambda: clock[0], sleep=fake_sleep)
src = secrets.SOURCES["1password"]
rc, out, log = waits()
check("wait_for not set: no lookup, no wait", rc == 0 and resolved == [] and sleeps == [] and len(srclog()) == 2, (out, resolved))
src.wait_for = "vault.example.com"
rc, out, log = waits()
check("wait_for: resolves at once: one lookup, no wait, no line", rc == 0 and resolved == [("vault.example.com", 0)] and sleeps == []
      and "resolve" not in out, (out, resolved))
rc, out, log = waits(False, False, False)
check("wait_for: resolves later: polled until it does, then the reads, none before", rc == 0
      and resolved == [("vault.example.com", 0)] * 4 and sleeps == [2, 2, 2] and len(srclog()) == 2
      and "waited 6 s for vault.example.com to resolve" in out, (out, resolved, sleeps))
rc, out, log = waits(*[False] * 1000)
check("wait_for: never resolves: 60 s, then it reads anyway", rc == 0 and sum(sleeps) == secrets.DNS_WAIT_S == 60 and len(srclog()) == 2
      and "vault.example.com didn't resolve within 60 s; fetching anyway" in out, (out, sum(sleeps)))
secrets.SOURCES["vault"].wait_for = "unused.example.com"
waits()
check("wait_for: only the sources the refs file uses are waited for", [h for h, _ in resolved] == ["vault.example.com"], resolved)
secrets.SOURCES["vault"].wait_for = None
kept = cache()
def stopped(host):
    os.kill(os.getpid(), signal.SIGTERM); time.sleep(5); return True
secrets._resolves = stopped
rc, out, log = fetch()
for s in secrets.STOP_SIGNALS:
    signal.signal(s, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_UNBLOCK, secrets.STOP_SIGNALS)
check("wait_for: stopped while waiting: the copy as it was, no read run", rc not in (0, 1) and cache() == kept and srclog() == []
      and "stopped (SIGTERM) while waiting for DNS" in str(out), (rc, out))
check("wait_for: ... and posted, naming the host", len(posts) == 1 and "stopped (SIGTERM) while waiting for vault.example.com" in posts[0], posts)
refs(None)
secrets._resolves = fake_resolves
waits()
check("wait_for: no refs file: no lookup", resolved == [], resolved)
secrets._resolves, secrets.wait_for_dns = real_dns
src.wait_for = None
check("_resolves: a name that can't exist is False, never an error", secrets._resolves("no-such-host.invalid") is False
      and secrets._resolves("a" * 64 + ".invalid") is False)
check("_resolves: localhost is True", secrets._resolves("localhost") is True)

print("All secret-source checks passed" if not fails else f"{fails} secret-source check(s) failed")
sys.exit(1 if fails else 0)
PY
