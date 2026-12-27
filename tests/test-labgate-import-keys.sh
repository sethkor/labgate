#!/usr/bin/env bash
# labgate-api --import-keys <dir> (docs/admin-keys.md, "Keys from a secret source"): keys a secret source delivered as
# <dir>/<KEY> files, all or none, probed against their devices in a copy of secrets.env before it replaces the file;
# keys not delivered kept; the delivered names in the source-keys file, which setkey and delkey then refuse. Device
# calls go to a patched http.rest: no network. Run: tests/test-labgate-import-keys.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

HOME=$T timeout 300 python3 -I - "$PWD/tests" "$T" <<'PY'
import contextlib, io, os, pwd, shutil, stat, sys, tempfile
sys.dont_write_bytecode = True
TESTS, T = sys.argv[1:3]
sys.path.insert(0, TESTS)
import labgatecore, stubhttp
hl = labgatecore.load(stubhttp.install(os.path.join(T, "gw"), {}), "hl")
from labgate import cli, gateway, http, policy, secrets
fails = 0
def check(name, cond, got=""):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"\n     got: {str(got)[:600]}")); fails += 0 if cond else 1
# Run as root (CI's containers), the import works on secrets.env as the owner of its directory: here nobody's
ROOT = os.geteuid() == 0
OWNER = pwd.getpwnam("nobody") if ROOT else None
def own(path):
    if ROOT:
        os.chown(path, OWNER.pw_uid, OWNER.pw_gid)
os.makedirs(os.path.join(T, "cfg"), mode=0o700); own(os.path.join(T, "cfg"))
if ROOT:
    os.chmod(T, 0o755)
    for d in (".local", ".local/state", ".local/state/labgate"):
        os.makedirs(os.path.join(T, d), mode=0o755, exist_ok=True); own(os.path.join(T, d))
gateway.SECRETS = os.path.join(T, "cfg", "secrets.env")
gateway.TARGETS_FILE = os.path.join(T, "no-targets")
secrets.REFS_FILE = os.path.join(T, "secret-refs")
secrets.LEGACY_KEYS_FILE = os.path.join(T, "hl-keys")
secrets.SETKEY_KEYS_FILE = os.path.join(T, "setkey-keys")
secrets.SOURCE_KEYS_FILE = os.path.join(T, "source-keys")
gateway.NOTIFIER = "slack"   # the tests' labgate.yaml has notify: none; the import's posts are checked here
policy.NOTICE_SINK = os.path.join(T, "notices")   # the import's journal lines, never the host's journal
def write_sink():   # emptied before each run, and the gateway user's: the import journals as it too
    open(policy.NOTICE_SINK, "w").close(); own(policy.NOTICE_SINK)
def notices():
    with contextlib.suppress(FileNotFoundError):
        return open(policy.NOTICE_SINK).read().splitlines()
    return []
if ROOT:   # supplementary groups nobody hasn't, to see the import put them back
    os.setgroups([0, 4242])
GROUPS = sorted(os.getgroups())
posts = []
policy.post = lambda text, webhook=None: posts.append(text) or True
policy.post_or_spool = lambda text: posts.append(text) or "posted"
policy.grouped = lambda kind, text, item=None: posts.append(text) or "posted"
calls, answer = [], [200]
def rest(base, headers, unwrap, ctx, method, path, body, timeout=None, redirects=False):
    calls.append((base, headers, method, path))
    if isinstance(answer[0], Exception):
        raise answer[0]
    return answer[0], {}
http.rest = rest
AUDIT = os.path.join(T, "audit.log")
os.environ["HL_AUDIT_FILE"] = AUDIT
SRC = os.path.join(T, "delivered")
DEVICE = {"HL_TARGETS": "pve pbs hass", "HASS_TOKEN": "h", "PVE_TOKEN_ID": "c@pve!x", "PVE_TOKEN_SECRET": "p",
          "PBS_TOKEN_ID": "c@pbs!x", "PBS_TOKEN_SECRET": "b"}
def write(path, text, mode=0o600):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w" if isinstance(text, str) else "wb") as f:
        f.write(text)
    os.chmod(path, mode)
def write_secrets(kv):
    write(gateway.SECRETS, "# a comment kept\n" + "".join(f"{k}={v}\n" for k, v in kv.items()))
    own(gateway.SECRETS)
def deliver(kv):
    if os.path.isdir(SRC):
        for n in os.listdir(SRC):
            os.unlink(os.path.join(SRC, n))
    else:
        os.makedirs(SRC, mode=0o700)
    for k, v in kv.items():
        write(os.path.join(SRC, k), v)
def body():
    return open(gateway.SECRETS).read()
def left():
    return sorted(os.listdir(SRC)) if os.path.isdir(SRC) else None
def strays():   # a staged copy left behind
    return [n for n in os.listdir(os.path.dirname(gateway.SECRETS)) if n.startswith(".secrets.env.")]
def run(*args, restricted=False, role="admin"):
    calls.clear(); posts.clear(); write_sink()
    with contextlib.suppress(FileNotFoundError):
        os.unlink(AUDIT)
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
def imp():
    return run("--import-keys", SRC)
NEW = "n3w-pve-s3cret"

# --- nothing delivered ------------------------------------------------------------------------------------------------
write_secrets(DEVICE); before = body()
rc, out, _ = imp()
check("no directory: nothing delivered, exit 0, unchanged", rc == 0 and "nothing delivered" in out and body() == before
      and not posts and not notices() and not os.path.exists(secrets.SOURCE_KEYS_FILE), (rc, out, notices()))
deliver({})
rc, out, _ = imp()
check("an empty directory: nothing delivered, exit 0, unchanged", rc == 0 and "nothing delivered" in out
      and body() == before and not posts and not notices(), (rc, out, notices()))

# --- a delivery: the changed key probed and set, the rest kept ----------------------------------------------------------
deliver({"PVE_TOKEN_SECRET": NEW + "\n", "HASS_TOKEN": "h"})
rc, out, _ = imp()
env = secrets.load_env()
check("import: exit 0, the changed key set, the delivered unchanged one and every key not delivered kept",
      rc == 0 and env["PVE_TOKEN_SECRET"] == NEW and env["HASS_TOKEN"] == "h" and env["PBS_TOKEN_SECRET"] == "b"
      and env["HL_TARGETS"] == "pve pbs hass" and "# a comment kept" in body(), (rc, out, body()))
check("import: only the changed key's device probed, with the new value",
      len(calls) == 1 and calls[0][3] == "/version" and NEW in str(calls[0][1]), calls)
check("import: one 🔑 post naming the changed key only, never a value",
      len(posts) == 1 and ":key:" in posts[0] and "PVE_TOKEN_SECRET" in posts[0] and "HASS_TOKEN" not in posts[0]
      and NEW not in posts[0] + out, (posts, out))
check("import: one journal line naming the changed key, never a value",
      len(notices()) == 1 and ":key:" in notices()[0] and "PVE_TOKEN_SECRET" in notices()[0]
      and NEW not in notices()[0], notices())
check("import: secrets.env 600, no staged copy left, the delivered files removed",
      stat.S_IMODE(os.stat(gateway.SECRETS).st_mode) == 0o600 and not strays() and left() == [], (strays(), left()))
check("import: secrets.env stays the gateway user's (run as root: the directory's owner)",
      not ROOT or os.stat(gateway.SECRETS).st_uid == OWNER.pw_uid, os.stat(gateway.SECRETS))
check("import: the delivered names in the source-keys file, 0644",
      secrets.source_keys() == {"PVE_TOKEN_SECRET", "HASS_TOKEN"}
      and stat.S_IMODE(os.stat(secrets.SOURCE_KEYS_FILE).st_mode) == 0o644, secrets.source_keys())

# --- setkey and delkey refuse a delivered key, not the others ----------------------------------------------------------
for cmd in ("setkey", "delkey"):
    rc, out, log = run(cmd, "PVE_TOKEN_SECRET", restricted=True)
    check(f"{cmd} of a delivered key: refused, pointing at the source", rc == 3 and f"reason={cmd}-from-source" in log
          and "comes from a secret source" in out and posts, (rc, out, log))
    rc, out, log = run(cmd, "PBS_TOKEN_SECRET", restricted=True)
    check(f"{cmd} of a key not delivered: as before (needs a terminal)", f"reason={cmd}-no-terminal" in log
          and "from-source" not in log, (rc, out, log))
os.unlink(secrets.SOURCE_KEYS_FILE); os.makedirs(secrets.SOURCE_KEYS_FILE)
rc, out, log = run("setkey", "PBS_TOKEN_SECRET", restricted=True)
check("a source-keys file that can't be read: setkey refuses every name (fail closed)",
      rc == 3 and "reason=setkey-from-source" in log and "can't be read" in out, (rc, out, log))
os.rmdir(secrets.SOURCE_KEYS_FILE)
write(secrets.SOURCE_KEYS_FILE, "PVE_TOKEN_SECRET\n" + "X\n" * (secrets.SOURCE_KEYS_MAX // 2), 0o644)
rc, out, log = run("setkey", "PBS_TOKEN_SECRET", restricted=True)
check("a source-keys file over its limit: setkey refuses every name (fail closed), not a list cut short",
      secrets.source_keys() is None and rc == 3 and "reason=setkey-from-source" in log
      and str(secrets.SOURCE_KEYS_MAX) in out, (rc, out, log))
os.unlink(secrets.SOURCE_KEYS_FILE)

# --- the same values again: nothing changed, nothing posted -------------------------------------------------------------
deliver({"PVE_TOKEN_SECRET": NEW, "HASS_TOKEN": "h"}); before = body()
rc, out, _ = imp()
check("the same values again: exit 0, nothing probed or posted, files removed", rc == 0 and "none changed" in out
      and body() == before and not calls and not posts and left() == [], (rc, out, posts))
check("the same values again: one journal line saying none changed", len(notices()) == 1
      and "none changed" in notices()[0], notices())

# --- a probe that fails: secrets.env unchanged, exit 1, ⛔ ---------------------------------------------------------------
for why, a in (("HTTP 401", 401), ("unreachable", OSError("no route"))):
    deliver({"PVE_TOKEN_SECRET": "bad-" + NEW, "PBS_TOKEN_SECRET": "b2"}); before = body(); answer[0] = a
    rc, out, _ = imp()
    check(f"a probe that fails ({why}): exit 1, secrets.env unchanged, no staged copy, the files kept",
          rc == 1 and body() == before and not strays() and left() == ["PBS_TOKEN_SECRET", "PVE_TOKEN_SECRET"],
          (rc, out, left()))
    check(f"a probe that fails ({why}): one ⛔ naming the keys and the device, no value",
          len(posts) == 1 and ":no_entry:" in posts[0] and "PVE_TOKEN_SECRET" in posts[0] and "pve" in posts[0]
          and "bad-" + NEW not in posts[0] + out and "b2" not in posts[0], posts)
    check(f"a probe that fails ({why}): the same line in the journal, no value", len(notices()) == 1
          and posts[0] in notices()[0] and "bad-" + NEW not in notices()[0], notices())
answer[0] = 200
deliver({"PVE_TOKEN_SECRET": "op://Vault/item/field"}); before = body()
rc, out, _ = imp()
check("a value that's a reference: load_env refuses the copy, exit 1, unchanged", rc == 1 and body() == before
      and not calls and not strays(), (rc, out))

# --- refused, all or none: nothing changed, nothing removed -------------------------------------------------------------
def refused(name, files, reason):
    deliver(files); b = body(); k = secrets.source_keys()
    rc, out, _ = imp()
    check(f"refused: {name}", rc == 3 and body() == b and secrets.source_keys() == k and left() == sorted(files)
          and not calls and posts and ":no_entry:" in posts[0] and f"({reason}" in posts[0]
          and len(notices()) == 1 and f"({reason}" in notices()[0], (rc, out, posts, notices()))
refused("a *_URL name", {"PVE_TOKEN_SECRET": "x1", "PVE_URL": "https://192.0.2.9"}, "bad-name")
refused("a Slack name", {"SLACK_WEBHOOK": "x"}, "bad-name")
refused("a lower-case name", {"pve_token": "x"}, "bad-name")
refused("a name over 64 characters", {"K" * 65: "x"}, "bad-name")
refused("names over the source-keys file's limit", {f"K{i:063d}": "x" for i in range(secrets.SOURCE_KEYS_MAX // 65 + 1)},
        "too-many")
refused("an empty value", {"PVE_TOKEN_SECRET": "\n"}, "bad-value")
refused("two lines", {"PVE_TOKEN_SECRET": "a\nb"}, "bad-value")
refused("not UTF-8", {"PVE_TOKEN_SECRET": b"\xff\xfe"}, "bad-value")
refused("over the size limit", {"PVE_TOKEN_SECRET": "x" * (secrets.MAX_VALUE + 1)}, "bad-value")
deliver({}); os.symlink(gateway.SECRETS, os.path.join(SRC, "PVE_TOKEN_SECRET")); b = body()
rc, out, _ = imp()
check("refused: a link in place of a file", rc == 3 and body() == b and "bad-file" in posts[0], (rc, out, posts))
write(secrets.SETKEY_KEYS_FILE, "HASS_TOKEN\n", 0o644)
refused("a name the setkey-keys file doesn't list", {"PVE_TOKEN_SECRET": "x1"}, "not-allowed")
os.unlink(secrets.SETKEY_KEYS_FILE)
read_refs = secrets.read_refs_file   # the file's own checks are test-labgate-secret-sources.sh's
secrets.read_refs_file = lambda: {"PBS_TOKEN_SECRET": "creds:/etc/labgate/creds/pbs.cred"}
refused("a key the secret-refs file has", {"PBS_TOKEN_SECRET": "x1"}, "in-refs")
secrets.read_refs_file = read_refs

refused("a value in quotes", {"PVE_TOKEN_SECRET": "'x1'"}, "bad-value")
deliver({"PVE_TOKEN_SECRET": "x1"}); os.chmod(os.path.join(SRC, "PVE_TOKEN_SECRET"), 0o620); b = body()
rc, out, _ = imp()
check("refused: a file others could write", rc == 3 and body() == b and "bad-file" in posts[0], (rc, out, posts))
deliver({"PVE_TOKEN_SECRET": "x1"}); os.chmod(SRC, 0o770); b = body()
rc, out, _ = imp()
check("refused: a directory others could write", rc == 3 and body() == b and "bad-dir" in posts[0], (rc, out, posts))
os.chmod(SRC, 0o700)

# --- the override and HL_TARGETS: ⛔ as setkey's override; HL_TARGETS probes every enabled target -----------------------
deliver({"PVE_TLS_INSECURE": "1"})
rc, out, _ = imp()
check("a TLS override: its device probed, posted ⛔", rc == 0 and len(calls) == 1 and len(posts) == 1
      and posts[0].startswith(":no_entry:") and "PVE_TLS_INSECURE" in posts[0], (rc, out, calls, posts))
deliver({"HL_TARGETS": "pve pbs"})
rc, out, _ = imp()
check("HL_TARGETS: every target it enables probed, posted ⛔", rc == 0 and len(calls) == 2 and len(posts) == 1
      and posts[0].startswith(":no_entry:"), (rc, out, calls, posts))
deliver({"HL_TARGETS": "pve pbs hass"}); imp()

# --- secrets.env with a key twice: the last one counts, as load_env reads it ------------------------------------------
write(gateway.SECRETS, body() + "HASS_TOKEN=older\n"); own(gateway.SECRETS)
deliver({"HASS_TOKEN": "h"})
rc, out, _ = imp()
check("a key twice: compared with the last line, as load_env, then set once", rc == 0
      and secrets.load_env()["HASS_TOKEN"] == "h" and body().count("HASS_TOKEN=") == 1, (rc, out, body()))
check("run as root: euid, egid and groups put back", not ROOT or ((os.geteuid(), os.getegid()) == (0, 0)
      and sorted(os.getgroups()) == GROUPS and 4242 in GROUPS), (os.geteuid(), os.getegid(), os.getgroups()))

# --- a key no labgate.yaml target uses: set, said not probed ------------------------------------------------------------
deliver({"GITHUB_TOKEN": "gh-value"})
rc, out, _ = imp()
check("a key no target uses: set, not probed, said so", rc == 0 and secrets.load_env()["GITHUB_TOKEN"] == "gh-value"
      and not calls and "not probed" in out and "GITHUB_TOKEN" in out, (rc, out))
check("each import replaces the source-keys file with what it delivered", secrets.source_keys() == {"GITHUB_TOKEN"},
      secrets.source_keys())

# --- a changed key whose target HL_TARGETS leaves out: set, said not probed --------------------------------------------
write_secrets({**DEVICE, "HL_TARGETS": "pve hass"})
deliver({"PBS_TOKEN_SECRET": "b-disabled"})
rc, out, _ = imp()
check("a key of a disabled target: set, not probed, said so", rc == 0
      and secrets.load_env()["PBS_TOKEN_SECRET"] == "b-disabled" and not calls
      and "not probed, no enabled labgate.yaml target uses them: PBS_TOKEN_SECRET" in out, (rc, out, calls))
write_secrets(DEVICE)

# --- run as root with root's secrets directory (root's HOME, say): refused -------------------------------------------
if ROOT:
    deliver({"PVE_TOKEN_SECRET": "x8"}); b = body()
    os.chown(os.path.join(T, "cfg"), 0, 0)
    rc, out, _ = imp()
    check("as root, a secrets directory that's root's: refused, unchanged", rc == 3 and body() == b
          and "HOME" in out and left() == ["PVE_TOKEN_SECRET"], (rc, out))
    own(os.path.join(T, "cfg"))
    # a parent of it that's a link out of the gateway user's home: another place root would be led to
    away = tempfile.mkdtemp()
    try:
        os.chmod(away, 0o755)
        os.mkdir(os.path.join(away, "cfg"), 0o700); own(os.path.join(away, "cfg"))
        os.symlink(away, os.path.join(T, "leads"))
        kept, gateway.SECRETS = gateway.SECRETS, os.path.join(T, "leads", "cfg", "secrets.env")
        rc, out, _ = imp()
        check("as root, a secrets directory that leads outside the home: refused, nothing written there", rc == 3
              and "leads outside" in out and posts and "(no-secrets-dir" in posts[0]
              and os.listdir(os.path.join(away, "cfg")) == [] and left() == ["PVE_TOKEN_SECRET"], (rc, out, posts))
        gateway.SECRETS = kept
    finally:
        shutil.rmtree(away)
    check("... and the usual one is as it was", body() == b)

# --- never through labgate-ssh ------------------------------------------------------------------------------------------
deliver({"PVE_TOKEN_SECRET": "x9"}); b = body()
for role in ("admin", "agent"):
    rc, out, log = run("--import-keys", SRC, restricted=True, role=role)
    check(f"through labgate-ssh ({role}): refused, posted, unchanged", rc == 3 and "reason=import-keys-restricted" in log
          and posts and body() == b and left() == ["PVE_TOKEN_SECRET"], (rc, out, log))
rc, out, _ = run("--import-keys")
check("--import-keys without a directory: usage", rc == 2, (rc, out))

print("All import-keys checks passed" if not fails else f"{fails} import-keys check(s) failed")
sys.exit(1 if fails else 0)
PY
