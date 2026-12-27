#!/usr/bin/env bash
# The plugin loader (labgate.plugins, docs/extending.md "Rules for plugins"): lib/plugins/*.py loaded in name order; one
# that can't be used (wrong owner or mode, a link, raises, the wrong PLUGIN_API, a name the core or an earlier plugin
# has) is left out whole while the others load. Then each hook on an installed gateway (tests/stubhttp.py): a command
# of a plugin's own (api.command) for each role and with the plugin left out, --help lines (api.usage), the timer's log
# in a summary (api.timer_posts), and a plugin's secret never being a device's key (SECRET_KEYS, api.secret_key), also
# while the plugin fails. Needs python3-yaml. No network. Run: tests/test-labgate-plugins.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 300 python3 -I - "$PWD/tests" "$PWD/lib" "$T" <<'PY'
import ast, json, os, re, sys, textwrap
sys.dont_write_bytecode = True
TESTS, LIB, T = sys.argv[1:4]
sys.path[:0] = [TESTS, LIB]
import labgate
from labgate import plugins
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:500]}"))
    fails += 0 if cond else 1

ME = os.getuid()
TAKEN = {"target": {"nas", "check"}, "role": {"agent", "admin"}, "group kind": {"write", "admin", "refused"}}
n = [0]
def put(path, src):
    with open(path, "w") as fh:
        fh.write(textwrap.dedent(src))
    os.chmod(path, 0o644)
def plugdir(files, mode=0o755):
    """A fresh plugin directory with these {name: source} files (0644), its mode as given."""
    n[0] += 1
    d = os.path.join(T, f"p{n[0]}"); os.mkdir(d)
    for name, src in files.items():
        put(os.path.join(d, name), src)
    os.chmod(d, mode)
    return d
def good(name, extra="", top=""):
    """A plugin with a target called name; extra: a statement at the end of register; top: a line before it all."""
    return f"""{top}
from labgate.plugins import Role
from labgate.targets import Target
PLUGIN_API = 1
def word(w, ts): return 200, "went"
def register(api):
    api.target("{name}", Target(base=lambda env: "https://{name}.example", auth=lambda env: {{}},
                                ctx=lambda env: None, probe=("GET", "/"), commands={{"go": word}}, opt_in=True))
    {extra or "pass"}
"""
def load(files, mode=0o755, owner=ME):
    return plugins.load(plugdir(files, mode), owner, None, TAKEN)

# --- the contract, the order, and what a plugin registers -----------------------------------------------------------
check("PLUGIN_API is still 1: plugins written for 0.10.0 load as they are", labgate.PLUGIN_API == 1)
check("a missing directory is no plugins", not plugins.load(os.path.join(T, "none"), ME, None, TAKEN).modules)
L = load({"b_two.py": good("two", 'api.action("two", "go", 60); api.refusals("two-bad")'),
          "a_one.py": good("one", 'api.group_kind("onething", ":x:", timer=True); api.timer_posts("write", "refused"); '
                                  'api.check_line(lambda env, ts: "one ok")'),
          "notes.txt": "not a plugin", "_helper.py": "raise SystemExit('never run')", "__init__.py": ""})
check("loaded in name order, only *.py, none starting with _", list(L.modules) == ["a_one", "b_two"]
      and list(L.targets) == ["one", "two"] and not L.left_out, (list(L.modules), L.left_out))
check("their registrations are kept", L.actions == [("two", "go", 60)] and L.refusals == {"two-bad"}
      and L.group_kinds == {"onething": ":x:"} and L.timer_kinds == {"onething", "write", "refused"}
      and len(L.check_lines) == 1, vars(L))
check("a plugin that uses none of the new hooks adds none", not L.commands and not L.usage_lines and not L.secret_keys)

# --- left out alone: the others still load --------------------------------------------------------------------------
def leftout(name, files, want):
    L = load({"a_ok.py": good("ok"), **files})
    bad = [k for k in L.left_out if k != "a_ok"]
    check("left out: " + name, len(bad) == 1 and want in L.left_out[bad[0]] and list(L.modules) == ["a_ok"],
          (L.left_out, list(L.modules)))
    return L
def bad(name, extra, want, ok=None):
    """b_bad.py, whose register ends with extra, is left out for want; ok: a_ok.py's own extra."""
    files = {"b_bad.py": good("bb", extra)}
    if ok:
        files["a_ok.py"] = good("ok", ok)
    return leftout(name, files, want)
L = leftout("it raises on import", {"b_bad.py": "PLUGIN_API = 1\nraise RuntimeError('boom')\n"}, "it raised RuntimeError: boom")
check("... blind: what it would have added isn't known", L.blind == {"b_bad"} and not L.role_claims, L.blind)
L = bad("it raises half-way through register", 'api.action("bb", "go", 60); 1/0', "it raised ZeroDivisionError")
check("... whole: none of what it added before is kept, but its target is known to be its", "bb" not in L.targets
      and not L.actions and L.claims.get("bb") == "b_bad" and L.claims.get("b_bad") == "b_bad", (L.targets, L.claims))
bad("SystemExit in register", "raise SystemExit(3)", "it raised SystemExit")
leftout("the wrong PLUGIN_API", {"b_bad.py": good("bb").replace("PLUGIN_API = 1", "PLUGIN_API = 2")},
        "it's for PLUGIN_API 2, this core's is 1")
leftout("no PLUGIN_API", {"b_bad.py": "def register(api): pass\n"}, "it's for PLUGIN_API None")
leftout("no register", {"b_bad.py": "PLUGIN_API = 1\n"}, "it has no register(api)")
leftout("a bad file name", {"Bad-name.py": good("bn")}, "its file name")
leftout("a labgate.yaml target's name", {"b_bad.py": good("nas")}, "target nas is already the core's or another plugin's")
leftout("a target an earlier plugin has", {"b_bad.py": good("ok")}, "target ok is already")
for name in ("x", "Box", "a_b", "9box", "x" * 32):
    leftout(f"a target {name[:12]!r} that isn't a target name", {"b_bad.py": good(name)}, "isn't a target name")
bad("a core role", 'api.role("admin", object())', "role admin is already")
bad("a core group kind", 'api.group_kind("write", ":x:")', "group kind write is already")
bad("an action for a target that isn't its own", 'api.action("ok", "go", 60)', "action ok go isn't a command")
L = bad("a role it adds, then raises", 'api.role("tester", Role(("t-only", "no"))); 1/0', "it raised")
check("... its role is known to be its", L.role_claims.get("tester") == "b_bad" and L.claims.get("tester") == "b_bad")
d = plugdir({"a_ok.py": good("ok")})
L = plugins.load(d, ME + 1, None, TAKEN)
check("left out: a directory owned by someone else", not L.modules and "is owned by uid" in L.left_out.get("a_ok", ""), L.left_out)
L = load({"a_ok.py": good("ok")}, mode=0o775)
check("left out: every plugin in a group-writable directory", not L.modules and "is writable" in L.left_out.get("a_ok", ""), L.left_out)

# --- api.timer_posts: the core's kinds only --------------------------------------------------------------------------
for kind in ("nope", "", None, "onething"):
    L = bad(f"timer_posts({kind!r}), not one of the core's kinds", f"api.timer_posts('write', {kind!r})",
            "isn't one of the core's group kinds")
    check("... and it adds none", not L.timer_kinds, L.timer_kinds)

# --- api.command: a first word nothing else may take ------------------------------------------------------------------
CMD = 'api.command("cw", lambda args, argv, env, ts: 7)'
ROLE = 'api.role("two", Role(("t-only", "no"), prefix="cw", commands={"cw": word}))'
L = load({"a_ok.py": good("ok", CMD)})
check("a command is kept, by its word", list(L.commands) == ["cw"] and L.commands["cw"]([], [], {}, {}) == 7
      and not L.left_out, (L.commands, L.left_out))
bad("a command that's one of the core's words", CMD.replace("cw", "check"), "command check is already")
bad("a command that's a labgate.yaml target", CMD.replace("cw", "nas"), "command nas is already")
bad("a command that's its own target", CMD.replace("cw", "bb"), "command bb is already")
bad("a target that's its own command", CMD + '; api.target("cw", api.targets["bb"])', "target cw is already")
bad("the same command twice", CMD + "; " + CMD, "command cw is already")
bad("a command an earlier plugin has", CMD, "command cw is already", ok=CMD)
bad("a prefix that's an earlier plugin's command", ROLE, "target cw is already", ok=CMD)
bad("a command that's an earlier plugin's prefix", CMD, "command cw is already", ok=ROLE)
bad("a prefix that's its own command", CMD + "; " + ROLE, "target cw is already")
bad("a command that's its own role's prefix", ROLE + "; " + CMD, "command cw is already")
bad("a target named after an earlier plugin's command", 'api.target("cw", api.targets["bb"])', "target cw is already", ok=CMD)
for word in ("Cw", "--cw", "c w", "", None):
    bad(f"a command {word!r} that isn't a name", f"api.command({word!r}, print)", "isn't a name")
bad("a command that isn't a function", 'api.command("cw", "go")', "command cw isn't a function")
L = bad("a command it adds, then raises", CMD + "; 1/0", "it raised")
check("... not kept, and known to be its", not L.commands and L.claims.get("cw") == "b_bad", (L.commands, L.claims))

# --- api.usage: plain text, one line each, bounded --------------------------------------------------------------------
CALL, NOTE, LINES = plugins.USAGE_CALL_MAX, plugins.USAGE_NOTE_MAX, plugins.USAGE_LINES_MAX
L = load({"b_two.py": good("two", 'api.usage("two go", "second")'),
          "a_one.py": good("one", f'api.usage("o" * {CALL}, "n" * {NOTE}); api.usage("one …", "first")')})
check("usage lines are kept in order, at their longest too", not L.left_out and L.usage_lines == [
      ("o" * CALL, "n" * NOTE), ("one …", "first"), ("two go", "second")], (L.usage_lines, L.left_out))
L = load({"a_one.py": good("one", f'[api.usage("x", "n") for _ in range({LINES})]')})
check(f"{LINES} usage lines are fine", len(L.usage_lines) == LINES and not L.left_out, L.left_out)
for what, call, note in (("a call too long", "x" * (CALL + 1), "n"), ("an empty call", " ", "n"),
                         ("a call with a newline", "x\ny", "n"), ("a call that isn't text", 3, "n"),
                         ("a note too long", "x", "n" * (NOTE + 1)), ("an empty note", "x", ""),
                         ("a note with an escape", "x", "\x1b[31mred"), ("a note with a tab", "x", "a\tb"),
                         ("a note with a line separator", "x", "a\u2028b"), ("a note that isn't text", "x", None)):
    L = bad(f"a usage line with {what}", f"api.usage('fine', 'fine'); api.usage({call!r}, {note!r})", "a usage line's")
    check("... none of its lines kept", not L.usage_lines, L.usage_lines)
bad("more usage lines than the most", f'[api.usage("x", "n") for _ in range({LINES + 1})]', f"it adds over {LINES} usage lines")

# --- a plugin's own secrets: api.secret_key, and the SECRET_KEYS line read before the file runs ------------------------
L = load({"a_ok.py": good("ok", 'api.secret_key("OK_TOKEN", "OKS_")'),
          "b_two.py": good("two", 'api.secret_key("TWO_KEY")', top='SECRET_KEYS = ("TWO_",)')})
check("every loaded plugin's names are kept, from both", L.secret_keys == {"OK_TOKEN", "OKS_", "TWO_KEY", "TWO_"}
      and not L.left_out, (L.secret_keys, L.left_out))
for key in ("ok_token", "1KEY", "A-B", "A B", "", "_X", "K" * 65, None, 5):
    L = bad(f"a secret_key {str(key)[:12]!r} that isn't a key's name", f"api.secret_key('BB_OK', {key!r})",
            "isn't a secrets.env key's name")
    check("... and that call adds none", not L.secret_keys, L.secret_keys)
L = bad("secret_key, then it raises", 'api.secret_key("BB_"); 1/0', "it raised ZeroDivisionError")
check("... its names hold: the secret is still in secrets.env", L.secret_keys == {"BB_"}, L.secret_keys)
LINE = 'SECRET_KEYS = ("BB_", "B2_TOKEN")'
for what, src, want in (
        ("fails on import", good("bb", top=LINE + "\nraise RuntimeError('boom')"), "it raised RuntimeError: boom"),
        ("fails on import before that line", good("bb", top="import no_such_module\n" + LINE), "it raised ModuleNotFoundError"),
        ("has a syntax error", good("bb", top=LINE) + "\ndef broken(:\n", "it raised SyntaxError"),
        ("has the wrong PLUGIN_API", good("bb", top=LINE).replace("API = 1", "API = 9"), "it's for PLUGIN_API 9"),
        ("has no register", "PLUGIN_API = 1\n" + LINE + "\n", "it has no register"),
        ("raises in register", good("bb", "1/0", top=LINE), "it raised ZeroDivisionError"),
        ("clashes with another", good("ok", top=LINE), "target ok is already")):
    L = leftout(f"a plugin with SECRET_KEYS that {what}", {"b_bad.py": src}, want)
    check("... its names hold", L.secret_keys == {"BB_", "B2_TOKEN"}, L.secret_keys)
for what, line, names in (
        ("a list", 'SECRET_KEYS = ["BB_"]', {"BB_"}),
        ("with brackets in a comment inside it", 'SECRET_KEYS = (\n    "BB_",   # (ours)\n    "B2_",   # [too]\n)', {"BB_", "B2_"}),
        ("over several lines, with a comment", 'SECRET_KEYS = (\n    "BB_",   # ours\n    "B2_",\n)', {"BB_", "B2_"}),
        ("with a comment after it", 'SECRET_KEYS = ("BB_",)   # every key (ours)', {"BB_"}),
        ("no spaces", 'SECRET_KEYS=("BB_",)', {"BB_"}),
        ("empty", "SECRET_KEYS = ()", set())):
    L = load({"b_two.py": good("two", top=line)})
    check(f"SECRET_KEYS: {what}", not L.left_out and L.secret_keys == names, (L.left_out, L.secret_keys))
L = load({"b_two.py": good("two", top='SECRET_KEYS = ("BB_",)').replace("\n", "\r\n")})
check("SECRET_KEYS: a file with CRLF line ends", not L.left_out and L.secret_keys == {"BB_"}, (L.left_out, L.secret_keys))
for what, line, want in (
        ("computed", 'SECRET_KEYS = tuple(["BB_"])', "isn't a plain list of names"),
        ("joined", 'SECRET_KEYS = ("BB_",) + ("B2_",)', "isn't a plain list of names"),
        ("added to", 'SECRET_KEYS = ("BB_",)\nSECRET_KEYS += ("B2_",)', "isn't a plain list of names"),
        ("annotated", 'SECRET_KEYS: tuple = ("BB_",)', "isn't a plain list of names"),
        ("a str: no comma", 'SECRET_KEYS = ("BB_")', "with the comma"),
        ("a name, not text", 'X = "BB_"\nSECRET_KEYS = (X,)', "with the comma"),
        ("a bad name", 'SECRET_KEYS = ("bb_",)', "isn't a secrets.env key's name"),
        ("a number", "SECRET_KEYS = (5,)", "isn't a secrets.env key's name"),
        ("set where the line isn't seen", 'if True:\n    SECRET_KEYS = ("BB_",)', "isn't on a line of its own")):
    L = leftout(f"SECRET_KEYS that's {what}", {"b_bad.py": good("bb", top=line)}, want)
    names = set(re.findall('"(B[B2]_)"', line)) if "X =" not in line else set()
    check(f"... the names that can be read there still hold: {sorted(names)}", L.secret_keys == names, L.secret_keys)
L = leftout("SECRET_KEYS with one bad name, over several lines", {"b_bad.py": good("bb", top='SECRET_KEYS = (\n    "BB_",\n\n    "b2",\n'
            '    "B3_KEY",\n)\nOTHER = "B4_"')}, "isn't a secrets.env key's name")
check("... the good ones hold, and nothing after the list is taken for one", L.secret_keys == {"BB_", "B3_KEY"}, L.secret_keys)
d = plugdir({"b_bad.py": good("bb", top=LINE), "a_ok.py": good("ok")}); os.chmod(os.path.join(d, "b_bad.py"), 0o664)
L = plugins.load(d, ME, None, TAKEN)
check("a file that isn't trusted (group-writable) names nothing", list(L.modules) == ["a_ok"]
      and "writable by group or other" in L.left_out.get("b_bad", "") and not L.secret_keys, (L.left_out, L.secret_keys))

# --- on an installed gateway --------------------------------------------------------------------------------------------
import labgatecore, stubhttp
YAML = "gateway: {name: testgw}\nnotify: none\n"
PUSHER = '''
SECRET_KEYS = ("PUSHER_",)
import json, sys
from labgate import gateway, policy
PLUGIN_API = 1

def git(args, argv, env, ts):
    if gateway.role() != gateway.CALLER_ROLE:
        policy.refuse("git-role", f"{gateway.PROG}: git push is for the {gateway.CALLER_ROLE} key only", "git")
    policy.audit("call", target="git", status="done")
    print(json.dumps({"args": args, "argv": argv, "key": env.get("PUSHER_KEY"), "ts": sorted(ts), "stdin": sys.stdin.read()}))
    return 7

def register(api):
    api.command("git", git)
    api.usage("git push <repo> <branch>", "push a branch from a bundle on stdin")
    api.timer_posts("write")
'''
def gw_with(files, yaml=YAML, plugins=False):
    n[0] += 1
    d = os.path.join(T, f"g{n[0]}"); os.mkdir(d)
    gw = stubhttp.Gateway(d, yaml, {"PUSHER_KEY": "k1"}, plugins=plugins)
    for name, src in files.items():
        put(os.path.join(gw.dir, "lib", "plugins", name), src)
    return gw
PUSH = ("git", "push", "repo", "branch")
gw = gw_with({"pusher.py": PUSHER}, plugins=True)   # with the demo plugin's roles vm (a prefix) and scoped
rc, out, err, log = gw.run(*PUSH, "--max", "5", stdin="a bundle")
check("command: runs, its exit code is the call's", rc == 7 and "event=refused" not in log and "target=git" in log, (rc, err, log))
check("command: it gets the words, everything typed, secrets.env, the targets, and stdin", out and json.loads(out) == {
      "args": list(PUSH), "argv": [*PUSH, "--max", "5"], "key": "k1", "ts": [], "stdin": "a bundle"}, out)
check("command: labgate's own line first, without the words", [l for l in log.splitlines() if "target=git" in l
      and "status=start" in l] == log.splitlines()[:1] and "branch" not in log, log)
quiet = gw_with({"q.py": """
import sys
PLUGIN_API = 1
def register(api):
    api.command("quiet", lambda args, *_: sys.exit("broke") if len(args) > 1 else 0)
"""})
rc, out, err, log = quiet.run("quiet", stdin="")
check("command: one whose plugin logs nothing still leaves a line", rc == 0 and len(log.splitlines()) == 1
      and "event=call" in log and "target=quiet" in log and "status=start" in log, (rc, err, log))
rc, out, err, log = quiet.run("quiet", "x", stdin="")
check("command: ... and one that fails leaves a second, saying so", rc == 1 and len(log.splitlines()) == 2
      and "reason=error:SystemExit" in log, (rc, err, log))
rc, out, err, log = gw.run("--", "git", "push", "--jq", stdin="")
check("command: words after -- are its own", rc == 7 and json.loads(out)["args"] == ["git", "push", "--jq"], (rc, out, err))
rc, out, err, log = gw.run(*PUSH, role="admin", stdin="")
check("command, role admin: it reaches the plugin, whose own refusal stands", rc == 3 and out == ""
      and "git push is for the agent key only" in err and "reason=git-role" in log, (rc, err, log))
rc, out, err, log = gw.run(*PUSH, role="scoped", stdin="")
check("command, another plugin's role: refused by the core first", rc == 3 and out == "" and "reason=scoped-only" in log, (rc, err, log))
rc, out, err, log = gw.run(*PUSH, role="vm", stdin="")
check("command, a role with a prefix: its own plugin's command answers (`vm git push`), never the other's", rc == 1
      and "vm: status|start <id>" in out and "target=git" not in log, (rc, out, err, log))
for role in ("agent", "admin", "scoped"):
    rc, out, err, log = gw.run("vm", "status", "110", role=role, stdin="")
    check(f"another role's prefix from role {role}: refused, its command not run", rc == 3 and out == ""
          and "vm is only for the vm key" in err and "reason=vm-role" in log, (rc, out, err, log))
rc, out, err, log = gw.run("status", "110", role="vm", stdin="")
check("... and from its own it runs", rc == 0 and json.loads(out) == {"vm": "status", "id": "110"}, (rc, out, err))
boxed = gw_with({"boxes.py": """
from labgate.targets import Target
PLUGIN_API = 1
def box(value, args):
    raise RuntimeError("s3cret detail")
def register(api):
    api.target("boxes", Target(base=lambda env: "https://192.0.2.9", auth=lambda env: {}, ctx=lambda env: None,
                               probe=("GET", "/"), options={"--box": box}))
"""})
rc, out, err, log = boxed.run("boxes", "GET", "/x", "--box", "1", stdin="")
check("a target's option that raises: its call refused, nothing sent, only the error's type said", rc == 3 and out == ""
      and "boxes's --box option failed (RuntimeError; refused, nothing sent)" in err and "s3cret" not in err + log
      and "target=boxes" in log and "reason=plugin-error" in log, (rc, out, err, log))
rc, out, err, log = boxed.run("nosuch", "GET", "/x", stdin="")
check("... another call isn't stopped by it", rc == 2 and "reason=usage" in log and "plugin-error" not in log,
      (rc, err[:200], log))
# A plugin's gate that can't judge without the body: what it refuses still comes before what's wrong with the words, and
# all of it before the target's credentials (auth raises)
judged = gw_with({"judge.py": """
from labgate.targets import Target
PLUGIN_API = 1
def gate(method, path, body):
    if body is not None and "bad" in body:
        return "a bad body"
    if path == "/needs" and body is None:
        return "needs a body"
    return "a secret path" if path == "/secret" else None
def auth(env):
    raise RuntimeError("credentials read")
def register(api):
    api.target("judge", Target(base=lambda env: "https://192.0.2.9", auth=auth, ctx=lambda env: None,
                               probe=("GET", "/"), allowed=gate))
"""})
for words, code, want in ((("POST", "/x", '{"bad": 1}', "so"), 3, "a bad body"),
                          (("POST", "/x", "{}", "so"), 2, "too many"),
                          (("GET", "/x", '{"bad": 1}'), 3, "a bad body"), (("GET", "/x", "{}"), 2, "takes no body"),
                          (("POST", "/secret", "not json"), 3, "a secret path"),
                          (("POST", "/needs"), 3, "needs a body (refused"),
                          (("POST", "/needs", "not json"), 3,
                           "needs a body (judged without the body; also: body is not valid JSON)"),
                          (("POST", "/x", "not json"), 2, "not valid JSON")):
    rc, out, err, log = judged.run("judge", *words, stdin="")
    check(f"a gate that needs the body: {words}: {want}", rc == code and out == "" and want in err
          and "credentials read" not in err and ("reason=not-allowed" in log) == (code == 3),
          (rc, out, err[-300:], log))
# A read takes no body: refused with stdin still open, so nothing waited for it (a read of it would be TimeoutExpired)
r, w = os.pipe()
kept = os.dup(0)
os.dup2(r, 0)
try:
    for words, code, want in ((("GET", "/x", "@-"), 2, "takes no body"), (("HEAD", "/x", "@-"), 2, "takes no body"),
                              (("GET", "/x", "@-", "so"), 2, "too many"),
                              (("GET", "/secret", "@-"), 3, "a secret path")):   # the gate's own first, and posted
        rc, out, err, log = judged.run("judge", *words)
        check(f"a body on stdin for a read, unread: {words}: {want}", rc == code and out == "" and want in err
              and "credentials read" not in err and ("reason=not-allowed" in log) == (code == 3),
              (rc, out, err[-300:], log))
finally:
    os.dup2(kept, 0)
    for fd in (r, w, kept):
        os.close(fd)
rc, out, err, log = gw.run(*PUSH, role="nobody", stdin="")
check("command, an unknown role: refused by the core first", rc == 3 and out == "" and "reason=unknown-role" in log, (rc, err, log))
rc, out, err, log = gw.run(*PUSH, "--jq", "env", stdin="")
check("command: a bad --jq is refused before it runs", rc == 2 and out == "" and "reason=bad-jq" in log, (rc, err, log))

# --help: the plugin's lines after the core's, none from a left-out plugin
with open(os.path.join(LIB, "labgate", "cli.py")) as fh:
    DOC = ast.get_docstring(ast.parse(fh.read()), clean=False)
HELP = f"  labgate-api {'git push <repo> <branch>':<38} # push a branch from a bundle on stdin"
rc, out, err, log = gw.run("--help")
lines = out.split("\n")
check("--help: the plugin's line, last of the commands", rc == 0 and HELP in lines
      and lines.index("targets: labgate.yaml's, by the names it gives them (by default their types: unifi-network, "
                      "unifi-protect,") == lines.index(HELP) + 2, out[:3000])
check("--help: the rest is the core's own, unchanged", out == DOC.replace("\n\ntargets:", "\n" + HELP + "\n\ntargets:", 1) + "\n")
plain = gw_with({})
rc, out, err, log = plain.run("--help")
check("--help with no plugin lines: exactly the core's", rc == 0 and out == DOC + "\n", out[:300])
rc, out, err, log = plain.run(*PUSH, stdin="")
check("no plugin at all: git is no word labgate knows, a usage error", rc == 2 and "reason=usage" in log, (rc, err[:200], log))

# the plugin left out: its command refused naming it and why, and no --help line
for what, src, want in (
        ("failing on import", "raise RuntimeError('broke')\n" + PUSHER,
         "git isn't a target or role labgate-api has, and plugins are left out, so it may be one of theirs (pusher: it raised "
         "RuntimeError: broke"),
        ("failing after its command", PUSHER + "    raise RuntimeError('late')\n",
         "git needs plugin pusher, which is left out: it raised RuntimeError: late")):
    out_gw = gw_with({"pusher.py": src})
    for role in ("agent", "admin"):
        rc, out, err, log = out_gw.run(*PUSH, role=role, stdin="")
        check(f"command, its plugin {what}, role {role}: refused naming it and why, nothing run", rc == 3 and out == ""
              and err.startswith("labgate-api: " + want) and "nothing sent" in err and "reason=plugin-pusher" in log, (rc, err, log))
    rc, out, err, log = out_gw.run("--help")
    check(f"--help, its plugin {what}: no line of its", rc == 0 and out == DOC + "\n", out[:300])

# git is a plugin's word now, so a target may have it too: the target wins, and a plugin wanting it is left out
GIT = YAML + "targets:\n  git: {type: proxmox-backup, url: 'https://192.0.2.9:8007'}\n"
rc, out, err, log = gw_with({}, GIT).run("help", "--json")
check("a target may be named git", rc == 0 and [t["name"] for t in json.loads(out)["targets"]] == ["git"], (rc, err))
both = gw_with({"pusher.py": PUSHER}, GIT)   # loaded below, in-process

# a device's key that is a plugin's secret: every call refused, whatever state the plugin is in
def keyed(key):
    return YAML + f"targets:\n  spare: {{type: unifi-network, url: 'https://192.0.2.9', keys: {{api_key: {key}}}}}\n"
STATES = {"loaded": PUSHER, "failing on import": PUSHER.replace("import json", "raise RuntimeError('x')\nimport json"),
          "with a syntax error": PUSHER + "\ndef broken(:\n", "for another PLUGIN_API": PUSHER.replace("API = 1", "API = 9"),
          "failing in register": PUSHER + "    raise RuntimeError('late')\n"}
for what, src in STATES.items():
    rc, out, err, log = gw_with({"pusher.py": src}, keyed("PUSHER_KEY")).run("help", "--json")
    check(f"a target's key that's a plugin's secret, the plugin {what}: every call refused, naming the line", rc == 3
          and "reason=bad-config" in log and "labgate.yaml:4: targets.spare: its api_key would be PUSHER_KEY, a plugin's secret" in err,
          (rc, err, log))
    rc, out, err, log = gw_with({"pusher.py": src}, keyed("SPARE_KEY")).run("help", "--json")
    check("... a key of its own is fine", rc == 0 and "bad-config" not in log, (rc, err, log))
rc, out, err, log = gw_with({"pusher.py": PUSHER.replace('SECRET_KEYS = ("PUSHER_",)', "") + '    api.secret_key("PUSHER_KEY")\n'},
                            keyed("PUSHER_KEY")).run("help", "--json")
check("... named with api.secret_key: the same", rc == 3 and "PUSHER_KEY, a plugin's secret" in err, (rc, err))
for key in ("GITHUB_TOKEN", "MAIL_PASSWORD", "MAILBOX_WORK_PASSWORD"):
    rc, out, err, log = gw_with({}, keyed(key)).run("help", "--json")
    check(f"... {key}, a built-in name, with no plugin at all", rc == 3 and f"{key}, a plugin's secret" in err, (rc, err))
rc, out, err, log = gw_with({}, keyed("PUSHER_KEY")).run("help", "--json")
check("without the plugin the name is nobody's", rc == 0, (rc, err))

# in-process: a summary names the timer's log for the kinds timer_posts gave, and init checks its answers the same way
os.environ["HOME"] = gw.home
labgatecore.load(os.path.join(gw.dir, "labgate-api"), "hl")
from labgate import config, plugins as loaded, policy, setup
check("the core's kinds, by name in the loader, are the policy's own",
      loaded.CORE_KINDS == set(policy.GROUP_ICONS) - set(policy.PLUGINS.group_kinds), sorted(policy.GROUP_ICONS))
named = [k for k in sorted(loaded.CORE_KINDS) if "labgate-actions.service" in policy._group_summary(k, 3)]
check("timer_posts: that kind's summary names the timer's log, the others' don't", named == ["write"], named)
try:
    setup.validate("targets:\n  pusher-nas: {type: proxmox-backup, url: 'https://192.0.2.9:8007'}\n", "new.yaml")
    why = None
except config.ConfigError as e:
    why = str(e)
check("init: a target whose key would be a plugin's secret isn't written", why and "PUSHER_NAS_TOKEN_ID, a plugin's secret" in why, why)
labgatecore.load(os.path.join(both.dir, "labgate-api"), "hl3")
from labgate import gateway, policy
check("a target named git keeps the word: the plugin wanting it as a command is left out", gateway.CONFIG_ERROR is None
      and "git" in policy.TARGETS and "command git is already" in policy.PLUGINS.left_out.get("pusher", ""),
      (gateway.CONFIG_ERROR, policy.PLUGINS.left_out))
labgatecore.load(os.path.join(plain.dir, "labgate-api"), "hl2")
from labgate import policy
check("without the hook no summary names it", not any("labgate-actions" in policy._group_summary(k, 3) for k in policy.GROUP_ICONS))
print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
