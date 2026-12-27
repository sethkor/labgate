#!/usr/bin/env bash
# --jq sandboxed and device answers capped: every refused word is bad-jq (exit 2, posted, nothing sent) and
# near-misses aren't; one starting with - is a filter, never a jq option; jq runs with an empty environment, an empty
# cwd and -L, killed past its time and memory limits with stderr saying which (a failed filter is exit 5); the
# "truncated" line is on stderr; an answer over gateway.max_response_mib is refused (REST, an error answer, hass ws),
# one under it isn't; the setting's bounds.
# hl from an install of its own (tests/stubhttp.py) against a local HTTPS stub. Needs jq, python3-yaml, openssl, Linux
# (RLIMIT_AS). Run: tests/test-labgate-jq.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 300 python3 -I - "$PWD/tests" "$T" <<'PY'
import importlib, json, os, shlex, stat, subprocess, sys, time
sys.dont_write_bytecode = True
TESTS, T = sys.argv[1:3]
sys.path.insert(0, TESTS)
import stubhttp
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:300]}"))
    fails += 0 if cond else 1

n = 0
def gateway(text, secrets):
    global n
    n += 1
    d = os.path.join(T, f"gw{n}"); os.mkdir(d)
    return stubhttp.Gateway(d, text, secrets)

PVE = {"PVE_TOKEN_ID": "claude@pve!t", "PVE_TOKEN_SECRET": "s"}
def pve_yaml(url, extra=""):
    return f"{extra}targets:\n  pve: {{type: proxmox-ve, url: '{url}'}}\n"

# --- the word filter, end to end: refused before anything is sent ------------------------------------------------
with stubhttp.Stub() as p:
    p.answer("GET", r"/api2/json/version", body={"data": {"version": "9.1", "environment": "x", "included": 1}})
    gw = gateway(pve_yaml(p.url), PVE)
    refused = ['import "x" as $s; $s', 'include "x"; .', "modulemeta", "get_search_list", "get_jq_origin",
               "get_prog_origin", ". | get_jq_origin", "env", "$ENV.HOME",
               ".a | env.PATH", "-env", "input_filename", "$__loc__", "$__prog_args", '"\\(env)"', ". # env"]
    for f in refused:
        before = len(p.requests)
        rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", f, stub=p)
        check(f"bad-jq: {f!r}: exit 2, nothing sent, one refused line",
              rc == 2 and len(p.requests) == before and "reason=bad-jq" in log and log.count("event=") == 1
              and "--jq may not use" in err and out == "", (rc, out, err, log))
    # a first character of -: always a filter, never one of jq's options (alone, joined or long)
    for f in ("-", "--", "-n", "-f", "-L/", "-nr", "-h", "-V", "--run-tests", "--args"):
        rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", f, stub=p)
        check(f"starting with -: {f!r} is a filter that doesn't compile, not an option: exit 5, nothing on stdout",
              rc == 5 and out == "" and "compile error" in err and "Usage" not in err and "bad-jq" not in log,
              (rc, out, err, log))
    for f, want in (("-1", "-1"), ("-(.version|length)", "-3"), ("-.included", "-1")):
        rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", f, stub=p)
        check(f"starting with -: {f!r} works", rc == 0 and out.strip() == want, (rc, out, err, log))
    # jq 1.6 (Debian 12's) also takes spaces, newlines and comments between $ and the name; 1.7 and later don't
    gaps = {"$ENV": ["$ ENV.HOME", "$   ENV", "$\tENV", "$\nENV", "$#\nENV", "$# c\nENV.HOME", "$# c \\\nENV",
                     "$ # a\n\n # b\n\t ENV.HOME", ". as $x | $ ENV", "{$ ENV}", '"\\($ ENV.HOME)"', '"$#" | $ ENV',
                     '"$#" | $#\nENV', '"$#" | .ENV',   # the last isn't $ENV: refused to be safe
                     "$#\r\nENV", "$# c \\\n d\nENV"],   # these two no jq takes: refused all the same
            "$__loc__": ["$ __loc__", "$\n__loc__", "$ # c\n__loc__"],
            "$__prog_args": ["$ __prog_args", "$# c\n__prog_args"]}
    for word, f in ((w, f) for w, fs in gaps.items() for f in fs):
        before = len(p.requests)
        rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", f, stub=p)
        check(f"bad-jq, a gap after the $: {f!r}: exit 2, nothing sent, one refused line, the message names {word}",
              rc == 2 and len(p.requests) == before and "reason=bad-jq" in log and log.count("event=") == 1
              and f"--jq may not use {word} here" in err and out == "", (rc, out, err, log))
    # the same through the forced command, as a client over SSH sends it (the entry's path and audit file are the
    # test's)
    with open(os.path.join(os.path.dirname(TESTS), "labgate-ssh")) as f:
        wrapper = f.read()
    entry = '"/usr/local/bin/labgate-api"'
    check("labgate-ssh names its entry once (to point it at this install)", wrapper.count(entry) == 1)
    wrapper = wrapper.replace(entry, repr(os.path.join(gw.dir, "labgate-api")))
    wrapper = "".join(ln for ln in wrapper.splitlines(True) if not ln.startswith("os.environ.pop("))
    forced = os.path.join(T, "labgate-ssh")
    with open(forced, "w") as f:
        f.write(wrapper)
    def ssh(command):
        if os.path.exists(gw.audit_file):
            os.unlink(gw.audit_file)
        r = subprocess.run([sys.executable, "-I", forced, "agent"], capture_output=True, text=True, timeout=60, env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": gw.home, "HL_AUDIT_FILE": gw.audit_file,
            "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22", "LANG": "C.UTF-8", "SSL_CERT_FILE": p.ca_file,
            "SSH_ORIGINAL_COMMAND": command})
        return r.returncode, r.stdout, r.stderr, open(gw.audit_file).read()
    rc, out, err, log = ssh("pve GET /version --jq .version")
    check("through labgate-ssh, an ordinary filter answers", rc == 0 and out.strip() == '"9.1"', (rc, out, err, log))
    rc, out, err, log = ssh("pve GET /version --jq -1")
    check("through labgate-ssh, a filter starting with - works", rc == 0 and out.strip() == "-1", (rc, out, err, log))
    rc, out, err, log = ssh("pve GET /version --jq -n")
    check("through labgate-ssh, -n is a filter, not jq's option", rc == 5 and out == "" and "compile error" in err,
          (rc, out, err, log))
    for f in ("$ ENV.HOME", "$\nENV.HOME", "$ # c\nENV.HOME", "get_jq_origin"):
        before = len(p.requests)
        rc, out, err, log = ssh("pve GET /version --jq " + shlex.quote(f))
        check(f"through labgate-ssh, {f!r}: bad-jq, nothing sent", rc == 2 and len(p.requests) == before
              and "reason=bad-jq" in log and out == "", (rc, out, err, log))
    # about 120 KB, near the most one argument can hold, and no newline: a pattern that follows each comment to its end
    # takes about a minute on it
    long_gap = "$#" * 60000
    started = time.monotonic()
    rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", long_gap + " ENV", stub=p)
    took = time.monotonic() - started
    check("a long filter of $# repeated: bad-jq, within 15 s", rc == 2 and "reason=bad-jq" in log and took < 15,
          (rc, took, err[:200]))
    for f in (".version", ".environment", ".included", "{environment, version}", '.version | ascii_downcase',
              "[paths] | length", ".version as $v | $v", ".version as $ENVIRON | $ENVIRON", '"costs $ 5"', '"$#"',
              '"$ # " + .version', "[.ENV, .version]", ".version # ENV", ".version as $v # c\n| $v",
              "{version: .version, ENV: 1}", " -1", " -(.version|length)", "\n-1", ".included - 1", ".included|-.",
              ".get_jq_origins, .version"):
        rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", f, stub=p)
        check(f"near-miss {f!r} runs", rc == 0 and "bad-jq" not in log and out.strip() and "may not use" not in err,
              (rc, out, err))
    rc, out, _, _ = gw.run("pve", "GET", "/version", "--jq", ".version", stub=p)
    check("an ordinary filter still filters", out.strip() == '"9.1"', out)
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--jq", ".version.a", stub=p)
    check("a filter that fails: exit 5, its error on stderr, nothing on stdout", rc == 5 and out == ""
          and "jq: error" in err and "the answer had come (HTTP 200)" in err, (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--jq", ".version, .version.a", stub=p)
    check("... after a first output: that on stdout, still exit 5", rc == 5 and out.strip() == '"9.1"'
          and "jq: error" in err, (rc, out, err))
    long = "[range(5000)] | debug | .x"   # debug writes the whole value to stderr before .x fails
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--jq", long, "--max", "2000", stub=p)
    check("... a long error is cut at --max, saying so, jq's own error at its end kept, still exit 5",
          rc == 5 and out == "" and len(err) < 2400 and "characters left out; --max 0 for all of it" in err
          and "jq: error" in err and "the answer had come" in err, (rc, len(err), err[:120] + err[-150:]))
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--jq", long, "--max", "10", stub=p)
    check("... never under 1,000 characters", rc == 5 and 1000 < len(err) < 1400 and "jq: error" in err, (rc, len(err)))
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--jq", long, "--max", "0", stub=p)
    check("... whole with --max 0", rc == 5 and len(err) > 20000 and "left out" not in err, (rc, len(err)))
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--jq", ".version.a", "--max", "10", stub=p)
    check("... a short one is never cut", rc == 5 and "jq: error" in err and "left out" not in err, (rc, err))
    rc, out, err, _ = gw.run("pve", "GET", "/nope", "--jq", ".error.a", stub=p)
    check("... on an HTTP error: exit 1, as without --jq", rc == 1 and "jq: error" in err
          and "the answer had come" not in err, (rc, out, err))
    # an answer that isn't JSON: printed as it came, never as if the filter had run; a JSON string is JSON
    p.answer("GET", r"/api2/json/text", body=b"plain words")
    p.answer("POST", r"/api2/json/blank", body=b"\n")
    p.answer("GET", r"/api2/json/texterr", status=500, body=b"broken")
    p.answer("GET", r"/api2/json/string", body={"data": "UPID:a:1"})
    p.answer("GET", r"/api2/json/deep", body=b"[" * 200000)
    rc, out, err, _ = gw.run("pve", "GET", "/text", "--jq", ".a", stub=p)
    check("--jq on an answer that isn't JSON: exit 5, said on stderr, the answer as it came", rc == 5
          and out == "plain words\n" and "--jq wasn't used: the answer isn't JSON" in err
          and "so don't repeat a write" in err, (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/text", stub=p)
    check("... without --jq: exit 0, nothing said", rc == 0 and out == "plain words\n" and err == "", (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/texterr", "--jq", ".a", stub=p)
    check("... on an HTTP error: exit 1, as without --jq", rc == 1 and out == "broken\n" and "isn't JSON" in err,
          (rc, out, err))
    rc, out, err, _ = gw.run("pve", "POST", "/blank", "--jq", ".a", stub=p, role="admin")
    check("... a write answered with nothing but a line break: exit 0", rc == 0 and err == "", (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/string", "--jq", "ascii_downcase", stub=p)
    check("--jq on an answer that's a JSON string: filtered", rc == 0 and out == '"upid:a:1"\n', (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/string", stub=p)
    check("... and without --jq the bare text, as before", rc == 0 and out == "UPID:a:1\n", (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/deep", "--max", "5", stub=p)
    check("an answer nested too deep to parse is its text, not an error", rc == 0 and out == "[[[[[\n"
          and "Traceback" not in err, (rc, out, err[:300]))
    most, = (o["maximum"] for o in json.loads(gw.run("help", "--json", stub=p)[1])["options"] if o["name"] == "max")
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--max", str(most), stub=p)
    check("--max: help --json's most goes, one more is refused", rc == 0
          and gw.run("pve", "GET", "/version", "--max", str(most + 1), stub=p)[0] == 2, (most, rc, out, err))
    for v in ("\u00b2", "1234567890", "-1", "1.5", ""):
        before = len(p.requests)
        rc, out, err, log = gw.run("pve", "GET", "/version", "--max", v, stub=p)
        check(f"--max {v!r}: usage, nothing sent", rc == 2 and len(p.requests) == before and "reason=usage" in log
              and "--max needs a value" in err and "Traceback" not in err, (rc, out, err[:300], log))
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--max", "5", stub=p)
    check("--max: stdout has the cut answer alone, the marker is on stderr, exit 0", rc == 0 and out == '{"ver\n'
          and "…[truncated " in err and "--max 0" in err, (rc, out, err))
    rc, out, err, _ = gw.run("pve", "GET", "/version", "--max", "0", stub=p)
    check("--max 0: the whole answer, no marker", rc == 0 and json.loads(out)["version"] == "9.1"
          and "truncated" not in err, (rc, out, err))
    for words in (("--raw", "--fetch-secrets"), ("help",), ("other", "POST", "/x"), ("vm", "status", "110")):
        rc, out, err, log = gw.run(*words, "--jq", "env", stub=p)
        check(f"bad-jq first, before anything else: {' '.join(words)} --jq env (and it's posted, above)",
              rc == 2 and "reason=bad-jq" in log and log.count("event=") == 1, (rc, err, log))
    home = os.path.join(gw.home, ".jq")   # a ~/.jq in hl's own home: jq must not load it
    with open(home, "w") as f:
        f.write('def planted: "PLANTED";')
    rc, out, err, log = gw.run("pve", "GET", "/version", "--jq", "planted", stub=p)
    os.unlink(home)
    check("sandbox: the caller's ~/.jq isn't loaded (real jq)", "PLANTED" not in out and rc == 5
          and "planted/0 is not defined" in err, (rc, out, err))

# --- run_jq in-process: the sandbox and the limits ----------------------------------------------------------------
lib = os.path.join(gw.dir, "lib")
sys.path.insert(0, lib)
os.environ["HOME"] = gw.home
from labgate import cli, policy
check("bad-jq: exit 2 (a usage reason) and posted (a security refusal), so it can't hide a later posted refusal",
      "bad-jq" in policy.USAGE_REASONS and "bad-jq" in policy.SECURITY_REFUSALS)
fake = os.path.join(T, "fakejq")
with open(fake, "w") as f:   # prints what jq would see: its environment, cwd, arguments and the cwd's listing
    f.write('#!/bin/sh\n/usr/bin/env | /usr/bin/sort | /usr/bin/tr "\\n" " "; echo "|$(/bin/pwd)|$*|$(/bin/ls -A)"\n')
os.chmod(fake, 0o755)
real_which = cli.shutil.which
cli.shutil.which = lambda name: fake
got = cli.run_jq(".", "{}")[0]
cli.shutil.which = real_which
envs, cwd, argv, listing = got.split("|")
check("sandbox: only HOME, the empty directory (PWD is the shell's own)",
      set(envs.split()) <= {"PWD=" + cwd, "HOME=" + cwd} and "HOME=" + cwd in envs.split(), got)
check("sandbox: cwd an empty temporary directory, and -L that same one", os.path.basename(cwd).startswith("hl-jq-")
      and argv == f"-L {cwd} -c ." and listing == "", got)
check("sandbox: the directory is gone afterwards", not os.path.exists(cwd))
for sig, want in (("ABRT", "128 MB memory limit"), ("TERM", "jq was killed by signal 15")):
    with open(fake, "w") as f:
        f.write(f"#!/bin/sh\nkill -{sig} $$\n")
    cli.shutil.which = lambda name: fake
    got = cli.run_jq(".", "{}")
    cli.shutil.which = real_which
    check(f"jq ended by SIG{sig}: {want}", got[0] == "" and want in (got[1] or ""), got)
jq_timeout, cli.JQ_TIMEOUT = cli.JQ_TIMEOUT, 1
got = cli.run_jq("last(range(1e15))", "null")[1]
check("time limit: killed, the answer says so", "time limit" in got and "killed" in got, got)
cli.JQ_TIMEOUT = jq_timeout   # the memory limit has its own time to be reached (a slow runner takes over 1 s)
got = cli.run_jq("[range(1e9)] | length", "null")[1]
check("memory limit: stopped, the answer says so", "128 MB memory limit" in got and "narrow the call" in got, got)
cli.JQ_OUTPUT = 1024 * 1024
got = cli.run_jq("range(1e9)", "null")[1]
check("output limit: a streaming filter is killed once its output passes the cap (hl never holds it)",
      "output passed 1 MB" in got and "killed" in got, got)
cli.JQ_OUTPUT = 32 * 1024 * 1024
cli.JQ_TIMEOUT = 10
check("under the limits jq answers as before", cli.run_jq(".a", '{"a":1}') == ("1", None) and
      "error" in cli.run_jq(".a.b", '{"a":1}')[1])

# --- the response cap: REST, an error answer, hass ws --------------------------------------------------------------
big = {"data": {"blob": "x" * (1024 * 1024 + 10)}}
with stubhttp.Stub() as p:
    p.answer("GET", r"/api2/json/big", body=big)
    p.answer("GET", r"/api2/json/bigerr", status=500, body=big)
    p.answer("GET", r"/api2/json/small", body={"data": {"blob": "x" * 1000}})
    gw = gateway(pve_yaml(p.url, "gateway:\n  max_response_mib: 1\n"), PVE)
    rc, out, err, log = gw.run("pve", "GET", "/big", stub=p)
    check("cap: an answer over 1 MiB refused, exit 1, the call logged as the error",
          rc == 1 and "ResponseTooLarge" in err and "max_response_mib" in err and out == ""
          and "status=error:ResponseTooLarge" in log and len(p.requests) == 1, (rc, out[:80], err, log))
    rc, out, err, log = gw.run("pve", "GET", "/bigerr", stub=p)
    check("cap: an error answer over it too", rc == 1 and "ResponseTooLarge" in err, (rc, err))
    rc, out, err, log = gw.run("pve", "GET", "/small", "--max", "0", stub=p)
    check("cap: an answer under it passes", rc == 0 and len(out.strip()) > 1000, (rc, err))
with stubhttp.Stub() as h:
    h.ws(lambda m: {"id": m.get("id"), "type": "result", "success": True, "result": "y" * (1024 * 1024 + 10)})
    gw = gateway(f"gateway:\n  max_response_mib: 1\ntargets:\n  hass: {{type: home-assistant, url: '{h.url}'}}\n",
                 {"HASS_TOKEN": "t"})
    rc, out, err, log = gw.run("hass", "ws", '{"type":"get_states"}', stub=h)
    check("cap: a hass ws answer over it refused", rc != 0 and "ResponseTooLarge" in (err + out), (rc, out[:80], err))
with stubhttp.Stub() as p:
    p.answer("GET", r"/api2/json/version", body={"data": {"version": "9.1"}})
    for v in ("0", "1000", "1024", "lots"):
        gw = gateway(pve_yaml(p.url, f"gateway:\n  max_response_mib: {v}\n"), PVE)
        rc, out, err, log = gw.run("pve", "GET", "/version", stub=p)
        check(f"max_response_mib: {v} refused as bad-config", rc == 3 and "max_response_mib" in err
              and "reason=bad-config" in log, (rc, err, log))
    gw = gateway(pve_yaml(p.url), PVE)
    from labgate import config
    check("max_response_mib defaults to 32", config.DEFAULTS["max_response_mib"] == 32)

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
