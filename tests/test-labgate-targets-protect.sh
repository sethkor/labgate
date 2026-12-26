#!/usr/bin/env bash
# UniFi Protect's optional local user end to end: labgate-api run from an install of its own (tests/stubhttp.py's Gateway)
# against a stub that signs in as UniFi OS does (a session cookie and an x-csrf-token). Without the user everything is as
# before; with it, past pictures, video and events go with the session and every other call with the API key. The kept
# session (its file, renewal, a 401, a changed password, calls made together), each way a sign-in can fail, the fixed list
# (classify, help --json and the MCP adapter say the same), and downloads:.
# Not tried on a real console: the stub answers as uiprotect, Home Assistant's library, expects.
# No network beyond 127.0.0.1. Needs python3-yaml and openssl.
# Run: tests/test-labgate-targets-protect.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 900 python3 -I - "$PWD/tests" "$T" <<'PY'
import base64, json, os, pty, stat, subprocess, sys, threading
sys.dont_write_bytecode = True
TESTS, T = sys.argv[1:3]
sys.path[:0] = [TESTS, os.path.join(os.path.dirname(TESTS), "mcp")]
import labgate_mcp
import stubhttp
fails = n = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:600]}"))
    fails += 0 if cond else 1

KEY = {"UNVR_API_KEY": "key-unvr"}
KEYS = {**KEY, "UNVR_USERNAME": "labgate", "UNVR_PASSWORD": "pw-secret"}
def gateway(url, more="", keys=KEYS):
    global n
    n += 1
    d = os.path.join(T, f"gw{n}"); os.mkdir(d)
    return stubhttp.Gateway(d, f"targets:\n  unvr:\n    type: unifi-protect\n    url: '{url}'\n{more}", keys)

def token(i, life=7200):
    part = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    # the console's clock is years behind the gateway's: only how long the session lasts may count
    return f"{part({'alg': 'HS256'})}.{part({'n': i, 'iat': 1000, 'exp': 1000 + life})}.c2ln-_{i}"

class Console:
    """The stub's sign-in: a new session each time, and private paths only with a live one."""
    def __init__(self, stub):
        self.name, self.made, self.live, self.fail = "TOKEN", 0, set(), None
        self.stub, self.plain = stub, stub._route
        stub._route = self.route
    def route(self, method, path):
        if (method, path) == ("POST", "/api/auth/login"):
            if self.fail:
                return self.fail
            self.made += 1
            t = token(self.made)
            self.live.add(f"{self.name}={t}")
            return 200, {"username": "x"}, {"Set-Cookie": f"{self.name}={t}; path=/; secure; httponly",
                                           "X-CSRF-Token": f"csrf-{self.made}"}
        # by its path, not only the last one: calls can come together
        r = next(r for r in reversed(self.stub.requests) if (r["method"], r["path"].split("?")[0]) == (method, path))
        if path.startswith("/proxy/protect/api/") and r["headers"].get("cookie") not in self.live:
            return 401, {"error": "stub: no session"}, {}
        return self.plain(method, path)

def run(gw, s, *args, **kw):
    """The run, and the requests it made."""
    s.requests.clear()
    return *gw.run(*args, stub=s, **kw), [(r["method"], r["path"]) for r in s.requests]
def save(gw, keys):
    with open(gw.secrets_file, "w") as f:
        f.writelines(f"{k}={v}\n" for k, v in keys.items())
def session_file(gw):
    found = [os.path.join(d, f) for d, _, fs in os.walk(gw.home) for f in fs if f == "session-unvr.json"]
    return found[0] if found else None
def change(gw, **kw):
    with open(session_file(gw)) as f:
        kept = json.load(f)
    with open(session_file(gw), "w") as f:
        json.dump({**kept, **kw}, f)
def older(gw, by):
    with open(session_file(gw)) as f:
        at = json.load(f)["at"]
    change(gw, at=at - by)

LOGIN = ("POST", "/api/auth/login")
P, I = "/proxy/protect/api", "/proxy/protect/integration/v1"
CAM, EV = "0123456789abcdef01234567", "89abcdef0123456789abcdef"
SNAP = f"{P}/cameras/{CAM}/recording-snapshot"
JPG, MP4 = b"\xff\xd8\xff\x00past", b"\0\0\0\x18ftypmp42" + b"v" * 200000

with stubhttp.Stub() as s:
    s.answer("GET", f"{I}/meta/info", body={"applicationVersion": "7.4.119"})
    s.answer("GET", SNAP, body=JPG, headers={"Content-Type": "image/jpeg"})
    s.answer("GET", f"{P}/video/export", body=MP4, headers={"Content-Type": "video/mp4"})
    s.answer("GET", f"{P}/events", body=[{"id": EV, "type": "ring"}])
    s.answer("GET", f"{P}/events/{EV}", body={"id": EV, "type": "ring"})
    s.answer("GET", f"{P}/events/{EV}/thumbnail", body=JPG, headers={"Content-Type": "image/jpeg"})
    console = Console(s)

    # --- Without a local user: as before, and a past picture says what's missing ---
    old = gateway(s.url, keys=KEY)
    rc, out, err, log, got = run(old, s, "check")
    check("no local user: check as before, no sign-in, not a word of it", rc == 0 and "unvr ok" in " ".join(out.split())
          and "local user" not in out and got == [("GET", f"{I}/meta/info")], (rc, out, got))
    rc, out, err, log, got = run(old, s, "unvr", "GET", SNAP + "?ts=1", "--binary", binary=True)
    check("... a past picture: nothing sent, says which keys", rc == 1 and not got and out == b"" and "UNVR_USERNAME" in err
          and "UNVR_PASSWORD" in err and "docs/devices.md" in err and "error:NoUserName" in log, (rc, err, got, log))
    half = gateway(s.url, keys={**KEY, "UNVR_USERNAME": "labgate"})
    rc, out, err, log, got = run(half, s, "unvr", "GET", f"{P}/events")
    check("... only the user name: names the other", rc == 1 and not got and "no UNVR_PASSWORD in" in err, (rc, err, got))
    rc, out, err, log, got = run(half, s, "check")
    check("... and check says so", "local user error" in out and "UNVR_PASSWORD" in out, out)

    # --- A past picture: signed in, the session on that call alone, then kept for the next ---
    gw = gateway(s.url)
    rc, out, err, log, got = run(gw, s, "unvr", "GET", SNAP + "?ts=1767225600000&w=640", "--binary", binary=True)
    check("a past picture: signs in, then the call, the bytes as they came", rc == 0 and out == JPG
          and got == [LOGIN, ("GET", SNAP + "?ts=1767225600000&w=640")], (rc, out, err, got))
    if len(s.requests) == 2:
        first, second = s.requests
        check("... the user name and password in the sign-in alone", json.loads(first["body"]) == {
              "username": "labgate", "password": "pw-secret", "rememberMe": False} and "pw-secret" not in str(second), first)
        check("... the call has the cookie and the CSRF token, not the API key", second["headers"].get("cookie") in console.live
              and second["headers"].get("x-csrf-token") == "csrf-1" and "x-api-key" not in second["headers"]
              and "x-api-key" not in first["headers"], second)
    check("... one journal line, the call's, without a secret", log.count("target=unvr") == 1 and "path=" + SNAP in log
          and "1767225600000" not in log and "pw-secret" not in log and "c2ln" not in log, log)
    p = session_file(gw)
    kept = open(p).read() if p else ""
    check("the session is kept, for the gateway user alone, without the password",
          p and stat.S_IMODE(os.stat(p).st_mode) == 0o600 and token(1) in kept and "pw-secret" not in kept, kept)
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events?start=1&end=2&types=ring&types=motion")
    check("the next call uses it: no second sign-in", rc == 0 and json.loads(out)[0]["id"] == EV
          and got == [("GET", f"{P}/events?start=1&end=2&types=ring&types=motion")], (rc, out, err, got))
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{I}/meta/info")
    check("the integration API: the API key, never the session", rc == 0 and got == [("GET", f"{I}/meta/info")]
          and s.requests[0]["headers"].get("x-api-key") == "key-unvr" and "cookie" not in s.requests[0]["headers"], s.requests)
    rc, out, err, log, got = run(gw, s, "check")
    lines = [l.split() for l in out.splitlines()]
    check("check: the API key and the local user, a line each", rc == 0 and ["unvr", "ok"] in lines
          and ["unvr", "local", "user", "ok"] in lines and ("GET", f"{P}/events?limit=1") in got, (out, got))
    rc, out, err, log, got = run(gw, s, "unvr", "GET", SNAP + "?ts=1")
    check("a picture without --binary: says to use it", rc == 1 and "--binary" in err, (rc, err))

    # --- Video, one event, its picture ---
    q = f"?camera={CAM}&start=1&end=2"
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/video/export{q}", "--binary", binary=True)
    check("video: whole", rc == 0 and out == MP4 and got == [("GET", f"{P}/video/export{q}")] and "video/mp4" in err,
          (rc, err, got))
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events/{EV}", "--jq", ".type")
    check("one event", rc == 0 and out.strip() == '"ring"', (rc, out, err))
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events/{EV}/thumbnail?w=300", "--binary", binary=True)
    check("an event's picture", rc == 0 and out == JPG, (rc, err))

    # --- Renewal ---
    older(gw, 7200)
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("a session that has run out: a new one first", rc == 0 and got == [LOGIN, ("GET", f"{P}/events")], (rc, err, got))
    older(gw, 120); console.live.clear()   # as after a restart of the console
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("one the console ended: a 401, a sign-in, the call once more", rc == 0
          and got == [("GET", f"{P}/events"), LOGIN, ("GET", f"{P}/events")] and "status=200" in log, (rc, err, got, log))
    older(gw, 120); console.live.clear()
    rc, out, err, log, got = run(gw, s, "unvr", "GET", SNAP + "?ts=1", "--binary", binary=True)
    check("... a picture too, with nothing of the 401 in the file", rc == 0 and out == JPG and len(got) == 3, (rc, out, err, got))
    console.live.clear()
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("a 401 to a session just made: the answer, no more sign-ins", rc == 1 and got == [("GET", f"{P}/events")]
          and "just given out" in err, (rc, err, got))
    with open(session_file(gw), "w") as f:
        f.write("{not json")
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("a session file that can't be read: a new session", rc == 0 and got[:1] == [LOGIN], (rc, err, got))
    change(gw, cookie="TOKEN=a.b.c\r\nX-Evil: 1")
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("... and one whose cookie isn't one", rc == 0 and got[:1] == [LOGIN], (rc, err, got))
    save(gw, {**KEYS, "UNVR_PASSWORD": "pw-new"})
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("another password: the old session isn't used", rc == 0 and got[:1] == [LOGIN]
          and json.loads(s.requests[0]["body"])["password"] == "pw-new", (rc, err, got))

    older(gw, 120); console.live.clear(); console.fail = (401, {}, {})
    rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events")
    check("a session that ended, and a sign-in then refused: says so, the call not repeated", rc == 1
          and got == [("GET", f"{P}/events"), LOGIN] and "refused the user name" in err and "Traceback" not in err
          and "error:SignInRefused" in log, (rc, err, got, log))
    console.fail = None

    # --- Calls made together share one sign-in ---
    many, before, results = gateway(s.url), console.made, []
    def one(i):
        env = {"HL_AUDIT_FILE": os.path.join(T, f"audit-{i}")}
        results.append(many.run("unvr", "GET", f"{P}/events", stub=s, env=env)[0])
    threads = [threading.Thread(target=one, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("five calls at once: all answered, one sign-in", results == [0] * 5 and console.made == before + 1,
          (results, console.made - before))

    console.name = "UOS_TOKEN"
    rc, out, err, log, got = run(gateway(s.url), s, "unvr", "GET", f"{P}/events")
    check("the cookie's other name", rc == 0 and s.requests[-1]["headers"].get("cookie", "").startswith("UOS_TOKEN="), (rc, err))
    console.name = "TOKEN"

    # --- A sign-in that fails: the call isn't sent, and a refused one isn't repeated at once ---
    for label, fail, want in (
            ("wrong password", (401, {"m": "stub words"}, {}), "refused the user name or password"),
            ("too many", (429, {}, {"Retry-After": "1"}), "too many sign-ins"),
            ("a second step asked for", (499, {}, {}), "without a second sign-in step"),
            ("a server error", (500, {}, {}), "a problem of its own"),
            ("no cookie", (200, {}, {}), "had no session"),
            ("a cookie that isn't a session", (200, {}, {"Set-Cookie": "TOKEN=x; path=/"}), "had no session")):
        console.fail = fail
        g = gateway(s.url)
        rc, out, err, log, got = run(g, s, "unvr", "GET", f"{P}/events")
        check(f"sign-in, {label}: one try, says why, the call not sent", rc == 1 and want in err and got == [LOGIN]
              and "wasn't sent" in err and "Traceback" not in err, (rc, err, got))
        check("... in the journal, with no password or answer in it", "path=/api/auth/login" in log and "status=error:SignIn" in log
              and "pw-secret" not in log + err and "stub words" not in log + err, (log, err))
        rc, out, err, log, got = run(g, s, "unvr", "GET", f"{P}/events")
        check("... the next call doesn't try again, for a minute", rc == 1 and want in err and not got, (rc, err, got))
        rc, out, err, log, got = run(g, s, "check")
        check("... check says why, and that the API key works", rc == 0 and ["unvr", "ok"] in [l.split() for l in out.splitlines()]
              and "local user error: " in out and want in out, out)
        console.fail = None
        older(g, 61)
        rc, out, err, log, got = run(g, s, "unvr", "GET", f"{P}/events")
        check("... and once it works again, so does the call", rc == 0, (rc, err, got))
    console.fail = (401, {}, {})
    g = gateway(s.url)
    run(g, s, "unvr", "GET", f"{P}/events")
    console.fail = None
    save(g, {**KEYS, "UNVR_PASSWORD": "pw-right"})
    rc, out, err, log, got = run(g, s, "unvr", "GET", f"{P}/events")
    check("a corrected password works at once", rc == 0 and got[:1] == [LOGIN], (rc, err, got))
    rc, out, err, _ = gateway("https://127.0.0.1:1").run("unvr", "GET", f"{P}/events", stub=s)
    check("unreachable: says so, no traceback", rc == 1 and "couldn't sign in" in err and "Traceback" not in err, (rc, err))
    with stubhttp.Stub() as stranger:
        rc, out, err, log, got = run(gateway(s.url), s, "unvr", "GET", f"{P}/events", env={"SSL_CERT_FILE": stranger.ca_file})
        check("a certificate that doesn't verify: the password isn't sent", rc == 1 and not got
              and "certificate doesn't verify" in err, (rc, err, got))

    # --- What an error means ---
    gw = gateway(s.url)
    for status, want in ((403, "check its role"), (404, "a Protect update moved the address")):
        s.answer("GET", f"{P}/events/{CAM}", status=status, body={"error": "x"})
        for more in ((), ("--binary",)):
            rc, out, err, log, got = run(gw, s, "unvr", "GET", f"{P}/events/{CAM}", *more)
            check(f"HTTP {status}{' with --binary' if more else ''}: explained, one call", rc == 1 and want in err
                  and f"HTTP {status}" in err and got[-1:] == [("GET", f"{P}/events/{CAM}")], (rc, err, got))

    # --- downloads: decides on files; events are text, so it doesn't limit them ---
    none = gateway(s.url, "    downloads: none\n")
    one_cam = gateway(s.url, f"    downloads:\n      rules:\n        - {{method: GET, path: '{SNAP}', query: [ts]}}\n")
    for g, p, ok in ((none, SNAP + "?ts=1", False), (none, f"{P}/video/export{q}", False), (one_cam, SNAP + "?ts=1", True),
                     (one_cam, SNAP.replace(CAM, EV) + "?ts=1", False), (one_cam, f"{P}/video/export{q}", False)):
        rc, out, err, log, got = run(g, s, "unvr", "GET", p, "--binary", binary=True)
        check(f"downloads: {'none' if g is none else 'one camera'}: {p[:60]} " + ("sent" if ok else "refused, no sign-in"),
              rc == (0 if ok else 3) and bool(got) == ok, (rc, err, got))
    rc, out, err, log, got = run(none, s, "unvr", "GET", f"{P}/events")
    check("downloads: none: events still read", rc == 0, (rc, err))

    # --- The fixed list, for every role and whatever writes: says; classify, help --json and the MCP adapter agree ---
    YES = [SNAP + "?ts=1&w=2&h=3", f"{P}/video/export{q}&channel=0&lens=2&fps=4&type=timelapse", f"{P}/events",
           f"{P}/events?start=1&end=2&limit=3&offset=0&orderDirection=DESC&types=ring&smartDetectTypes=person&categories=x"
           "&allCameras=true&withoutDescriptions=true", f"{P}/events/{EV}", f"{P}/events/{EV}/thumbnail?w=1&h=2", f"{I}/cameras",
           "/proxy/protect/apis"]
    NO = [P, f"{P}/", f"{P}/bootstrap", f"{P}/nvr", f"{P}/cameras", f"{P}/cameras/{CAM}", f"{P}/keyrings", f"{P}/ulp-users",
          f"{P}/cameras/{CAM}/snapshot", f"{P}/cameras/{CAM}/recording-snapshot/", f"{P}/cameras/recording-snapshot",
          f"{P}/cameras/../recording-snapshot", f"{P}/events/", f"{P}/events/search", f"{P}/events/{EV}/x", f"{P}/events//{EV}",
          f"{P}/events/../bootstrap", f"{P}/events%2f..%2fbootstrap", f"{P}/video/export/", f"{P}/events#/x", f"{P}/liveviews"]
    NO_QUERY = [SNAP + "?ts=1&force=true", f"{P}/events?x=1", f"{P}/events/{EV}?w=1", f"{P}/events?%73tart=1"]
    s.answer("GET", "/proxy/protect/.*", body={"ok": True})
    opened = gateway(s.url, "    writes: open\n")
    ruled = gateway(s.url, f"    writes:\n      rules:\n        - POST {I}/alarm-manager/webhook/porch\n"
                           f"        - {{method: PATCH, path: '{P}/cameras/{{id}}', body: [name]}}\n")
    for g, role, what in ((gw, "agent", "read-only"), (opened, "agent", "writes: open"), (ruled, "agent", "rules"),
                          (gw, "admin", "admin")):
        access = labgate_mcp.parse_help(json.loads(g.run("help", "--json", stub=s, role=role)[1])).targets[0].access
        for p in YES + NO + NO_QUERY:
            ok = p in YES
            rc, out, err, log, got = run(g, s, "unvr", "GET", p, role=role)
            got = [c for c in got if c != LOGIN]
            check(f"{what}: GET {p} " + ("sent" if ok else "refused, nothing sent"),
                  (rc == 0 and got == [("GET", p)]) if ok else (rc == 3 and not s.requests and "reason=not-allowed" in log),
                  (rc, err, got))
            with_session = "cookie" in (s.requests[-1]["headers"] if s.requests else {})
            check("... the session only under the private API", with_session == (ok and p.startswith(P + "/")), s.requests)
            v = json.loads(g.run("classify", "unvr", "GET", p, stub=s, role=role)[1])
            check("... classify agrees", (v["effect"], v["allowed"]) == (("read", True) if ok else ("write", False)), v)
            if p not in NO_QUERY:   # help --json has no word for a read's parameters
                check("... and the MCP adapter", labgate_mcp.is_read_call(access, "GET", p) == ok, p)
        for m in ("HEAD", "POST", "PUT", "PATCH", "DELETE"):
            for p in (f"{P}/events", f"{P}/cameras/{CAM}", f"{P}/nvr/reboot"):
                rc, out, err, log, got = run(g, s, "unvr", m, p, role=role)
                check(f"{what}: {m} {p}: refused, nothing sent", rc == 3 and not got, (rc, err, got))
        rc, out, err, log, got = run(g, s, "unvr", "GET", f"{P}/events", '{"a": 1}', role=role)
        check(f"{what}: a body: refused", rc == 3 and not got, (rc, err, got))
        if g is ruled:
            listed = [r.path.pattern for r in access.allow]
            check("help --json: a rule for a private path isn't listed, the other is", len(listed) == 1
                  and "porch" in listed[0], listed)
    # another spelling of a private path
    for p in ("/proxy/protect/%61pi/events", "//proxy/protect/api/events", "/proxy/protect/./api/bootstrap",
              "/proxy/protect/integration/../api/bootstrap", "/PROXY/protect/api/bootstrap", f"{P}#/x",
              "/proxy/protect/x%252f..%252fapi/events", "/proxy\\protect\\api/events"):
        rc, out, err, log, got = run(opened, s, "unvr", "GET", p)
        check(f"{p}: refused, nothing sent", rc == 3 and not got, (rc, err, got))

    # --- delkey, a delivered key, and a target whose names for the two are a plugin's ---
    g = gateway(s.url)
    run(g, s, "unvr", "GET", f"{P}/events")
    had = session_file(g)
    ours, theirs = pty.openpty()
    proc = subprocess.Popen([sys.executable, "-I", os.path.join(g.dir, "labgate-api"), "delkey", "UNVR_PASSWORD"],
                            stdin=theirs, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={
                                "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": g.home, "HL_RESTRICTED": "1",
                                "HL_ROLE": "admin", "HL_AUDIT_FILE": g.audit_file, "LANG": "C.UTF-8",
                                "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22"})
    os.close(theirs)
    os.write(ours, b"UNVR_PASSWORD\n")
    out = proc.communicate(timeout=60)[0]
    os.close(ours)
    check("delkey of the password: the kept session goes too", proc.returncode == 0 and had and not session_file(g), (had, out))
    if os.geteuid() != 0:   # as root it wants a gateway user of its own (its own suite covers that)
        g, src = gateway(s.url), os.path.join(T, "delivered")
        console.fail = (401, {}, {})
        for name, want in (("UNVR_API_KEY", 0), ("UNVR_PASSWORD", 1)):
            os.makedirs(src, mode=0o700, exist_ok=True)
            with open(os.open(os.path.join(src, name), os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                f.write("new-value")
            rc, out, err, log, got = run(g, s, "--import-keys", src, role=None,
                                         env={"HL_RESTRICTED": None, "SSH_CONNECTION": None})
            check(f"--import-keys {name}: a refused local user " + ("stops it" if want else "doesn't stop it"),
                  rc == want and (LOGIN in got) == bool(want), (rc, out, err, got))
        console.fail = None
    d = os.path.join(T, "plugins-name"); os.mkdir(d)
    g = stubhttp.Gateway(d, f"targets:\n  mail-cam:\n    type: unifi-protect\n    url: '{s.url}'\n    keys: {{api_key: CAM_KEY}}\n",
                         {"CAM_KEY": "k", "MAIL_CAM_USERNAME": "u", "MAIL_CAM_PASSWORD": "p"})
    rc, out, err, log, got = run(g, s, "check")
    check("names that would be a plugin's: the file loads, and they're never sent", rc == 0
          and "mail-cam ok" in " ".join(out.split()) and "local user" not in out and LOGIN not in got, (rc, out, err, got))
    rc, out, err, log, got = run(g, s, "mail-cam", "GET", f"{P}/events")
    check("... and a past event says to name others", rc == 1 and not got and "targets.mail-cam.keys" in err, (rc, err, got))

    # --- A redirect to another host goes without the session ---
    with stubhttp.Stub() as other:
        s.answer("GET", f"{P}/events/{EV}", status=302, body=b"", headers={"Location": other.url + "/x"})
        ca = os.path.join(T, "both.pem")
        with open(ca, "w") as f:
            f.write(open(s.ca_file).read() + open(other.ca_file).read())
        run(gw, s, "unvr", "GET", f"{P}/events/{EV}", env={"SSL_CERT_FILE": ca})
        check("a redirect elsewhere: no cookie, no CSRF token", len(other.requests) == 1
              and not {"cookie", "x-csrf-token"} & set(other.requests[0]["headers"]), other.requests)

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
