#!/usr/bin/env bash
# The frigate target end to end: labgate-api run from an install of its own (tests/stubhttp.py's Gateway) against a stub that
# signs in as Frigate 0.18.4 does (its token only in a Set-Cookie header). The sign-in before each call and each way it can
# fail, a token Frigate refuses, the fixed list of reads (each sent or refused; classify, help --json and the MCP adapter
# say the same), writes:, a picture, and its certificate: by name, pinned, and the override.
# No network beyond 127.0.0.1. Needs python3-yaml and openssl.
# Run: tests/test-labgate-targets-frigate.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 900 python3 -I - "$PWD/tests" "$T" <<'PY'
import json, os, sys
sys.dont_write_bytecode = True
TESTS, T = sys.argv[1:3]
sys.path[:0] = [TESTS, os.path.join(os.path.dirname(TESTS), "mcp")]
import labgate_mcp
import stubhttp
fails = n = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:400]}"))
    fails += 0 if cond else 1

KEYS = {"FRIGATE_USERNAME": "labgate", "FRIGATE_PASSWORD": "pw-secret"}
def gateway(url, more="", keys=KEYS):
    global n
    n += 1
    d = os.path.join(T, f"gw{n}"); os.mkdir(d)
    return stubhttp.Gateway(d, f"targets:\n  frigate:\n    url: '{url}'\n{more}", keys)

TOKEN = "eyJhbGciOi.eyJzdWIiOi.c2ln-_x"
def signs_in(s, name="frigate_token"):
    s.answer("POST", "/api/login", body=b"", headers={"Set-Cookie": f"{name}={TOKEN}; HttpOnly; Max-Age=86400; Path=/"})
def calls(s):
    return [(r["method"], r["path"]) for r in s.requests]
def run(gw, s, *args, **kw):
    """The run, and the requests it made."""
    s.requests.clear()
    return *gw.run(*args, stub=s, **kw), calls(s)
LOGIN = ("POST", "/api/login")

with stubhttp.Stub() as s:
    signs_in(s)
    events = [{"id": "1767225600.123456-abc123", "label": "person", "camera": "driveway"}]
    s.answer("GET", "/api/events", body=events)
    s.answer("GET", "/api/version", body=b"0.18.4-e0780014", headers={"Content-Type": "text/plain"})
    gw = gateway(s.url)

    # --- The sign-in: one before each call, its token the call's, neither kept nor logged ---
    rc, out, err, log, got = run(gw, s, "frigate", "GET", "/events?limit=5")
    check("a read: signed in, then the call", rc == 0 and json.loads(out) == events
          and got == [LOGIN, ("GET", "/api/events?limit=5")], (rc, out, err, got))
    if len(s.requests) == 2:
        first, second = s.requests
        check("... the user name and password in the sign-in's JSON, no Origin (Frigate then wants a CSRF header)",
              json.loads(first["body"]) == {"user": "labgate", "password": "pw-secret"} and "origin" not in first["headers"],
              first)
        check("... the call has the token, not the password", second["headers"].get("authorization") == f"Bearer {TOKEN}"
              and "pw-secret" not in str(second), second)
    check("... one journal line, the call's", log.count("target=frigate") == 1 and "path=/events" in log, log)
    got = run(gw, s, "frigate", "GET", "/events")[-1]
    check("the next call signs in again", got[:1] == [LOGIN], got)
    kept = [p for d, _, fs in os.walk(os.path.dirname(gw.dir)) for p in (os.path.join(d, f) for f in fs)
            if TOKEN.encode() in open(p, "rb").read()]
    check("the token is in no file", not kept, kept)
    rc, out, err, _, got = run(gw, s, "check")
    check("check: frigate ok, through a sign-in", rc == 0 and any(l.split() == ["frigate", "ok"] for l in out.splitlines())
          and got == [LOGIN, ("GET", "/api/version")], (rc, out, err, got))
    signs_in(s, name="my_cookie")
    rc, out, err, _, _ = run(gw, s, "frigate", "GET", "/events")
    check("another auth.cookie_name works", rc == 0, (rc, err))

    # --- A sign-in that fails: the call isn't sent, the journal says so, check too, and no secret is shown ---
    for label, status, headers, want in (
            ("wrong password", 401, {}, "refused the user name or password"),
            ("authentication off", 404, {}, "auth: enabled: false"),
            ("too many", 429, {}, "failed_login_rate_limit"),
            ("a server error", 500, {}, "HTTP 500"),
            ("no cookie", 200, {}, "had no token"),
            ("a cookie that isn't a token", 200, {"Set-Cookie": "frigate_token=x; Path=/"}, "had no token")):
        s.answer("POST", "/api/login", status=status, body={"message": "stub words"}, headers=headers)
        rc, out, err, log, got = run(gw, s, "frigate", "GET", "/events")
        check(f"sign-in, {label}: exit 1, says why, the call not sent", rc == 1 and want in err and got == [LOGIN]
              and "wasn't sent" in err and "Traceback" not in err, (rc, out, err, got))
        check("... in the journal, with no password or answer in it or the error", "status=error:SignInFailed" in log
              and "path=/login" in log and "pw-secret" not in log + err + out and "stub words" not in log + err, (log, err))
        rc, out, err, _, got = run(gw, s, "check")
        check("... and check says why", rc == 0 and got == [LOGIN]
              and any(l.startswith("frigate error: ") and want in l for l in out.splitlines()), (rc, out, err))
    signs_in(s)
    rc, out, err, log, got = run(gateway(s.url, keys={"FRIGATE_PASSWORD": "pw-secret"}), s, "frigate", "GET", "/events")
    check("no user name: says which key, nothing sent, and the journal says it's that", rc == 1 and not got
          and "no FRIGATE_USERNAME" in err and "status=error:NoUserName" in log, (rc, err, got, log))
    rc, out, err, _, got = run(gateway(s.url, keys={"FRIGATE_USERNAME": "labgate"}), s, "frigate", "GET", "/events")
    check("no password: not set up, nothing sent", rc == 3 and "no FRIGATE_PASSWORD" in err and not got, (rc, err, got))
    rc, out, err, _ = gateway("https://127.0.0.1:1").run("frigate", "GET", "/events", stub=s)
    check("unreachable: says so, no traceback", rc == 1 and "couldn't sign in" in err and "Traceback" not in err, (rc, err))

    # --- A token Frigate refuses (expired, or a role that may not): its answer, no second try ---
    for status in (401, 403):
        s.answer("GET", "/api/events", status=status, body={"message": "no"})
        rc, out, err, log, got = run(gw, s, "frigate", "GET", "/events")
        check(f"the token refused ({status}): HTTP {status}, one sign-in, one call", rc == 1 and f"HTTP {status}" in out + err
              and got == [LOGIN, ("GET", "/api/events")] and f"status={status}" in log, (rc, out, err, got, log))

    # --- The reads: a fixed list, for every role, and classify, help --json and the MCP adapter agree ---
    ID = "1767225600.123456-abc123"
    SPAN = "/start/1767225600/end/1767225700.5"
    YES = ["/version", "/profile", "/stats", "/labels", "/sub_labels", "/recognized_license_plates", "/event_ids?ids=a,b",
           "/review_ids?ids=a", "/timeline?camera=x", "/timeline/hourly", "/events", "/events/summary",
           "/events/search?query=a%20cat", f"/events/{ID}", f"/events/{ID}/snapshot.jpg?bbox=1",
           f"/events/{ID}/snapshot-clean.webp", f"/events/{ID}/thumbnail.jpg", f"/events/{ID}/clip.mp4",
           f"/events/{ID}/preview.gif", "/review", f"/review/{ID}", "/review/summary", "/review/activity/motion",
           f"/review/event/{ID}", f"/review/{ID}/clip.mp4", f"/review/{ID}/preview", "/exports", "/exports/driveway_abc",
           "/recordings/summary", "/recordings/unavailable", f"/preview/driveway{SPAN}", f"/preview/driveway{SPAN}/frames",
           "/preview/a.webp/thumbnail.webp", "/driveway/latest.jpg?h=300", "/driveway/recordings",
           "/driveway/recordings/summary", "/driveway/recordings/1767225600/snapshot.png", f"/driveway{SPAN}/clip.mp4",
           f"/driveway{SPAN}/preview.mp4", "/driveway/person/best.jpg"]
    NO = ["/config", "/config/", "/CONFIG", "/config?x=/events", "/config/raw", "/config/raw_paths", "/config/schema.json",
          "/logs/frigate", "/logs/recordings", "/logs/x/clip.mp4", "/metrics", "/go2rtc/streams", "/go2rtc/streams/driveway",
          "/go2rtc/streams/snapshot.jpg", "/ffprobe?paths=rtsp://192.0.2.9/", "/ffprobe/snapshot", "/keyframe_analysis",
          "/onvif/probe", "/reolink/detect", "/users", "/logout", "/login", "/auth", "/stats/history", "/driveway",
          "/driveway/ptz/info", "/", "/events/../config", "/events/./../config", "/events//x", "/events/..", "/..",
          "/../latest.jpg", "/events/%2e%2e", "/con%66ig", "/events\\x", "/new/thing", "/vod/event/x"]
    s.answer("GET", "/api/.*", body={"ok": True})
    opened = gateway(s.url, "    writes: open\n")
    for g, role in ((gw, "agent"), (opened, "agent"), (gw, "admin")):
        doc = json.loads(g.run("help", "--json", stub=s, role=role)[1])
        access = labgate_mcp.parse_help(doc).targets[0].access
        what = f"{role}{', writes: open' if g is opened else ''}"
        for p in YES + NO:
            ok = p in YES
            rc, out, err, log, got = run(g, s, "frigate", "GET", p, role=role)
            check(f"{what}: GET {p} " + ("sent" if ok else "refused, not even a sign-in"),
                  (rc == 0 and got == [LOGIN, ("GET", "/api" + p)]) if ok else
                  (rc == 3 and not got and "reason=not-allowed" in log), (rc, err, got))
            v = json.loads(g.run("classify", "frigate", "GET", p, stub=s, role=role)[1])
            check("... classify and the MCP adapter agree",
                  (v["effect"], v["allowed"]) == (("read", True) if ok else ("write", False))
                  and labgate_mcp.is_read_call(access, "GET", p) == ok, v)
    rc, out, err, _, got = run(gw, s, "frigate", "GET", "/config")
    check("a refused read says where to look", "GET /stats names the cameras" in err and "docs/devices.md" in err, err)

    # --- Writes: none without writes:, a rule's alone with one, never the sign-in ---
    s.answer("POST", "/api/reviews/viewed", body={"success": True})
    VIEWED = ("frigate", "POST", "/reviews/viewed", '{"ids": ["a"]}')
    rc, out, err, log, got = run(gw, s, *VIEWED)
    check("a write without writes: refused, no sign-in", rc == 3 and "read-only" in err and not got, (rc, err, got))
    ruled = gateway(s.url, "    writes:\n      rules:\n        - {method: POST, path: /reviews/viewed, body: [ids]}\n")
    rc, out, err, log, got = run(ruled, s, *VIEWED)
    check("a write a rule allows: signed in, sent", rc == 0 and got == [LOGIN, ("POST", "/api/reviews/viewed")]
          and "status=start" in log, (rc, err, got, log))
    rc, out, err, log, got = run(ruled, s, "frigate", "DELETE", f"/events/{ID}")
    check("... and another refused", rc == 3 and not got, (rc, err, got))
    for g, role in ((opened, "agent"), (gw, "admin")):
        for p in ("/login", "/login/", "/LOGIN?x=1", "/%6cogin", "/./login", "/x/../login", "//login", "/login#x",
                  "/x\\..\\login"):
            rc, out, err, log, got = run(g, s, "frigate", "POST", p, '{"user": "admin", "password": "guess"}', role=role)
            check(f"{role}, any write allowed: POST {p} refused: the sign-in is the gateway's", rc == 3 and not got
                  and ("signs in itself" in err or "in a Frigate path" in err or "no # in a path" in err),
                  (rc, err, got))
    s.answer("POST", "/api/login", status=401, body={})
    rc, out, err, log, got = run(opened, s, *VIEWED)
    check("a write whose sign-in fails: not sent, never logged as started", rc == 1 and got == [LOGIN]
          and "status=start" not in log, (rc, err, got, log))
    signs_in(s)

    # --- A picture: --binary, where downloads: allows it ---
    jpg = b"\xff\xd8\xff\x00stub"
    s.answer("GET", "/api/driveway/latest.jpg", body=jpg, headers={"Content-Type": "image/jpeg"})
    PIC = ("frigate", "GET", "/driveway/latest.jpg", "--binary")
    rc, out, err, log, got = run(gw, s, *PIC, binary=True)
    check("a camera's picture, as it came", rc == 0 and out == jpg and got[:1] == [LOGIN], (rc, out, err))
    rc, out, err, log, got = run(gateway(s.url, "    downloads: none\n"), s, *PIC, binary=True)
    check("downloads: none: refused, no sign-in", rc == 3 and not got, (rc, err, got))

    # --- Its certificate: by chain and name, or pinned; the password never goes to another ---
    with stubhttp.Stub() as stranger:   # its CA didn't sign the stub's certificate
        nowhere = {"SSL_CERT_FILE": stranger.ca_file}
        wrong = "".join(reversed(s.cert_sha256))
        for label, more, keys, env, ok, want in (
                ("one no trusted authority signed, no pin", "", KEYS, nowhere, False, "certificate doesn't verify"),
                ("the same, pinned", f"    cert_sha256: {s.cert_sha256}\n", KEYS, nowhere, True, ""),
                ("another one than the pin", f"    cert_sha256: {wrong}\n", KEYS, None, False, "not the pinned certificate"),
                ("... and the override doesn't skip a pin", f"    cert_sha256: {wrong}\n",
                 {**KEYS, "FRIGATE_TLS_INSECURE": "1"}, None, False, "not the pinned certificate"),
                ("the override without a pin", "", {**KEYS, "FRIGATE_TLS_INSECURE": "1"}, nowhere, True, "NOT verified")):
            g = gateway(s.url, more, keys)
            rc, out, err, log, got = run(g, s, "frigate", "GET", "/version", env=env)
            check(f"certificate: {label}: " + ("the call goes" if ok else "nothing sent"), (rc == 0) == ok and want in err
                  and bool(got) == ok and "Traceback" not in err, (rc, out, err, got))
            if not ok:
                rc, out, err, log, got = run(g, s, "check", env=env)
                check("... and check says so", want in out and not got, (rc, out, err))

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
