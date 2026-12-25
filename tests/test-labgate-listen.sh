#!/usr/bin/env bash
# labgate-api <target> listen: a device's events for a while (lib/labgate/listen.py), run from an install of its own
# against a local HTTPS stub (tests/stubhttp.py). Home Assistant's subscriptions, Protect's feeds and Access's (its
# certificate pinned): ends on time, on a count, on the size cap and when the connection is lost; the match filter;
# what's a read and what needs writes:; on by default, and off at 0, for admin too; the cap on listeners at once; a client that
# goes away; the audit lines, help --json and the MCP server's tools. Needs python3-yaml and openssl.
# Run: tests/test-labgate-listen.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 300 python3 -I - "$PWD/tests" "$T" <<'PY'
import json, os, subprocess, sys, time
sys.dont_write_bytecode = True
TESTS, T = sys.argv[1:3]
sys.path[:0] = [TESTS, os.path.join(TESTS, "..", "mcp")]
import labgate_mcp
import stubhttp
fails = n = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:600]}"))
    fails += 0 if cond else 1

def gateway(stub, on="", hass=""):
    global n
    n += 1
    d = os.path.join(T, f"gw{n}")
    os.mkdir(d)
    text = (f"gateway: {{name: gw{', ' + on if on else ''}}}\ntargets:\n"
            f"  hass: {{type: home-assistant, url: '{stub.url}'{hass}}}\n"
            f"  unvr: {{type: unifi-protect, url: '{stub.url}'}}\n"
            f"  access: {{type: unifi-access, url: '{stub.url}', cert_sha256: '{stub.cert_sha256}'}}\n"
            f"  pve: {{type: proxmox-ve, url: '{stub.url}'}}\n")
    return stubhttp.Gateway(d, text, {"HASS_TOKEN": "tok-hass", "UNVR_API_KEY": "key-unvr", "ACCESS_TOKEN": "tok-access",
                                      "PVE_TOKEN_ID": "a@pve!t", "PVE_TOKEN_SECRET": "s"})

def listen(gw, target, msg, **kw):
    """(exit code, the answer, parsed when it's JSON, stderr, the audit lines)"""
    rc, out, err, log = gw.run(target, "listen", msg if isinstance(msg, str) else json.dumps(msg), stub=stub, **kw)
    try:
        out = json.loads(out)
    except ValueError:
        pass
    return rc, out, err, log

def refused(name, gw, target, msg, reason, rc=3, want="", **kw):
    stub.requests.clear()
    r = listen(gw, target, msg, **kw)
    check(name, r[0] == rc and f"reason={reason}" in r[3] and want in r[2] and not stub.requests, (r, stub.requests))

def ended(log):
    """The audit line that ends a listen, as {key: value}; {} unless there's exactly one."""
    lines = [l for l in log.splitlines() if "method=LISTEN" in l and "status=start" not in l]
    return dict(f.split("=", 1) for f in lines[0].split() if "=" in f) if len(lines) == 1 else {}

EVENTS = "/proxy/protect/integration/v1/subscribe/events"
E = {"feed": "events"}
RING = {"type": "add", "item": {"type": "ring", "device": "d1", "kinds": ["person", "vehicle"], "n": 1}}
MOTION = {"type": "add", "item": {"type": "motion", "device": "c1", "kinds": [], "n": True}}

with stubhttp.Stub() as stub:
    gw = gateway(stub)
    stub.ws_hold = True

    # --- Protect ---
    stub.feed(EVENTS, [MOTION, RING, MOTION])
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=20, events=2))
    check("protect: ends on the count", rc == 0 and out["ended"] == "events" and out["events"] == [MOTION, RING]
          and out["seen"] == 2 and out["seconds"] < 15, (rc, out, err))
    check("protect: asked for its feed, signed in with its key", stub.requests[-1]["path"] == EVENTS
          and stub.requests[-1]["headers"].get("x-api-key") == "key-unvr", stub.requests)
    f = ended(log)
    check("protect: a start line, then one with the feed, the count, how long, and no event's content", f.get("path") == EVENTS
          and f.get("status") == "200" and f.get("events") == "2" and "seconds" in f and "motion" not in log
          and log.count("status=start") == 1 and log.count("\n") == 2, log)
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=2))
    check("ends on time, with what came", rc == 0 and out["ended"] == "time" and len(out["events"]) == 3
          and 2 <= out["seconds"] < 10, (rc, out, err))
    stub.feed(EVENTS, [])
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=1))
    check("no events at all: an answer that says so", rc == 0 and out["events"] == [] and out["seen"] == 0
          and out["skipped"] == 0 and out["skipped_samples"] == []
          and out["ended"] == "time" and ended(log).get("events") == "0", (rc, out, err, log))

    def matched(m, *frames):
        stub.feed(EVENTS, frames)
        r = listen(gw, "unvr", dict(E, seconds=1, match=m))
        return r[1].get("events") if isinstance(r[1], dict) else r
    for name, m, want in (("only those with the value", {"item.type": "ring"}, [RING]),
                          ("any value of a list", {"item.type": ["ring", "motion"]}, [MOTION, RING]),
                          ("any item of a list in the event", {"item.kinds": "vehicle"}, [RING]),
                          ("a list's index", {"item.kinds.1": "vehicle"}, [RING]),
                          ("every path must", {"item.type": "ring", "item.device": "c1"}, []),
                          ("true isn't 1", {"item.n": 1}, [RING]),
                          ("a path that isn't there", {"item.nope.x": None}, [])):
        got = matched(m, MOTION, RING)
        check(f"match: {name}", got == want, got)
    got = matched({}, b"Hello", b'"Hello"', b"[1]", RING)
    check("a message that isn't a JSON object isn't an event", got == [RING], got)
    stub.feed(EVENTS, [b'"Hello"', b"[1]", b'"Hello"', b"\xff", RING, b"x" * 300, b"5", b"6"])
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=1, match={"item.type": "motion"}))
    check("... but is counted, the first few different ones shown, cut short, never logged", rc == 0
          and out["events"] == []
          and out["seen"] == 1 and out["skipped"] == 7
          and out["skipped_samples"] == ['"Hello"', "[1]", "\ufffd", "x" * 200, "5"] and "Hello" not in log,
          (rc, out, err, log))

    def flood():
        while True:
            yield MOTION
    stub.feed(EVENTS, flood)
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=1, match={"item.type": "ring"}))
    check("events that never stop don't keep it going", rc == 0 and out["ended"] == "time" and out["events"] == []
          and out["seen"] > 0 and out["seconds"] < 10, (rc, out, err))
    small = gateway(stub, "max_listeners: 2, max_response_mib: 1")
    stub.feed(EVENTS, [dict(MOTION, pad="x" * 400000)] * 5)
    rc, out, err, log = small.run("unvr", "listen", json.dumps(dict(E, seconds=20)), "--max", "0", stub=stub)
    check("ends at the size cap, with what came before it", rc == 0 and json.loads(out)["ended"] == "size"
          and len(json.loads(out)["events"]) == 2, (rc, out[-200:], err, log))
    stub.feed(EVENTS, [RING, dict(MOTION, pad="x" * 1100000)])
    rc, out, err, log = listen(small, "unvr", dict(E, seconds=20))
    check("... and at one message over it", rc == 0 and out["ended"] == "size" and out["events"] == [RING], (rc, out, err))
    stub.ws_hold = False
    stub.feed(EVENTS, [RING])
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=20))
    check("a lost connection: what came, exit 1 and why", rc == 1 and out["events"] == [RING] and out["ended"] == "lost"
          and "was lost" in err and "HTTP" not in err and ended(log).get("status") == "error:lost", (rc, out, err, log))
    del stub.feeds[EVENTS]
    stub.answer("GET", EVENTS, status=401, body={"error": "no"})
    rc, out, err, log = listen(gw, "unvr", dict(E, seconds=5))
    check("a feed the device refuses: its status", rc == 1 and "HTTP 401" in err and "didn't open the feed" in str(out)
          and ended(log).get("status") == "401" and "Traceback" not in err, (rc, out, err, log))
    stub.ws_hold = True

    # --- Access ---
    NOTE = {"event": "access.remote_view", "data": {"door_name": "Front"}}
    stub.feed("/api/v1/developer/devices/notifications", [b'"Hello"', NOTE])
    rc, out, err, log = listen(gw, "access", {"events": 1})
    check("access: its feed, with its token, the keep-alive left out", rc == 0 and out["events"] == [NOTE]
          and out["seen"] == 1 and out["skipped"] == 1 and out["skipped_samples"] == ['"Hello"']
          and stub.requests[-1]["headers"].get("authorization") == "Bearer tok-access", (rc, out, err))
    other = gateway(stub)
    with open(other.config) as fh:
        text = fh.read()
    with open(other.config, "w") as fh:
        fh.write(text.replace(stub.cert_sha256, "0" * 64))
    stub.requests.clear()
    rc, out, err, log = listen(other, "access", {"events": 1})
    check("access: a certificate that isn't the pinned one: nothing is sent", rc != 0 and not stub.requests
          and "Traceback" not in err, (rc, out, err, stub.requests))

    # --- Home Assistant ---
    def state(entity, to):
        return {"event_type": "state_changed", "data": {"entity_id": entity, "new_state": {"state": to}}}
    def answers(*events, **result):
        def reply(m):
            yield {"id": 1, "type": "result", **({"success": True, "result": None} | result)}
            yield {"id": 2, "type": "event", "event": state("other.subscription", "on")}
            for e in events:
                yield {"id": 1, "type": "event", "event": e}
        stub.ws(reply)
        stub.ws_messages.clear()
    DOOR = {"type": "subscribe_events", "event_type": "state_changed", "seconds": 20, "events": 1,
            "match": {"data.entity_id": "binary_sensor.door", "data.new_state.state": "on"}}
    opened = state("binary_sensor.door", "on")
    answers(state("light.x", "on"), state("binary_sensor.door", "off"), opened)
    rc, out, err, log = listen(gw, "hass", DOOR)
    check("hass: the first event that matches", rc == 0 and out["events"] == [opened] and out["seen"] == 3, (rc, out, err))
    check("hass: labgate's options aren't sent", stub.ws_messages == [
        {"type": "subscribe_events", "event_type": "state_changed", "id": 1}] and stub.ws_auth[-1] == "tok-hass",
          stub.ws_messages)
    check("hass: a read: its event type logged, no entity", ended(log).get("path")
          == "type:subscribe_events:state_changed" and log.count("status=start") == 1 and "binary_sensor" not in log, log)
    answers(success=False, error={"code": "unauthorized", "message": "no"})
    rc, out, err, log = listen(gw, "hass", DOOR)
    check("hass: a refused subscription: its error", rc == 1 and "HTTP 400" in err and out == {
        "code": "unauthorized", "message": "no"} and ended(log).get("status") == "400", (rc, out, err, log))
    reply, stub._ws_reply = stub._ws_reply, None
    stub.answer("GET", "/api/websocket", status=502, body={"error": "no"})
    rc, out, err, log = listen(gw, "hass", DOOR)
    check("hass: no WebSocket at all: the status it gave", rc == 1 and "HTTP 502" in err
          and "didn't open the feed" in str(out) and ended(log).get("status") == "502", (rc, out, err, log))
    stub.ws(reply)
    rc, out, err, log = listen(gw, "hass", DOOR, env={"SSL_CERT_FILE": os.devnull})
    check("hass: a certificate that doesn't verify: said, with the host", rc == 1 and "certificate doesn't verify" in err
          and "127.0.0.1" in err and ended(log).get("status") == "error:CertNotVerified", (rc, out, err, log))
    TRIGGER = {"type": "subscribe_trigger", "trigger": {"platform": "state", "entity_id": "x.y"}, "events": 1}
    ALL = {"type": "subscribe_events"}
    WRITES = (ALL, dict(ALL, event_type="*"), dict(ALL, event_type="call_service"),
              dict(ALL, event_type="my_custom_event"), dict(ALL, event_type="state_changed\n"),
              dict(ALL, event_type=["state_changed"]), TRIGGER)
    for msg in WRITES:
        refused(f"hass: a write, refused on a read-only target: {json.dumps(msg)}", gw, "hass", msg, "not-allowed",
                want="event_type state_changed needs no writes:")
    ruled = gateway(stub, hass=", writes: {rules: [POST /x], ws: [subscribe_trigger]}")
    answers({"variables": {"trigger": {"id": "0"}}})
    rc, out, err, log = listen(ruled, "hass", TRIGGER)
    check("hass: a ws: rule allows a trigger, logged before it's sent", rc == 0 and len(out["events"]) == 1
          and ended(log).get("path") == "type:subscribe_trigger", (rc, out, err, log))
    refused("... and not another write", ruled, "hass", dict(ALL, event_type="*"), "not-allowed")

    # --- messages that can't be used ---
    for target, msg in (("unvr", "x"), ("unvr", "[]"), ("unvr", {}), ("unvr", {"feed": "nope"}), ("unvr", dict(E, x=1)),
                        ("unvr", {"feed": ["events"]}), ("unvr", dict(E, seconds=0)), ("unvr", dict(E, seconds=301)),
                        ("unvr", dict(E, seconds=True)), ("unvr", dict(E, seconds="5")), ("unvr", dict(E, events=101)),
                        ("unvr", dict(E, match=[])), ("unvr", dict(E, match={"a": {}})), ("unvr", dict(E, match={"a": []})),
                        ("unvr", dict(E, match={"": 1})), ("access", E), ("hass", dict(DOOR, match=1)),
                        ("hass", dict(DOOR, id=4))):
        refused(f"can't be used: {target} {json.dumps(msg)}"[:110], gw, target, msg, "bad-listen", rc=2)
    for msg in ({}, {"type": "call_service"}, dict(TRIGGER, seconds=0)):   # a bad option doesn't hide this refusal
        refused(f"writes: is asked first: {json.dumps(msg)}"[:110], gw, "hass", msg, "not-allowed")
    stub.requests.clear()
    rc, out, err, log = listen(gw, "pve", {})
    check("a target without a feed has no listen", rc != 0 and not stub.requests and "Traceback" not in err, (rc, err, log))

    # --- off at 0 (every gateway above but the size cap's has the default) ---
    off = gateway(stub, "max_listeners: 0")
    for role in ("agent", "admin"):
        refused(f"max_listeners: 0 turns it off: {role}", off, "unvr", E, "listen-off", want="gateway.max_listeners",
                role=role)
    def helped(gw):
        return json.loads(gw.run("help", "--json", stub=stub)[1])
    def verbs(gw):
        return {t["name"]: next((v for v in t.get("verbs", ()) if v["name"] == "listen"), None)
                for t in helped(gw)["targets"]}
    v = verbs(off)
    check("help --json: no listen while it's off", len(v) == 4 and not any(v.values()), v)
    v = verbs(gw)
    check("help --json: a read for the UniFi feeds, read_when for Home Assistant, none for Proxmox VE",
          v["unvr"]["effect"] == v["access"]["effect"] == "read" and v["hass"]["effect"] == "depends"
          and v["unvr"]["timeout_s"] == 320 and v["pve"] is None, v)
    doc = labgate_mcp.parse_help(helped(ruled))
    tools = {t.name: t.read_only for t in labgate_mcp.build_tools(doc) if "listen" in t.name}
    check("the MCP server makes tools of them, one that writes where writes: has rules",
          sorted(tools.values()) == [False, True, True, True], tools)
    rule = v["hass"]["read_when"][0]
    for msg, read in ((DOOR, True), *((w, False) for w in WRITES)):
        check(f"read_when agrees with the gateway: {json.dumps(msg)}"[:110], labgate_mcp.msgrule_matches(rule, msg) is read)

    # --- at most so many at once, and a client that goes away ---
    stub.feed(EVENTS, [None])   # a ping first: answered, and the client still watched after it
    one = gateway(stub, "max_listeners: 1")
    stub.requests.clear()
    env = {"PATH": os.environ["PATH"], "HOME": one.home, "HL_RESTRICTED": "1", "HL_ROLE": "agent",
           "HL_AUDIT_FILE": os.path.join(T, "gone.log"), "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22",
           "SSL_CERT_FILE": stub.ca_file}
    p = subprocess.Popen([sys.executable, "-I", os.path.join(one.dir, "labgate-api"), "unvr", "listen",
                          json.dumps(dict(E, seconds=60))], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    for _ in range(300):
        if stub.requests:
            break
        time.sleep(0.05)
    check("a listen left running has asked for its feed", len(stub.requests) == 1, stub.requests)
    refused("one more than max_listeners", one, "unvr", E, "listen-busy", want="already listening")
    stub.ws_left.clear()
    p.stdout.close()   # the reader's end: what the gateway sees when an ssh client is gone
    try:
        rc = p.wait(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = None
    with open(env["HL_AUDIT_FILE"]) as fh:
        log = fh.read()
    check("a client that goes away ends it at once, with its audit line", rc == 1
          and ended(log).get("status") == "error:ReaderGone", (rc, log))
    check("... and the device's connection", stub.ws_left.wait(10))
    stub.feed(EVENTS, [RING])
    rc, out, err, log = listen(one, "unvr", dict(E, events=1))
    check("... and its place is free again", rc == 0 and out["events"] == [RING], (rc, out, err))

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
