#!/usr/bin/env bash
# labgate's targets end to end: hl run from an
# install of its own (tests/stubhttp.py's Gateway) against local HTTPS stubs (its Stub), one run per type here for
# Home Assistant (REST and ws), Proxmox VE (a dead first node, then the next; a slow one, never sent a write twice) and
# Proxmox Backup, odd paths (never reads) and the names
# labgate.yaml gives: two targets of one type under different names, each with its own key slot, its own URL and
# its own audit lines; a target under its public name with no type: line; a target named after one of hl's words
# refused; device URLs from labgate.yaml only, https, for all seven types (secrets.env's <NAME>_URL ignored, check
# without a line for it: ); check's names in one column; a redirect is never followed; limits on a
# path and on a body; words a call can't have; a hang-up during a request; an @file body that can't be read.
# No network beyond 127.0.0.1. Needs python3-yaml and openssl.
# Run: tests/test-labgate-targets.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 300 python3 -I - "$PWD/tests" "$T" <<'PY'
import json, os, signal, socket, subprocess, sys, threading, time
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
def gateway(text, secrets, plugins=False):
    """A fresh install (its own directory) with labgate.yaml text and secrets.env's keys; plugins: the tests'
    demo plugin in lib/plugins/."""
    global n
    n += 1
    d = os.path.join(T, f"gw{n}"); os.mkdir(d)
    return stubhttp.Gateway(d, text, secrets, plugins=plugins)

def bundle(*stubs):
    """One CA file trusting every stub given (each may have its own CA): the hl run's SSL_CERT_FILE."""
    path = os.path.join(T, f"ca{n}-{len(stubs)}.pem")
    with open(path, "w") as out:
        for f in dict.fromkeys(s.ca_file for s in stubs):
            out.write(open(f).read())
    return {"SSL_CERT_FILE": path}

def answer(out):
    try:
        return json.loads(out)
    except ValueError:
        return out.strip()   # a JSON string is printed as plain text

def auths(stub):
    return [r["headers"].get("authorization") for r in stub.requests]

def audit_lines(log, target):
    return [l for l in log.splitlines() if f"target={target} " in l + " "]

# --- home-assistant: REST with its Bearer token, and one WebSocket request ---------------------------------------
with stubhttp.Stub() as h:
    h.answer("GET", r"/api/states", body=[{"entity_id": "sun.sun", "state": "above_horizon"}])
    h.ws(lambda m: {"id": m.get("id"), "type": "result", "success": True, "result": [{"entity_id": "sun.sun"}]})
    gw = gateway(f"targets:\n  hass: {{type: home-assistant, url: '{h.url}'}}\n", {"HASS_TOKEN": "tok-hass"})
    rc, out, err, log = gw.run("hass", "GET", "/states", env=bundle(h), stub=h)
    check("hass: GET /states answered from its stub", rc == 0 and answer(out) == [{"entity_id": "sun.sun",
          "state": "above_horizon"}], (rc, out, err))
    check("hass: sent to /api/states with Bearer HASS_TOKEN", [(r["method"], r["path"]) for r in h.requests] ==
          [("GET", "/api/states")] and auths(h) == ["Bearer tok-hass"], h.requests)
    check("hass: the audit line names hass", len(audit_lines(log, "hass")) == 1 and "path=/states" in log, log)
    rc, out, err, log = gw.run("hass", "ws", '{"type":"get_states"}', env=bundle(h), stub=h)
    check("hass ws: the stub's reply", rc == 0 and answer(out) == [{"entity_id": "sun.sun"}], (rc, out, err))
    check("hass ws: authenticated with HASS_TOKEN", h.ws_auth == ["tok-hass"], h.ws_auth)
    check("hass ws: the message sent", [m.get("type") for m in h.ws_messages] == ["get_states"], h.ws_messages)
    h.ws_control = "ping"
    rc, out, err, _ = gw.run("hass", "ws", '{"type":"get_states"}', env=bundle(h), stub=h)
    check("hass ws: a ping before the reply is answered, not read as it", rc == 0 and h.ws_pongs == [(0xA, b"{hi")]
          and answer(out) == [{"entity_id": "sun.sun"}], (rc, out, err, h.ws_pongs))
    h.ws_control = "close"
    rc, out, err, _ = gw.run("hass", "ws", '{"type":"get_states"}', env=bundle(h), stub=h)
    check("hass ws: a close frame is an error naming its code", rc == 1 and "closed by the server (code 1001)" in err
          and "Traceback" not in err, (rc, out, err))
    h.ws_control = None
    h.ws_messages.clear()
    rc, out, err, _ = gw.run("hass", "ws", '{"type":"backup/info"}', env=bundle(h), stub=h)
    check("hass ws: backup/info is a read: it goes on a read-only target", rc == 0
          and [m.get("type") for m in h.ws_messages] == ["backup/info"], (rc, out, err))
    h.ws_messages.clear()
    rc, out, err, _ = gw.run("hass", "ws", '{"type":"backup/delete","backup_id":"x"}', env=bundle(h), stub=h)
    check("hass ws: another backup/ type is a write: refused there, nothing sent", rc == 3 and not h.ws_messages,
          (rc, out, err))
    check("hass ws: audited as hass, only the message type", any("method=WS" in l and "path=type:get_states" in l
          for l in audit_lines(log, "hass")), log)

    # render_template: an empty result first, the text in an event after it
    def render(*frames, **msg):
        """hass ws render_template, answered with an accepting result and then frames (each a dict, id 1 if not given)."""
        h.ws_messages.clear()
        h.ws(lambda m: [{"id": 1, **f} for f in ({"type": "result", "success": True, "result": None},) + frames])
        return gw.run("hass", "ws", json.dumps({"type": "render_template", "template": "{{ 1+1 }}", **msg}),
                      env=bundle(h), stub=h)

    def event(**e):
        return {"type": "event", "event": e}

    TEXT = event(result=2, listeners={"all": False})
    rc, out, err, _ = render(TEXT)
    check("hass ws render_template: the event's text, not the empty result", rc == 0 and answer(out) == 2, (rc, out, err))
    check("... and it asks for a failing template's reason", h.ws_messages[0].get("report_errors") is True, h.ws_messages)
    rc, out, err, _ = render(TEXT, report_errors=False)
    check("... unless the caller says not to", rc == 0 and h.ws_messages[0].get("report_errors") is False, h.ws_messages)
    rc, out, err, _ = render(dict(event(result="another's"), id=7), event(error="'x' is undefined", level="WARNING"), TEXT)
    check("... another id's event and a warning are passed over", rc == 0 and answer(out) == 2, (rc, out, err))
    rc, out, err, _ = render(event(result=None))
    check("... a template that renders to nothing is an answer", rc == 0 and answer(out) is None, (rc, out, err))
    rc, out, err, log = render(event(error="ZeroDivisionError: division by zero", level="ERROR"))
    check("... an error event fails the call and says why", rc == 1 and "HTTP 400" in err and answer(out) ==
          {"code": "template_error", "message": "ZeroDivisionError: division by zero"} and "status=400" in log,
          (rc, out, err, log))
    h.ws(lambda m: {"id": 1, "type": "result", "success": False, "error": {"code": "template_error", "message": "no"}})
    rc, out, err, _ = gw.run("hass", "ws", '{"type":"render_template","template":"{{"}', env=bundle(h), stub=h)
    check("... so does a failed result", rc == 1 and "HTTP 400" in err and answer(out).get("message") == "no", (rc, out, err))
    src = os.path.join(gw.dir, "lib", "labgate", "targets", "home_assistant.py")
    with open(src) as f:
        text = f.read()
    check("(the wait to shorten is there)", "\nRENDER_WAIT = 30 " in text)
    with open(src, "w") as f:   # this gateway's own copy
        f.write(text.replace("\nRENDER_WAIT = 30 ", "\nRENDER_WAIT = 1 "))
    h.ws_hold = True
    rc, out, err, log = render()
    check("... no event at all: an error once the wait is over, not an empty answer", rc == 1 and out == ""
          and "no rendered text came within 1 s" in err and "Traceback" not in err and "status=error:TimeoutError" in log,
          (rc, out, err, log))
    h.ws_hold = False
    def warnings(m):
        yield {"id": 1, "type": "result", "success": True, "result": None}
        while True:
            yield {"id": 1, **event(error="'x' is undefined", level="WARNING")}
    h.ws(warnings)
    rc, out, err, _ = gw.run("hass", "ws", '{"type":"render_template","template":"{{ x }}"}', env=bundle(h), stub=h)
    check("... nor can warnings that never stop keep the call going past it", rc == 1 and out == ""
          and "no rendered text came within 1 s" in err, (rc, out, err))

# --- home-assistant: a ws device that never gets to the result, or doesn't speak the protocol; a token it refuses -----
with stubhttp.Stub() as h:
    gw = gateway(f"targets:\n  hass: {{type: home-assistant, url: '{h.url}'}}\n", {"HASS_TOKEN": "tok-hass"})
    src = os.path.join(gw.dir, "lib", "labgate", "targets", "home_assistant.py")
    with open(src) as f:
        text = f.read()
    check("(the ws wait to shorten is there)", "\nWS_WAIT = 60 " in text)
    with open(src, "w") as f:   # this gateway's own copy
        f.write(text.replace("\nWS_WAIT = 60 ", "\nWS_WAIT = 3 "))
    def ask():
        h.ws_messages.clear()
        return gw.run("hass", "ws", '{"type":"get_states"}', env=bundle(h), stub=h)
    def others(m):
        for _ in range(200):   # 20 s, far past the wait: another request's results and pings
            yield {"id": 7, "type": "result", "success": True, "result": None}
            yield None
            time.sleep(0.1)
    h.ws(others)
    began = time.monotonic()
    rc, out, err, log = ask()
    took = time.monotonic() - began
    check("hass ws: other messages and pings that never stop can't keep the call going", rc == 1 and out == ""
          and "no result came within 3 s" in err and "status=error:TimeoutError" in log and took < 15,
          (rc, out, err, log, took))
    h.ws(lambda m: {"id": 1, "type": "result", "success": True, "result": []})
    h.ws_control = "masked"
    rc, out, err, _ = ask()
    check("hass ws: a masked frame from the device is refused", rc == 1 and out == "" and "masked" in err
          and "Traceback" not in err, (rc, out, err))
    h.ws_control, h.ws_accept = None, "stub"
    rc, out, err, _ = ask()
    check("hass ws: an upgrade answered for another request is refused, the token never sent", rc == 1 and out == ""
          and "Sec-WebSocket-Accept" in err and len(h.ws_auth) == 2 and not h.ws_messages, (rc, out, err, h.ws_auth))
    h.ws_accept, h.ws_auth_reply = None, {"type": "auth_invalid", "message": "Invalid access token"}
    rc, out, err, log = ask()
    check("hass ws: a token the device refuses: an error, the message never sent", rc == 1 and out == ""
          and "websocket auth failed" in err and "tok-hass" not in err and "status=error" in log
          and not h.ws_messages, (rc, out, err, log))
    rc, out, err, log = gw.run("hass", "listen", '{"type":"subscribe_events","event_type":"state_changed"}',
                               env=bundle(h), stub=h)
    check("hass listen: the same, as HTTP 401", rc == 1 and "HTTP 401" in err and "status=401" in log
          and not h.ws_messages, (rc, out, err, log))
    h.ws_auth_reply = {"type": "auth_ok"}
    check("(and the same device still answers)", ask()[0] == 0)

# --- words a call can't have, refused before anything is read or sent -------------------------------------------------
with stubhttp.Stub() as p:
    p.answer("GET", r"/api2/json/x", body={"data": "got"})
    p.answer("POST", r"/api2/json/x", body={"data": "made"})
    keys = {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s", "HASS_TOKEN": "t"}
    head = f"targets:\n  hass: {{type: home-assistant, url: '{p.url}'}}\n  pve: {{type: proxmox-ve, url: '{p.url}'"
    opened, ro = gateway(head + ", writes: open}\n", keys), gateway(head + "}\n", keys)
    deep = "[" * 100000
    def refused(name, gw, words, want, reason, rc=2, **kw):
        p.requests.clear()
        got, out, err, log = gw.run(*words, env=bundle(p), stub=p, **kw)
        check(f"{name}: exit {rc}, {reason}, nothing sent", got == rc and want in err and f"reason={reason}" in log
              and "Traceback" not in err and out == "" and not p.requests, (got, out, err[:300], log))
    refused("words after the body", opened, ("pve", "POST", "/x", "{}", "or", "so"), "2 word(s) too many", "usage")
    refused("... from admin too", opened, ("pve", "POST", "/x", "{}", "so"), "1 word(s) too many", "usage",
            role="admin")
    refused("... on a write that isn't allowed: that refusal, which is posted", ro, ("pve", "POST", "/x", "{}", "so"),
            "read-only", "not-allowed", 3)
    for m in ("GET", "HEAD", "get"):
        for body in ("{}", "@-", "null", "not json"):
            refused(f"{m} with a body ({body})", opened, ("pve", m, "/x", body),
                    f"a {m.upper()} that only reads takes no body", "bad-body", stdin="{}")
    refused("... on a path that isn't a read: that refusal, which is posted", ro, ("pve", "GET", "/a/../x", "{}"),
            "read-only", "not-allowed", 3)
    # what's wrong with the words is said last: every refusal that's posted comes before it
    for words in (("POST", "/x", "not json"), ("POST", "/x", "@/etc/hostname"), ("POST", "/x", deep, "so")):
        refused(f"... nor can a body that can't be used hide it ({words[2][:14]!r}, {len(words)} words)", ro,
                ("pve", *words), "read-only", "not-allowed", 3)
    p.answer("GET", r"/api2/json/webhook/x", body={"data": "hooked"})
    ruled = gateway(
        f"targets:\n  hass: {{type: home-assistant, url: '{p.url}'}}\n  pve:\n    type: proxmox-ve\n    url: '{p.url}'\n"
        "    writes:\n      rules:\n        - {method: POST, path: /x, body: [a]}\n"
        "        - {method: GET, path: /webhook/x, body: [a]}\n", keys)
    refused("... nor words after a body no rule allows", ruled, ("pve", "POST", "/x", '{"b": 1}', "so"),
            "body key b isn't one the rule allows", "not-allowed", 3)
    refused("... after one a rule allows: the words", ruled, ("pve", "POST", "/x", '{"a": 1}', "so"),
            "1 word(s) too many", "usage")
    refused("a GET that a rule takes with a body: another key", ruled, ("pve", "GET", "/webhook/x", '{"b": 1}'),
            "body key b isn't one the rule allows", "not-allowed", 3)
    p.requests.clear()
    rc, out, err, _ = ruled.run("pve", "GET", "/webhook/x", '{"a": 1}', env=bundle(p), stub=p)
    check("... the rule's key: it goes, a GET that counts as a write is writes:'s to judge", rc == 0
          and [r["body"] for r in p.requests] == [b'{"a": 1}'], (rc, out, err, p.requests))
    refused("hass ws: words after a message that isn't allowed: that refusal", ro,
            ("hass", "ws", '{"type": "call_service", "domain": "lock", "service": "unlock"}', "so"), "read-only",
            "not-allowed", 3)
    refused("hass ws: words after one that is", ro, ("hass", "ws", '{"type": "get_states"}', "so"),
            "takes one argument", "usage")
    refused("hass ws: a message that wasn't quoted", ro, ("hass", "ws", "{type:", "get_states}"), "takes one argument",
            "usage")
    refused("hass listen: the same", ro, ("hass", "listen", "{type:", "x}"), "takes one argument", "usage")
    p.requests.clear()
    rc, out, err, _ = opened.run("pve", "GET", "/x", '{"a": 1}', env=bundle(p), stub=p, role="admin")
    check("GET with a body from admin goes, as before", rc == 0 and [r["body"] for r in p.requests] == [b'{"a": 1}'],
          (rc, out, err, p.requests))
    refused("a body nested too deep", opened, ("pve", "POST", "/x", deep), "body is not valid JSON", "bad-body")
    refused("... on stdin", opened, ("pve", "POST", "/x", "@-"), "body is not valid JSON", "bad-body", stdin=deep)
    refused("a ws message nested too deep", opened, ("hass", "ws", deep), "not valid JSON", "bad-ws-message")
    refused("a listen message nested too deep", opened, ("hass", "listen", deep), "one JSON object", "bad-listen")
    # HL_ROLE is agent; the other name says admin: neither is taken
    for restricted in ("1", None):
        p.requests.clear()
        rc, out, err, log = opened.run("pve", "GET", "/x", env={**bundle(p), "LABGATE_ROLE": "admin",
                                                               "HL_RESTRICTED": restricted}, stub=p)
        check(f"HL_ROLE and LABGATE_ROLE differ (restricted: {restricted}): refused, nothing sent", rc == 3
              and out == "" and "isn't one labgate-api knows" in err and not p.requests
              and ("reason=unknown-role" in log or not restricted), (rc, out, err, log))

# --- proxmox-ve: a list of nodes, the dead first one skipped; PVEAPIToken from the two slots; data unwrapped --------
with stubhttp.Stub() as p:
    p.answer("GET", r"/api2/json/version", body={"data": {"version": "9.1", "release": "9.1"}})
    gw = gateway(f"targets:\n  pve:\n    type: proxmox-ve\n    url: [https://127.0.0.1:1, '{p.url}']\n",
                 {"PVE_TOKEN_ID": "claude@pve!t", "PVE_TOKEN_SECRET": "s-pve"})
    rc, out, err, log = gw.run("pve", "GET", "/version", env=bundle(p), stub=p)
    check("pve: answered by the second node, data unwrapped", rc == 0 and answer(out) == {"version": "9.1",
          "release": "9.1"}, (rc, out, err))
    check("pve: says the first node was unreachable", "127.0.0.1 unreachable" in err and "trying next" in err, err)
    check("pve: PVEAPIToken=<PVE_TOKEN_ID>=<PVE_TOKEN_SECRET>", auths(p) == ["PVEAPIToken=claude@pve!t=s-pve"],
          p.requests)
    check("pve: the audit line names pve", len(audit_lines(log, "pve")) == 1, log)

# --- proxmox-ve: a node that takes the call and doesn't answer in time: a read goes to the next one, a write never ----
with stubhttp.Stub() as slow, stubhttp.Stub() as second:
    def late():
        time.sleep(6)
        return b'{"data": "late"}'
    for m in ("GET", "POST", "PUT", "DELETE"):
        slow.answer(m, r"/api2/json/x", body=late)
        second.answer(m, r"/api2/json/x", body={"data": "second"})
    gw = gateway(f"targets:\n  pve:\n    type: proxmox-ve\n    writes: open\n    url: ['{slow.url}', '{second.url}']\n",
                 {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s-pve"})
    src = os.path.join(gw.dir, "lib", "labgate", "http.py")
    with open(src) as f:
        text = f.read()
    check("(the waits to shorten are there)", "\nNODE_TIMEOUT = 8 " in text and "\nTIMEOUT = 30 " in text)
    def waits(node, usual):   # this gateway's own copy
        with open(src, "w") as f:
            f.write(text.replace("\nNODE_TIMEOUT = 8 ", f"\nNODE_TIMEOUT = {node} ")
                    .replace("\nTIMEOUT = 30 ", f"\nTIMEOUT = {usual} "))
    env = bundle(slow, second)
    waits(2, 3)
    rc, out, err, log = gw.run("pve", "GET", "/x", env=env, stub=slow)
    check("pve: a GET a node is slow to answer goes to the next one", rc == 0 and answer(out) == "second"
          and "trying next" in err and (len(slow.requests), len(second.requests)) == (1, 1), (rc, out, err))
    for m in ("POST", "PUT", "DELETE"):
        slow.requests.clear(); second.requests.clear()
        rc, out, err, log = gw.run("pve", m, "/x", env=env, stub=slow)
        check(f"pve: a {m} it's slow to answer is sent once, to no other node, and the error says it may have been made",
              rc == 1 and (len(slow.requests), len(second.requests)) == (1, 0) and "may have been made" in err
              and "trying next" not in err and "Traceback" not in err and "status=error:WriteUnsure" in log,
              (rc, out, err, log, len(slow.requests), len(second.requests)))
    waits(2, 20)
    slow.requests.clear(); second.requests.clear()
    rc, out, err, log = gw.run("pve", "POST", "/x", env=env, stub=slow)
    check("pve: a write gets the usual wait for its answer, not the short one", rc == 0 and answer(out) == "late"
          and (len(slow.requests), len(second.requests)) == (1, 0), (rc, out, err))
    # The status came and the rest of the answer didn't: still not known what the device did
    def stalls():
        yield b"{"
        time.sleep(6)
    slow.answer("POST", r"/api2/json/x", status=500, body=stalls, headers={"Content-Length": "50"})
    waits(2, 3)
    second.requests.clear()
    rc, out, err, log = gw.run("pve", "POST", "/x", env=env, stub=slow)
    check("pve: a write whose error answer breaks off: the same error, no other node", rc == 1 and not second.requests
          and "may have been made" in err and "status=error:WriteUnsure" in log, (rc, out, err, log))
    # A node that takes the TCP connection and never finishes the TLS handshake: nothing was sent, so the next one may
    mute = socket.create_server(("127.0.0.1", 0))
    gw = gateway("targets:\n  pve:\n    type: proxmox-ve\n    writes: open\n    url: ["
                 f"'https://127.0.0.1:{mute.getsockname()[1]}', 'https://127.0.0.1:1', '{second.url}']\n",
                 {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s-pve"})
    src = os.path.join(gw.dir, "lib", "labgate", "http.py")
    waits(2, 20)
    second.requests.clear()
    rc, out, err, log = gw.run("pve", "POST", "/x", env=env, stub=second)
    mute.close()
    check("pve: a write goes to the next node when no connection could be opened", rc == 0 and answer(out) == "second"
          and err.count("trying next") == 2 and len(second.requests) == 1, (rc, out, err))

# --- odd paths are never reads, on any target; the call, classify and help --json's rules agree ----------------------
with stubhttp.Stub() as o:
    o.answer("GET", r".*", body={"data": []})
    o.answer("HEAD", r".*")
    sys.path.insert(0, os.path.join(os.path.dirname(TESTS), "mcp"))
    import labgate_mcp
    gw = gateway(f"targets:\n  udm: {{type: unifi-network, url: '{o.url}'}}\n  pve: {{type: proxmox-ve, url: '{o.url}'}}\n"
                 f"  hass: {{type: home-assistant, url: '{o.url}'}}\n", {"UDM_API_KEY": "k", "HASS_TOKEN": "t", "PVE_TOKEN_ID": "agent@pve!t",
                                                          "PVE_TOKEN_SECRET": "s"})
    env = bundle(o)
    doc = labgate_mcp.parse_help(json.loads(gw.run("help", "--json", env=env, stub=o)[1]))
    access = {t.name: t.access for t in doc.targets}
    cases = [(t, m, p, False) for t in ("udm", "pve", "hass") for m in ("GET", "HEAD", "get")
             for p in ("/a;x/b", "/a/b;", "/a\\b", "/a#b", "/a/../b", "/a/..", "/./a", "/a//b", "//a")]
    cases += [("hass", "GET", p, False) for p in ("/stream", "/stream?restrict=a", "/camera_proxy_stream/camera.a",
                                                 "/hassio/core/logs/follow")]
    cases += [("hass", "GET", "/camera_proxy/camera.a", True), ("hass", "GET", "/states/sensor.stream", True),
              ("udm", "GET", "/stream", True), ("pve", "GET", "/a/b?x=1;2", True),
              ("pve", "GET", "/a/..b/.c/", True), ("pve", "GET", "/a?x=//b/../c", True),
              # docs/devices.md's calls for a node's log
              ("pve", "GET", "/nodes/pve-a/journal?lastentries=100", True),
              ("pve", "GET", "/nodes/pve-a/syslog?service=pveproxy&since=2026-12-31&limit=200", True)]
    o.answer("POST", r"/proxy/network/api/s/default/stat/report/.*", body={"data": []})
    cases += [("udm", "POST", "/proxy/network/api/s/default/stat/report/" + p, read) for p, read in (
        ("daily.site", True), ("./daily.site", False), ("a/../b", False), ("a//b", False))]
    for t, m, p, read in cases:
        o.requests.clear()
        rc, out, err, log = gw.run(t, m, p, env=env, stub=o)
        v = answer(gw.run("classify", t, m, p, env=env, stub=o)[1])
        check(f"{t} {m} {p}: " + ("a read" if read else "not a read: refused on a read-only target, nothing sent"),
              (rc == 0 and len(o.requests) == 1) if read else (rc == 3 and not o.requests and "reason=not-allowed" in log),
              (rc, err, o.requests))
        check("... classify and help --json's rules say so too", (v["effect"], v["allowed"]) == (
              ("read", True) if read else ("write", False)) and labgate_mcp.is_read_call(access[t], m, p) == read, v)

# --- proxmox-backup: PBSAPIToken=<id>:<secret>, data unwrapped ------------------------------------------------------
with stubhttp.Stub() as b:
    b.answer("GET", r"/api2/json/version", body={"data": {"version": "4.0"}})
    gw = gateway(f"targets:\n  pbs: {{type: proxmox-backup, url: '{b.url}'}}\n",
                 {"PBS_TOKEN_ID": "claude@pbs!t", "PBS_TOKEN_SECRET": "s-pbs"})
    rc, out, err, log = gw.run("pbs", "GET", "/version", env=bundle(b), stub=b)
    check("pbs: GET /version unwrapped", rc == 0 and answer(out) == {"version": "4.0"}, (rc, out, err))
    check("pbs: to /api2/json/version with PBSAPIToken=<PBS_TOKEN_ID>:<PBS_TOKEN_SECRET>",
          [r["path"] for r in b.requests] == ["/api2/json/version"]
          and auths(b) == ["PBSAPIToken=claude@pbs!t:s-pbs"], b.requests)
    check("pbs: the audit line names pbs", len(audit_lines(log, "pbs")) == 1, log)

# --- proxmox-backup's task paths: a UPID's %5C is a read there and nowhere else; the call, classify and help --json's
# rules (applied as the MCP adapter applies them) agree on each case -----------------------------------------------
sys.path.insert(0, os.path.join(os.path.dirname(TESTS), "mcp"))
import labgate_mcp
UPID = "UPID:backup1:000003E8:0000A1B2:00000012:675F1A2B:backup:store1%5Cx3avm-120:agent@pbs!t:"
TASKS = "/nodes/localhost/tasks/"
TASK = TASKS + UPID
READS = [("GET", TASK), ("GET", TASK + "/log"), ("HEAD", TASK + "/status"), ("get", TASK + "/log?start=0&limit=50"),
         ("GET", TASK.replace("%5C", "%5c") + "/log"), ("GET", TASKS + "UPID:x/log"), ("GET", "/version")]
WRITES = [(m, TASK) for m in ("DELETE", "POST", "PUT", "PATCH")] + [("POST", TASK + "/log")] + [("GET", p) for p in (
    TASK.replace("%5C", "%2e%2e") + "/log", TASK.replace("%5C", "%2f") + "/log", TASK.replace("%5C", "%255C") + "/log",
    TASK.replace("%5Cx3a", "%5C%2e") + "/log", TASK.replace("%5Cx3a", "%5C..%5C") + "/log", TASK + "/log/%2e%2e",
    TASK + "/%2e%2e/log", TASK + "%2flog", TASK + "/other", TASK + "/log/", TASKS + "%2e%2e/log", TASKS + "%5Cx3a/log",
    "/nodes/local%68ost/tasks/" + UPID, "/nodes/../tasks/" + UPID, "/x" + TASK, "/admin/%5Cx3a", "/%77ebhook/x",
    TASK + "%0a", "/version%5Cx3a")]
with stubhttp.Stub() as b:
    b.answer("GET", r"/api2/json/.*", body={"data": [{"n": 1, "t": "started"}]})
    b.answer("HEAD", r"/api2/json/.*")
    keys = {"PBS_TOKEN_ID": "agent@pbs!t", "PBS_TOKEN_SECRET": "s-pbs"}
    head = f"targets:\n  pbs:\n    type: proxmox-backup\n    url: '{b.url}'\n"
    ro = gateway(head, keys)
    env = bundle(b)
    rc, out, err, _ = ro.run("help", "--json", env=env, stub=b)
    access = labgate_mcp.parse_help(json.loads(out)).targets[0].access
    for want, calls in (("read", READS), ("write", WRITES)):
        for m, path in calls:
            b.requests.clear()
            rc, out, err, _ = ro.run("pbs", m, path, env=env, stub=b)
            went = [(r["method"], r["path"]) for r in b.requests]
            check(f"pbs {m} {path}: a {want}: " + ("sent as it was given" if want == "read" else
                  "refused on a read-only target, nothing sent"),
                  went == [(m.upper(), "/api2/json" + path)] if want == "read" else rc == 3 and not went,
                  (rc, err, went))
            rc, out, err, _ = ro.run("classify", "pbs", m, path, env=env, stub=b)
            got = answer(out)
            check("... classify and help --json's rules say so too", rc == 0 and got["effect"] == want
                  and got["allowed"] == (want == "read")
                  and labgate_mcp.is_read_call(access, m, path) == (want == "read"), (rc, got, err))
    # With a rule that matches a task: its % is still refused, by the gateway and by the published rule
    ruled = gateway(head + "    writes: {rules: ['DELETE /nodes/{node}/tasks/{upid}']}\n", keys)
    rc, out, err, _ = ruled.run("help", "--json", env=env, stub=b)
    doc = json.loads(out)
    access = labgate_mcp.parse_help(json.loads(out)).targets[0].access
    for path, allowed in ((TASKS + "UPID:x:1:", True), (TASK, False), (TASKS + "a%2Fb", False)):
        rc, out, err, _ = ruled.run("classify", "pbs", "DELETE", path, env=env, stub=b)
        got = answer(out)
        check(f"pbs with a rule: DELETE {path}: a write, {'allowed' if allowed else 'refused'}, in classify and help",
              rc == 0 and (got["effect"], got["allowed"]) == ("write", allowed)
              and any(labgate_mcp.rule_matches(r, access, "DELETE", path) for r in access.allow) == allowed,
              (rc, got, err))
    check("help --json: exit 5 is listed, still version 1", "--jq failed" in doc["invocation"]["exit"].get("5", "")
          and doc["version"] == 1, doc["invocation"])
    ve = gateway(f"targets:\n  pve: {{type: proxmox-ve, url: '{b.url}'}}\n", {})
    rc, out, err, _ = ve.run("help", "--json", env=env, stub=b)
    check("a target without encoded reads keeps no-percent on every path", rc == 0
          and "no-percent" in json.loads(out)["targets"][0]["access"]["path_guards"]
          and json.loads(ve.run("classify", "pve", "GET", TASK + "/log", env=env, stub=b)[1])["effect"] == "write", out)

# --- help and classify's wording with a notifier: true whichever channel a write is posted to (nothing is posted here:
# neither command posts for the caller role) -------------------------------------------------------------------------
hook = os.path.join(T, "no-webhook")   # never read
gw = gateway(f"notify: {{slack: {{webhook_file: {hook}}}}}\ntargets:\n  pve: {{type: proxmox-ve, "
             "url: 'https://127.0.0.1:1', writes: open}\n", {})
rc, out, err, _ = gw.run("classify", "pve", "POST", "/x")
check("classify: an allowed write is posted first, no channel named", rc == 0
      and "a write the gateway allows, posted first;" in answer(out)["why"], (rc, out, err))
rc, out, err, _ = gw.run("help")
check("help: says a plugin may post a read", rc == 0 and "writes are posted first, reads are in the journal only "
      "unless a plugin posts one" in out.splitlines()[0], (rc, out[:300], err))

# --- two targets of one type: hass and hass-garage, each its own URL, key slot and audit lines ---------------------
with stubhttp.Stub() as h1, stubhttp.Stub() as h2, stubhttp.Stub() as h3:
    for s in (h1, h2, h3):
        s.answer("GET", r"/api/(states)?", body={"stub": s.url})
    text = (f"targets:\n  hass: {{type: home-assistant, url: '{h1.url}'}}\n"
            f"  hass-garage: {{type: home-assistant, url: '{h2.url}'}}\n")
    gw = gateway(text, {"HASS_TOKEN": "tok-house", "HASS_GARAGE_TOKEN": "tok-garage"})
    env = bundle(h1, h2, h3)
    rc1, out1, _, log1 = gw.run("hass", "GET", "/states", env=env, stub=h1)
    rc2, out2, _, log2 = gw.run("hass-garage", "GET", "/states", env=env, stub=h2)
    check("two of a type: each call answered by its own stub",
          (rc1, answer(out1), rc2, answer(out2)) == (0, {"stub": h1.url}, 0, {"stub": h2.url}), (out1, out2))
    check("two of a type: hass sent only HASS_TOKEN", auths(h1) == ["Bearer tok-house"], h1.requests)
    check("two of a type: hass-garage sent only HASS_GARAGE_TOKEN", auths(h2) == ["Bearer tok-garage"], h2.requests)
    check("two of a type: each audit line names its own target",
          len(audit_lines(log1, "hass")) == 1 and not audit_lines(log1, "hass-garage")
          and len(audit_lines(log2, "hass-garage")) == 1 and not audit_lines(log2, "hass"), (log1, log2))
    rc, out, err, _ = gw.run("check", env=env, stub=h1)
    names = [l.split()[0] for l in out.splitlines() if l.split() and l.split()[0] in ("hass", "hass-garage")]
    check("two of a type: check probes both, in file order", names == ["hass", "hass-garage"]
          and all(l.split()[1] == "ok" for l in out.splitlines() if l.split()[:1] in (["hass"], ["hass-garage"])),
          (rc, out, err))
    states = {l.split()[0]: l.index(" ok") for l in out.splitlines() if l.endswith(" ok")}
    check("two of a type: check's answers line up after the longest name",
          states == {"hass": 11, "hass-garage": 11}, out)
    for s in (h1, h2, h3):
        s.requests.clear()
    gw = gateway(text, {"HASS_TOKEN": "tok-house", "HASS_GARAGE_TOKEN": "tok-garage", "HASS_GARAGE_URL": h3.url,
                        "HASS_URL": h3.url})
    rc, out, err, _ = gw.run("hass-garage", "GET", "/states", env=env, stub=h2)
    check("two of a type: HASS_GARAGE_URL in secrets.env is ignored: labgate.yaml's url answers",
          rc == 0 and answer(out) == {"stub": h2.url} and auths(h2) == ["Bearer tok-garage"]
          and not h1.requests and not h3.requests, (rc, out, err))

# --- two unifi-network consoles: udm-shed backups on its own stub, with UDM_SHED_API_KEY and its own site -----------
with stubhttp.Stub() as u1, stubhttp.Stub() as u2:
    for s, site in ((u1, "default"), (u2, "shed")):
        s.answer("POST", rf"/proxy/network/api/s/{site}/cmd/backup", body={"data": [
            {"filename": f"{site}.unf", "datetime": "2026-11-20T03:00:00Z", "size": 7, "version": "10.1"}]})
        s.answer("GET", rf"/proxy/network/api/s/{site}/stat/sysinfo", body={"data": [{"version": "10.1"}]})
    text = (f"targets:\n  udm: {{type: unifi-network, url: '{u1.url}'}}\n"
            f"  udm-shed: {{type: unifi-network, url: '{u2.url}', site: shed}}\n")
    gw = gateway(text, {"UDM_API_KEY": "k-house", "UDM_SHED_API_KEY": "k-shed"})
    rc, out, err, log = gw.run("udm-shed", "backups", env=bundle(u1, u2), stub=u2)
    rows = answer(out)
    check("udm-shed backups: its own console's list", rc == 0 and isinstance(rows, list)
          and [r.get("name") for r in rows if r.get("kind") == "auto"] == ["shed.unf"], (rc, out, err))
    check("udm-shed backups: its own site, with UDM_SHED_API_KEY",
          ("POST", "/proxy/network/api/s/shed/cmd/backup") in [(r["method"], r["path"]) for r in u2.requests]
          and {r["headers"].get("x-api-key") for r in u2.requests} == {"k-shed"}, u2.requests)
    check("udm-shed backups: nothing sent to udm's console", not u1.requests, u1.requests)
    check("udm-shed backups: audited as udm-shed, its site's path", any(
          "path=/proxy/network/api/s/shed/cmd/backup" in l for l in audit_lines(log, "udm-shed"))
          and not audit_lines(log, "udm"), log)

# --- a redirect is an error, wherever it points: only what was asked for is ever called ------------------------------
with stubhttp.Stub() as a, stubhttp.Stub() as b:
    b.answer("GET", r"/there", body={"stub": "b"})
    to = {"away": b.url + "/there?sig=s3cret", "near": a.url + "/x/here?sig=s3cret", "path": "/x/here?sig=s3cret",
          "plain": "http://127.0.0.1:9/x?sig=s3cret", "nowhere": None}
    for where, url in to.items():
        for m in ("GET", "HEAD", "POST"):
            a.answer(m, rf"/(api|x)/{where}", status=307, headers={"Location": url} if url else {})
    a.answer("GET", r"/(api|x)/here", body={"stub": "a"})
    gw = gateway(f"targets:\n  hass: {{type: home-assistant, url: '{a.url}', writes: open}}\n"
                 f"  udm: {{type: unifi-network, url: '{a.url}'}}\n",
                 {"HASS_TOKEN": "tok-hass", "UDM_API_KEY": "key-udm"})
    calls = [("hass", "GET", "/" + w) for w in to] + [("udm", "GET", "/x/away"), ("hass", "HEAD", "/away"),
                                                      ("hass", "POST", "/near")]
    for name, m, path in calls:
        a.requests.clear(); b.requests.clear()
        rc, out, err, log = gw.run(name, m, path, env=bundle(a, b), stub=a)
        check(f"redirect, {name} {m} {path}: an error, nothing else is called", rc == 1 and not out and not b.requests
              and len(a.requests) == 1 and "Redirected: HTTP 307" in err and "in labgate.yaml (url:" in err
              and "status=error:Redirected" in log,
              (rc, out, err, log, a.requests, b.requests))
        check("... which says where to, without the query string", "s3cret" not in err + log
              and (path.endswith("nowhere") or "/there" in err or "/x" in err), err)
    rc, out, err, log = gw.run("hass", "GET", "/away", "--binary", env=bundle(a, b), stub=a)
    check("redirect: --binary too", rc != 0 and not out and not b.requests, (rc, out, err))

# --- what's logged is what's sent: no # and no path too long to log whole, for any role; and a body is read only for a
# call that could go, up to a limit ----------------------------------------------------------------------------------
with stubhttp.Stub() as o:
    o.answer("GET", r".*", body={})
    o.answer("POST", r".*", body={})
    pre = "targets:\n  pve: {type: proxmox-ve, url: '" + o.url + "'"
    keys = {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s"}
    ro, op = gateway(pre + "}\n", keys), gateway(pre + ", writes: open}\n", keys)
    full = "/" + "a" * 999
    for gw, role in ((ro, "agent"), (op, "agent"), (ro, "admin")):
        for m, p, why in (("GET", "/a#b", "no # in a path"), ("POST", "/a?x=1#b", "no # in a path"),
                          ("GET", full + "b", "over 1000"), ("POST", full + "b?x=1", "over 1000")):
            o.requests.clear()
            rc, out, err, log = gw.run("pve", m, p, stub=o, role=role)
            v = answer(gw.run("classify", "pve", m, p, stub=o, role=role)[1])
            check(f"{role}, {'open' if gw is op else 'read-only'}: {m} {p[:12]} ({why}): refused, in classify too",
                  rc == 3 and not o.requests and why in err and "reason=not-allowed" in log
                  and v["allowed"] is False and why in v["why"], (rc, err, log, v))
    o.requests.clear()
    rc, out, err, log = op.run("pve", "POST", full, stub=o)
    check("a path of 1000 characters goes, and is logged whole", rc == 0 and len(o.requests) == 1
          and log.count(f"path={full} ") == 2, (rc, err, log))
    o.requests.clear()
    rc, out, err, log = op.run("pve", "POST", "/x", "@-", stub=o, stdin='{"a": "' + "x" * (16 * 1024 * 1024) + '"}')
    check("a body over the limit: bad-body, nothing sent", rc == 2 and not o.requests and "reason=bad-body" in log
          and "over 16 MiB" in err, (rc, err, log))
    rc, out, err, log = op.run("pve", "POST", "/x", "@-", stub=o, stdin='{"a": 1}')
    check("... a small one goes", rc == 0 and json.loads(o.requests[-1]["body"]) == {"a": 1}, (rc, err))
    rc, out, err, log = ro.run("pve", "POST", "/x", "@-", stub=o, stdin="not json")
    check("a write no body could make right is refused before its body is read", rc == 3
          and "reason=not-allowed" in log and "read-only" in err, (rc, err, log))

# --- the client hangs up (SIGHUP) or presses Ctrl-C (SIGINT) while the device is answering ----------------------------
with stubhttp.Stub() as p:
    p.answer("POST", r"/api2/json/slow", body={"data": "done"})
    gw = gateway(f"targets:\n  pve: {{type: proxmox-ve, url: '{p.url}', writes: open}}\n",
                 {"PVE_TOKEN_ID": "claude@pve!t", "PVE_TOKEN_SECRET": "s"})
    route, arrived, go = p._route, threading.Event(), threading.Event()
    def slow(method, path):   # the request has come, and its answer waits for go
        arrived.set(); go.wait(30)
        return route(method, path)
    p._route = slow
    def default_signals():   # whatever this test's own parent ignores, the run starts with the usual ones
        for s in (signal.SIGHUP, signal.SIGINT):
            signal.signal(s, signal.SIG_DFL)
    for sig in (signal.SIGHUP, signal.SIGINT):
        arrived.clear(); go.clear()
        if os.path.exists(gw.audit_file):
            os.unlink(gw.audit_file)
        run = subprocess.Popen([sys.executable, "-I", os.path.join(gw.dir, "labgate-api"), "pve", "POST", "/slow"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               preexec_fn=default_signals, env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": gw.home, "HL_RESTRICTED": "1", "HL_ROLE": "agent",
            "HL_AUDIT_FILE": gw.audit_file, "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22", "LANG": "C.UTF-8",
            "SSL_CERT_FILE": p.ca_file})
        came = arrived.wait(30)
        run.send_signal(sig)
        try:   # still waiting for the device, not ended by the signal
            run.wait(1)
            ended = True
        except subprocess.TimeoutExpired:
            ended = False
        go.set()
        out, err = run.communicate(timeout=60)
        log = open(gw.audit_file).read()
        check(f"{sig.name} during a request: the run goes on, and its audit line has the device's answer",
              came and not ended and run.returncode == 0 and out.strip() == "done"
              and [l for l in audit_lines(log, "pve") if "status=200" in l] == log.splitlines()[-1:],
              (came, ended, run.returncode, out, err, log))
    p._route = route

    # an @file body, on the gateway itself (through labgate-ssh every one is refused, whether it's there or not)
    p.requests.clear()
    here = {"HL_RESTRICTED": None, "HL_ROLE": None}
    good, latin = os.path.join(T, "body.json"), os.path.join(T, "latin.json")
    with open(good, "w") as f:
        f.write('{"a": 1}')
    with open(latin, "wb") as f:
        f.write(b'{"a": "\xe9"}')
    rc, out, err, _ = gw.run("pve", "POST", "/slow", "@" + good, env=here, stub=p)
    check("@file: its JSON is the body", rc == 0 and [json.loads(r["body"]) for r in p.requests] == [{"a": 1}],
          (rc, out, err, p.requests))
    p.requests.clear()
    for body, want in (("@" + os.path.join(T, "missing.json"), "missing.json can't be read (FileNotFoundError"),
                       ("@" + T, "can't be read (IsADirectoryError"), ("@" + latin, "body is not valid JSON")):
        rc, out, err, log = gw.run("pve", "POST", "/slow", body, env=here, stub=p)
        check(f"@file: {want}: exit 2, a plain line, nothing sent", rc == 2 and want in err and "Traceback" not in err
              and out == "" and not p.requests, (rc, out, err, log))
    for body in ("@" + good, "@" + os.path.join(T, "missing.json")):
        rc, out, err, log = gw.run("pve", "POST", "/slow", body, stub=p)
        check("@file through labgate-ssh: refused, not saying whether it's there", rc == 3 and "reason=file-body" in log
              and "can't be read" not in err and not p.requests, (rc, out, err, log))

# --- a target under its public name, no type: line: its key slot from that name -------------------------------------
with stubhttp.Stub() as h:
    h.answer("GET", r"/api/states", body=[])
    gw = gateway(f"targets:\n  home-assistant:\n    url: '{h.url}'\n", {"HOME_ASSISTANT_TOKEN": "tok-public"})
    rc, out, err, log = gw.run("home-assistant", "GET", "/states", env=bundle(h), stub=h)
    check("public name: home-assistant with HOME_ASSISTANT_TOKEN", rc == 0 and auths(h) == ["Bearer tok-public"]
          and len(audit_lines(log, "home-assistant")) == 1, (rc, out, err, h.requests))

# --- unifi-access under another name: its token slot from the name (only ours needs the keys: line) ----------------
with stubhttp.Stub() as a:
    a.answer("GET", r"/api/v1/developer/doors", body={"data": []})
    # pinned to the stub's own certificate (cert_sha256); the pin's own cases are test-labgate-targets-unifi.sh's
    text = f"targets:\n  door: {{type: unifi-access, url: '{a.url}', cert_sha256: {a.cert_sha256}}}\n"
    gw = gateway(text, {"DOOR_TOKEN": "tok-door"})
    rc, out, err, _ = gw.run("door", "GET", "/doors", env=bundle(a), stub=a)
    check("access as door: Bearer DOOR_TOKEN, its slot from the name", rc == 0
          and auths(a) == ["Bearer tok-door"], (rc, out, err, a.requests))
    a.requests.clear()
    rc, out, err, _ = gateway(text, {}).run("door", "GET", "/doors", env=bundle(a), stub=a)
    check("access as door: without DOOR_TOKEN it isn't enabled, nothing sent", rc != 0 and not a.requests
          and "door isn't set up on this gateway: no DOOR_TOKEN in secrets.env" in err,
          (rc, out, err))
    # switched off as well (HL_TARGETS leaves it out): the token isn't what's missing, so no setkey hint
    both = text + "  hass: {type: home-assistant, url: 'https://127.0.0.1:1'}\n"
    rc, out, err, _ = gateway(both, {"HL_TARGETS": "hass"}).run("door", "GET", "/doors", env=bundle(a), stub=a)
    check("access as door: switched off and no token: says not enabled, no setkey hint", rc == 3 and not a.requests
          and "door isn't enabled on this gateway" in err and "setkey" not in err, (rc, out, err))
    rc, out, err, _ = gateway(both, {"HL_TARGETS": "hass door"}).run("door", "GET", "/doors", env=bundle(a), stub=a)
    check("access as door: named in HL_TARGETS, no token: the setkey hint", rc == 3 and not a.requests
          and "setkey DOOR_TOKEN" in err, (rc, out, err))

# --- a target named after one of hl's own words: every call refused (bad-config) -----------------------------------
gw = gateway("targets:\n  check: {type: home-assistant, url: 'https://127.0.0.1:1'}\n", {})
rc, out, err, log = gw.run("check")
check("a target named check: refused, naming the file and line", rc == 3
      and "targets.check: check is one of labgate-api's own words" in err and "labgate.yaml:2:" in err, err)
check("a target named check: the refusal audited as bad-config", "reason=bad-config" in log, log)

# --- device URLs: labgate.yaml's only, https -------------------------------------
# A plain listener stands where a device would be: it must never see a connection, so nothing (no credential) is
# sent there. labgate.yaml's http:// is refused at load (config.URL: bad-config, exit 3). secrets.env's <NAME>_URL is
# ignored, never read, for all seven types: http://, an empty value, a list, or an https URL to another host (a second
# stub, which must see nothing), the call and check still go to labgate.yaml's url. device_url's own https check
# (past config.URL) is test-labgate-config.sh's.
import socket
TYPES = (("udm", "unifi-network", {"UDM_API_KEY": "k"}), ("unvr", "unifi-protect", {"UNVR_API_KEY": "k"}),
         ("access", "unifi-access", {"ACCESS_TOKEN": "k"}), ("hass", "home-assistant", {"HASS_TOKEN": "k"}),
         ("pve", "proxmox-ve", {"PVE_TOKEN_ID": "i@pve!t", "PVE_TOKEN_SECRET": "s"}),
         ("pbs", "proxmox-backup", {"PBS_TOKEN_ID": "i@pbs!t", "PBS_TOKEN_SECRET": "s"}),
         ("frigate", "frigate", {"FRIGATE_USERNAME": "u", "FRIGATE_PASSWORD": "p"}))
with socket.socket() as lst, stubhttp.Stub() as ok, stubhttp.Stub() as other:
    lst.bind(("127.0.0.1", 0)); lst.listen(8); lst.setblocking(False)
    plain = f"http://127.0.0.1:{lst.getsockname()[1]}"
    def untouched():
        try:
            lst.accept()[0].close()
            return False
        except BlockingIOError:
            return True
    for name, kind, keys in TYPES:
        p = name.upper()
        gw = gateway(f"targets:\n  {name}: {{type: {kind}, url: '{plain}'}}\n", keys)
        rc, out, err, log = gw.run(name, "GET", "/events/x")   # a path on frigate's list of reads
        check(f" {kind}: http:// in labgate.yaml refused at load (bad-config), nothing sent", rc == 3
              and "reason=bad-config" in log and "https://" in err and untouched(), (rc, err, log))
        for label, url in (("http://", plain), ("an empty value", ""), ("a list", f"{other.url} {plain}"),
                           ("https:// to another host", other.url)):
            gw = gateway(f"targets:\n  {name}: {{type: {kind}, url: '{ok.url}'}}\n", {**keys, f"{p}_URL": url})
            for call in ((name, "GET", "/events/x"), ("check",)):
                rc, out, err, log = gw.run(*call, env=bundle(ok), stub=ok)
                check(f" {kind}: {label} in secrets.env's {p}_URL ignored ({call[0]}): labgate.yaml's url called",
                      # access: no cert_sha256 here, so no request, but the error names its host
                      (ok.requests or name == "access" and ok.url.removeprefix("https://") in out + err)
                      and not other.requests and untouched() and f"{p}_URL" not in out + err
                      and "secrets.env WARNING" not in out, (rc, out, err, other.requests))
                ok.requests.clear(); other.requests.clear()

# --- check with labgate.yaml's URLs only, then with some in secrets.env -------
with stubhttp.Stub() as h:
    h.answer("GET", r"/api/", body={"message": "API running."})
    host_port = h.url.removeprefix("https://")
    gw = gateway(f"targets:\n  hass: {{type: home-assistant, url: '{h.url}'}}\n", {"HASS_TOKEN": "k"})
    rc, out, err, _ = gw.run("check", env=bundle(h), stub=h)
    check(" check, no URL in secrets.env: hass probed, its cert line from labgate.yaml, no secrets.env line",
          rc == 0 and any(l.split()[:2] == ["hass", "ok"] for l in out.splitlines())
          and any(l.startswith(f"cert  {host_port}: ") for l in out.splitlines()) and "secrets.env" not in out,
          (rc, out, err))
    gw = gateway(f"targets:\n  hass: {{type: home-assistant, url: '{h.url}'}}\n",
                 {"HASS_TOKEN": "k", "HASS_URL": "https://127.0.0.1:1", "OLD_URL": "https://x.example"})
    rc, out, err, _ = gw.run("check", env=bundle(h), stub=h)
    check(" check, URLs in secrets.env: ignored, no line for them; hass and its cert from labgate.yaml",
          rc == 0 and "secrets.env" not in out and "127.0.0.1:1" not in out and "x.example" not in out
          and any(l.split()[:2] == ["hass", "ok"] for l in out.splitlines())
          and any(l.startswith(f"cert  {host_port}: ") for l in out.splitlines()), (rc, out, err))

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
