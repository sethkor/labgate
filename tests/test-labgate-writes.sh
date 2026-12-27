#!/usr/bin/env bash
# labgate's device write allowlists (docs/design.md "writes:"): labgate.yaml's per-target writes: end to
# end through hl installed on its own (tests/stubhttp.py's Gateway) against one stub HTTPS device standing in for pve,
# hass and udm. Absent refuses every write (REST, hass ws, udm backup) before anything is sent and allows every read;
# open allows any write; one-line and full-form rules ({name} one segment, match, body, values, roles); .., ., //, %
# and \ refused first; query: and a webhook segment only where a rule names them, and help --json's words for them; an unknown preset or role, roles: [admin] and ws: on a type without WebSocket refuse
# every call; a hass ws rule; check's writes line; a shipped preset; a refusal before its target's credentials are
# read; a caller's write budget; every writes: example in the docs (UniFi Access end to end is in
# test-labgate-targets-unifi.sh). Parsing details on labgate.writes directly. No network beyond
# 127.0.0.1. Needs python3-yaml and openssl. Run: tests/test-labgate-writes.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 600 python3 -I - "$PWD/tests" "$PWD/lib" "$T" <<'PY'
import glob, json, os, re, sys, textwrap
sys.dont_write_bytecode = True
TESTS, LIB, T = sys.argv[1:4]
sys.path.insert(0, TESTS)
sys.path.insert(0, LIB)
import stubhttp
from labgate import config, uploads, writes
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:400]}"))
    fails += 0 if cond else 1

def audit_has(audit, *fields):
    """An audit line with every field (key=value)."""
    return any(all(f in line.split() for f in fields) for line in audit.splitlines())

SECRETS = {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s-pve", "HASS_TOKEN": "tok-hass",
           "UDM_API_KEY": "udm-key"}
n = 0
def gateway(targets, notify="notify: none\n", plugins=False, secrets=SECRETS, more=""):
    """A fresh install with labgate.yaml's targets: section (text, indented two spaces) and every device key; plugins:
    the tests' demo plugin in lib/plugins/ (a rule may name a plugin's role: scoped, from demo.py). more: further
    gateway: settings (", max_writes_per_window: 2")."""
    global n
    n += 1
    return stubhttp.Gateway(os.path.join(T, f"gw{n}"), f"gateway: {{name: gw{more}}}\n{notify}targets:\n{targets}",
                            secrets, plugins=plugins)

def refused(gw, target, *args, want="", role="agent"):
    """hl refuses the call: exit 3, nothing reaches the stub, a not-allowed refusal against target naming
    labgate.yaml's targets.<target>.writes, and want in the message."""
    k, w = len(stub.requests), len(stub.ws_messages)
    rc, out, err, audit = gw.run(target, *args, stub=stub, role=role)
    return (rc == 3 and len(stub.requests) == k and len(stub.ws_messages) == w
            and audit_has(audit, "event=refused", "reason=not-allowed", f"target={target}")
            and f"targets.{target}.writes" in err and want in err), (rc, err, audit, stub.requests[k:])

def sent(gw, target, *args, role="agent"):
    """hl sends the call: rc 0 and one more request (or WebSocket message) at the stub."""
    k, w = len(stub.requests), len(stub.ws_messages)
    rc, out, err, audit = gw.run(target, *args, stub=stub, role=role)
    return (rc == 0 and (len(stub.requests) > k or len(stub.ws_messages) > w)), (rc, out, err, audit)

def bad_config(gw, want):
    """Every call refused at load (a read too), reason=bad-config, naming labgate.yaml, its line and want."""
    k = len(stub.requests)
    rc, out, err, audit = gw.run("pve", "GET", "/version", stub=stub)
    return (rc == 3 and len(stub.requests) == k and audit_has(audit, "event=refused", "reason=bad-config")
            and gw.config + ":" in err and want in err), (rc, err, audit)

stub = stubhttp.Stub().start()
ok = {"data": None}
stub.answer("GET", r"/api2/json/version", body={"data": {"version": "9.1"}})
stub.answer("HEAD", r"/api2/json/version")
for m in ("POST", "PUT", "DELETE"):
    stub.answer(m, r"/api2/json/.*", body=ok)
stub.answer("POST", r"/api/template", body="ok".encode())
stub.answer("POST", r"/api/services/.*", body=[])
stub.answer("POST", r"/api/webhook/.*", body={})
stub.answer("POST", r"/proxy/network/api/s/default/stat/report/.*", body={"data": []})
stub.answer("POST", r"/proxy/network/api/s/default/stat/ips/event", body={"data": []})
stub.answer("POST", r"/proxy/network/v2/api/site/default/system-log/all", body={"data": []})
stub.answer("POST", r"/proxy/network/api/s/default/cmd/backup", body={"data": []})
stub.answer("GET", r"/proxy/network/api/s/default/stat/sysinfo", body={"data": [{"version": "9.1.1"}]})
stub.ws(lambda m: {"id": m.get("id"), "type": "result", "success": True, "result": []})
URL = stub.url

# --- absent: read-only ---------------------------------------------------------------------------------------------
ro = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}']}}\n  hass: {{type: home-assistant, url: '{URL}'}}\n"
             f"  udm: {{type: unifi-network, url: '{URL}'}}\n")
for args in (("POST", "/nodes/pve-1/qemu/101/status/start"), ("PUT", "/nodes/pve-1/qemu/101/config", '{"a":1}'),
             ("DELETE", "/nodes/pve-1/qemu/101")):
    check(f"absent: pve {args[0]} refused, nothing sent", *refused(ro, "pve", *args, want="read-only"))
check("absent: hass POST other than /template refused", *refused(ro, "hass", "POST", "/services/light/turn_on"))
check("absent: hass ws call_service refused, no WebSocket message",
      *refused(ro, "hass", "ws", '{"type":"call_service","domain":"light","service":"turn_on"}'))
check("absent: udm backup refused, cmd/backup not sent", *refused(ro, "udm", "backup"))
check("absent: GET is a read", *sent(ro, "pve", "GET", "/version"))
check("absent: HEAD is a read", *sent(ro, "pve", "HEAD", "/version"))
check("absent: hass POST /template is a read", *sent(ro, "hass", "POST", "/template", '{"template":"{{ 1 }}"}'))
for p, body in (("api/s/default/stat/report/daily.site", '{"attrs":["time"]}'), ("api/s/default/stat/ips/event", "{}"),
                ("v2/api/site/default/system-log/all", "{}")):
    check(f"absent: a udm read POST ({p}) is a read", *sent(ro, "udm", "POST", f"/proxy/network/{p}", body))
for p in ("api/s/default/stat/report", "api/s/default/stat/reports/daily.site", "api/s/default/stat/ips/event/x",
          "api/s/default/stat/ips/events", "api/s/default/x/stat/ips/event", "v2/api/site/default/system-log/all/x",
          "v2/api/site/default/system-log/setting", "v2/api/site/default/x/system-log/all"):
    check(f"absent: a udm POST near one ({p}) isn't", *refused(ro, "udm", "POST", f"/proxy/network/{p}", "{}",
                                                              want="read-only"))
check("absent: hass ws get_states is a read", *sent(ro, "hass", "ws", '{"type":"get_states"}'))
for svc in ("weather/get_forecasts", "calendar/get_events", "todo/get_items"):
    check(f"absent: hass {svc}, which only returns data, is a read",
          *sent(ro, "hass", "POST", f"/services/{svc}?return_response", '{"entity_id":"x.y"}'))
for svc in ("weather/get_forecasts/x", "todo/get_items_x", "todo/add_item", "xweather/get_forecasts", "todo/../lock/unlock"):
    check(f"absent: hass {svc} isn't", *refused(ro, "hass", "POST", f"/services/{svc}?return_response"))
check("absent: hass check_config can install packages: a write",
      *refused(ro, "hass", "POST", "/config/core/check_config", want="read-only"))
for typ in ("extract_from_target", "get_triggers_for_target", "config/entity_registry/list_for_display",
            "homeassistant/expose_entity/list", "persistent_notification/get"):
    check(f"absent: hass ws {typ} is a read", *sent(ro, "hass", "ws", json.dumps({"type": typ})))
for typ in ("validate_config", "persistent_notification/dismiss", "homeassistant/expose_entity", "config/entity_registry/update"):
    check(f"absent: hass ws {typ} is a write", *refused(ro, "hass", "ws", json.dumps({"type": typ})))
check("absent: hass ws, creating a notification is a write", *refused(ro, "hass", "ws", json.dumps(
      {"type": "call_service", "domain": "persistent_notification", "service": "create", "service_data": {"message": "x"}})))
check("absent: udm backups is a read", *sent(ro, "udm", "backups"))
check("absent: role admin isn't limited", *sent(ro, "pve", "POST", "/nodes/pve-1/qemu/101/status/start", role="admin"))
rc, out, err, audit = ro.run("check", stub=stub)
check("absent: check has no writes line", rc == 0 and not any(l.startswith("writes ") for l in out.splitlines()), out)

# --- open: any write -----------------------------------------------------------------------------------------------
op = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}'], writes: open}}\n"
             f"  hass: {{type: home-assistant, url: '{URL}', writes: open}}\n")
ok_, got = sent(op, "pve", "DELETE", "/nodes/pve-1/qemu/101")
check("open: any write goes", ok_, got)
check("open: with notify: none its start line says reason=unnotified",
      audit_has(got[3], "event=call", "status=start", "reason=unnotified", "target=pve"), got[3])
check("open: a path with % goes as before (no rule checks)", *sent(op, "pve", "POST", "/nodes/pve%31/qemu/101/x"))
check("open: hass ws call_service goes", *sent(op, "hass", "ws", '{"type":"call_service","domain":"lock"}'))
rc, out, err, audit = op.run("check", stub=stub)
check("open, notify: none: check warns, after the notify: none line, naming the open targets",
      rc == 0 and out.splitlines()[0].startswith("notify: none") and out.splitlines()[1:2] == [
    "writes WARNING: open on pve hass and notify: none: any write goes, file uploads included, and nobody is told (the "
    "audit log only)"], out)
sl = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}'], writes: open}}\n"
             f"  hass: {{type: home-assistant, url: '{URL}'}}\n",
             notify=f"notify:\n  slack: {{webhook_file: {T}/no-webhook}}\n")
rc, out, err, audit = sl.run("check", stub=stub)
check("open, a notifier: check flags it first", rc == 0 and out.splitlines()[:1] == [
    "writes open: pve: any write goes, file uploads included, posted first"], out)

# --- rules: one line and the full form -------------------------------------------------------------------------------
rules = gateway(f"""  pve:
    type: proxmox-ve
    url: ['{URL}']
    writes:
      rules:
        - POST /nodes/{{node}}/qemu/{{vmid}}/status/start
        - method: POST
          path: /nodes/{{node}}/qemu/{{vmid}}/snapshot
          match: {{vmid: '1[0-9]{{2}}'}}
          body: [snapname, vmstate, description]
          values: {{snapname: 'auto-[0-9]+', vmstate: 'true|1'}}
          note: the nightly snapshots
        - method: DELETE
          path: /nodes/{{node}}/qemu/{{vmid}}/snapshot/{{snap}}
          roles: [agent, scoped]
        - {{method: PUT, path: '/nodes/{{node}}/qemu/{{vmid}}/config', body: [description]}}
        - {{method: POST, path: '/nodes/{{node}}/qemu/{{vmid}}/status/reboot', roles: [scoped]}}
  hass:
    type: home-assistant
    url: '{URL}'
    writes:
      rules: [POST /services/light/turn_on]
      ws:
        - {{type: call_service, values: {{domain: light}}}}
        - {{type: config/area_registry/update, roles: [scoped]}}
""", plugins=True)
S = "/nodes/pve-1/qemu/101/snapshot"
check("one-line rule: allowed", *sent(rules, "pve", "POST", "/nodes/pve-1/qemu/101/status/start"))
k = len(stub.requests)
rc, out, err, _ = rules.run("pve", "POST", "/nodes/pve-1/qemu/101/status/start", stub=stub,
                            env={"HL_RESTRICTED": "", "HL_ROLE": ""})
check("a run outside labgate-ssh (no HL_RESTRICTED, no HL_ROLE) is the caller role: the rule allows it",
      rc == 0 and len(stub.requests) == k + 1, (rc, err))
k = len(stub.requests)
rc, out, err, _ = rules.run("pve", "POST", "/nodes/pve-1/qemu/101/status/stop", stub=stub,
                            env={"HL_RESTRICTED": "", "HL_ROLE": "admin"})
check("HL_ROLE=admin outside labgate-ssh isn't admin: a write no rule allows is refused",
      rc == 3 and len(stub.requests) == k and "targets.pve.writes" in err, (rc, err))
check("one-line rule: no body allowed", *refused(rules, "pve", "POST", "/nodes/pve-1/qemu/101/status/start", "{}",
                                                 want="the rule allows no body"))
check("one-line rule: another path refused", *refused(rules, "pve", "POST", "/nodes/pve-1/qemu/101/status/stop",
                                                      want="no rule in writes: allows it"))
check("{name} can't cross a /: a vmid of two segments refused",
      *refused(rules, "pve", "POST", "/nodes/pve-1/qemu/10/1/status/start", want="no rule"))
check("full form: allowed (body keys listed, values matched)",
      *sent(rules, "pve", "POST", S, '{"snapname":"auto-1","vmstate":true,"description":"x"}'))
check("values: a number matches as JSON writes it", *sent(rules, "pve", "POST", S, '{"snapname":"auto-2","vmstate":1}'))
check("match: a vmid it doesn't match refused", *refused(rules, "pve", "POST", "/nodes/pve-1/qemu/201/snapshot",
                                                         '{"snapname":"auto-1","vmstate":true}',
                                                         want="{vmid} isn't a value the rule allows"))
check("body: a key it doesn't list refused", *refused(rules, "pve", "POST", S,
                                                      '{"snapname":"auto-1","vmstate":true,"x":1}', want="body key x"))
check("values: a value it doesn't match refused", *refused(rules, "pve", "POST", S, '{"snapname":"x","vmstate":true}',
                                                           want="snapname isn't a value the rule allows"))
check("values: not a full match refused", *refused(rules, "pve", "POST", S, '{"snapname":"auto-1x","vmstate":true}',
                                                   want="snapname isn't a value"))
check("values: a key it narrows must be there", *refused(rules, "pve", "POST", S, '{"snapname":"auto-1"}',
                                                         want="no vmstate, which the rule needs"))
check("values: a list never matches", *refused(rules, "pve", "POST", S, '{"snapname":"auto-1","vmstate":[true]}',
                                               want="vmstate isn't a value"))
check("values: the string yes refused", *refused(rules, "pve", "POST", S,
                                                                  '{"snapname":"auto-1","vmstate":"yes"}'))
check("body: a body that isn't an object refused", *refused(rules, "pve", "POST", S, "[1]", want="JSON object"))
check("roles: listed, the caller role allowed", *sent(rules, "pve", "DELETE", S + "/auto-1"))
check("roles: a write whose rule lists only another role is refused, nothing sent",
      *refused(rules, "pve", "POST", "/nodes/pve-1/qemu/101/status/reboot",
               want="role agent isn't one the rule allows"))
check("... a hass ws rule's too", *refused(rules, "hass", "ws", '{"type":"config/area_registry/update"}',
                                           want="role agent isn't one the rule allows"))
check("a flow-mapping rule with a quoted {name} path loads and allows",
      *sent(rules, "pve", "PUT", "/nodes/pve-1/qemu/101/config", '{"description":"x"}'))
check("role admin isn't limited by rules",
      *sent(rules, "pve", "POST", "/nodes/pve-1/qemu/101/status/stop", role="admin"))
for q in ("?x=1", "?"):
    check(f"{q}: a rule without query: takes no query string",
          *refused(rules, "pve", "POST", "/nodes/pve-1/qemu/101/status/start" + q, want="the rule allows no query string"))
for name, path in (("%", "/nodes/pve%31/qemu/101/status/start"), ("//", "/nodes//pve-1/qemu/101/status/start"),
                   ("\\", "/nodes/pve\\1/qemu/101/status/start")):
    check(f"{name} refused before any rule", *refused(rules, "pve", "POST", path, want="no %, \\ or //"))
for name, path in (("..", "/nodes/pve-1/qemu/101/status/../status/start"), (".", "/nodes/pve-1/./qemu/101/status/start")):
    check(f"{name} refused before any rule", *refused(rules, "pve", "POST", path, want="no . or .. in a write's path"))
check("hass: its REST rule allows", *sent(rules, "hass", "POST", "/services/light/turn_on"))
check("hass ws rule: call_service for domain light allowed",
      *sent(rules, "hass", "ws", '{"type":"call_service","domain":"light","service":"turn_on"}'))
check("hass ws rule: the message sent as it was", stub.ws_messages[-1].get("domain") == "light"
      and stub.ws_messages[-1].get("service") == "turn_on", stub.ws_messages[-1:])
check("hass ws rule: domain lock refused", *refused(rules, "hass", "ws", '{"type":"call_service","domain":"lock"}',
                                                    want="domain isn't a value the rule allows"))
check("hass ws rule: no domain refused", *refused(rules, "hass", "ws", '{"type":"call_service","service":"x"}',
                                                  want="no domain, which the rule needs"))
check("hass ws rule: another type refused", *refused(rules, "hass", "ws", '{"type":"config/area_registry/create"}',
                                                     want="no ws rule in writes: allows it"))
check("hass ws: a read still goes", *sent(rules, "hass", "ws", '{"type":"get_states"}'))
rc, out, err, audit = rules.run("check", stub=stub)
check("rules: check has no writes line", rc == 0 and not any(l.startswith("writes ") for l in out.splitlines()), out)

# --- a shipped preset, end to end -------------------------------------------------------------------------------------
stub.answer("POST", r"/proxy/network/integration/v1/sites/[^/]+/devices/[^/]+/actions", body={})
pre = gateway(f"  udm:\n    type: unifi-network\n    url: '{URL}'\n    writes: {{presets: [restart-devices]}}\n")
ACTIONS = "/proxy/network/integration/v1/sites/site-1/devices/dev-1/actions"
check("preset restart-devices: a restart goes", *sent(pre, "udm", "POST", ACTIONS, '{"action":"RESTART"}'))
check("... to that path, with that body and the target's key", stub.requests[-1]["path"] == ACTIONS
      and json.loads(stub.requests[-1]["body"]) == {"action": "RESTART"}
      and stub.requests[-1]["headers"].get("x-api-key") == "udm-key", stub.requests[-1])
check("... another action refused", *refused(pre, "udm", "POST", ACTIONS, '{"action":"ADOPT"}',
                                             want="action isn't a value the rule allows"))
check("... no body refused", *refused(pre, "udm", "POST", ACTIONS, want="no action, which the rule needs"))
check("... another key beside it refused", *refused(pre, "udm", "POST", ACTIONS, '{"action":"RESTART","x":1}',
                                                    want="body key x"))
check("... another write refused", *refused(pre, "udm", "POST", "/proxy/network/integration/v1/sites/site-1/devices",
                                            '{"action":"RESTART"}', want="no rule"))

# --- refused before the target's credentials are read -----------------------------------------------------------------
# Each key is a secret-refs one the boot fetch never gave, so reading it is a refusal of its own (secret-unavailable)
unread = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}']}}\n  hass: {{type: home-assistant, url: '{URL}'}}\n"
                 f"  udm: {{type: unifi-network, url: '{URL}'}}\n"
                 "secret_sources:\n  vault: {command: [/bin/false, '{ref}']}\n",
                 secrets={"PVE_TOKEN_ID": "agent@pve!t"},
                 more=f", run_dir: /run/labgate-test-{os.getpid()}")   # never made: no fetched copy
with open(os.path.join(unread.dir, "secret-refs"), "w") as f:
    f.write("PVE_TOKEN_SECRET=vault:a\nHASS_TOKEN=vault:b\nUDM_API_KEY=vault:c\n")
os.chmod(f.name, 0o644)
for args in (("pve", "GET", "/version"), ("hass", "ws", '{"type":"get_states"}'), ("udm", "backups")):
    k = len(stub.requests)
    rc, out, err, audit = unread.run(*args, stub=stub)
    check(f"a key that can't be read: {' '.join(args[:2])}, a read, is refused secret-unavailable, nothing sent",
          rc == 3 and len(stub.requests) == k and audit_has(audit, "event=refused", "reason=secret-unavailable"),
          (rc, err, audit))
for args in (("pve", "POST", "/nodes/pve-1/qemu/101/status/start"),
             ("hass", "ws", '{"type":"call_service","domain":"light","service":"turn_on"}'), ("udm", "backup")):
    check(f"... {' '.join(args[:2])}, a write writes: refuses, is refused for that, its key never read",
          *refused(unread, *args, want="read-only"))

# --- the write budget (gateway.max_writes_per_window) -----------------------------------------------------------------
few = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}'], writes: open}}\n", more=", max_writes_per_window: 2")
START = "/nodes/pve-1/qemu/101/status/start"
for i in (1, 2):
    check(f"write budget of 2: write {i} goes", *sent(few, "pve", "POST", START))
k = len(stub.requests)
rc, out, err, audit = few.run("pve", "POST", START, stub=stub)
check("... write 3 is refused (exit 3, write-budget), naming the setting, nothing sent and no start line",
      rc == 3 and len(stub.requests) == k and audit_has(audit, "event=refused", "reason=write-budget", "target=pve")
      and "status=start" not in audit and "more than 2 writes" in err and "max_writes_per_window" in err,
      (rc, err, audit))
check("... a read still goes", *sent(few, "pve", "GET", "/version"))
check("... and the admin role's write", *sent(few, "pve", "POST", START, role="admin"))
k = len(stub.requests)
rc, out, err, audit = few.run("pve", "POST", START, stub=stub, env={"SSH_CONNECTION": "192.0.2.9 5 192.0.2.2 22"})
check("... and a write from another address, which has a budget of its own", rc == 0 and len(stub.requests) == k + 1,
      (rc, err, audit))

# --- query: and a webhook segment ------------------------------------------------------------------------------------
asks = gateway(f"""  pve:
    type: proxmox-ve
    url: ['{URL}']
    writes:
      rules:
        - {{method: DELETE, path: '/nodes/{{node}}/qemu/{{vmid}}', match: {{vmid: '9[0-9]{{2}}'}}, query: [purge, skiplock]}}
        - {{method: PUT, path: '/nodes/{{node}}/qemu/{{vmid}}/config', query: [digest], body: [description]}}
  hass:
    type: home-assistant
    url: '{URL}'
    writes:
      rules:
        - POST /webhook/porch-light
        - POST /{{a}}/{{b}}
""")
D = "/nodes/pve-1/qemu/901"
check("query: a parameter the rule names goes", *sent(asks, "pve", "DELETE", D + "?purge=1"))
check("query: it's sent as it was", stub.requests[-1]["path"].endswith("/901?purge=1"), stub.requests[-1])
check("query: more than one, and an encoded value", *sent(asks, "pve", "DELETE", D + "?purge=%31&skiplock=0"))
check("query: none is fine too", *sent(asks, "pve", "DELETE", D))
for q, want in (("?destroy=1", "query parameter destroy"), ("?purge=1&destroy=1", "query parameter destroy"),
                ("?%70urge=1", "query parameter %70urge"), ("?Purge=1", "query parameter Purge"),
                ("?purge=1;destroy=1", "nor ; in its query string"), ("?=1", "query parameter "),
                ("?purge=1?destroy=1&x", "query parameter x")):
    check(f"query: {q} refused", *refused(asks, "pve", "DELETE", D + q, want=want))
# What the audit log and the post show of it: the names a rule lists, never a value (docs/design.md "Audit")
def logged(gw, *args, role="agent"):
    """The path= of each audit line of a call that must go."""
    ok_, got = sent(gw, *args, role=role)
    return [f[5:] for line in got[3].splitlines() for f in line.split() if f.startswith("path=")] if ok_ else got
for q, want in (("?purge=s3cret", "?purge_…"), ("?skiplock=0&purge=%31&purge=2", "?skiplock_…&purge_…"),
                ("?purge", "?purge_…"), ("?", "?…"), ("", "")):
    got = logged(asks, "pve", "DELETE", D + q)
    check(f"audit: DELETE …{q or ' without a query'}: its start and result lines have {want or 'no ?'}", got == [D + want] * 2, got)
got = logged(asks, "pve", "PUT", D + "/config?digest=s3cret", '{"description":"x"}')
check("audit: a rule with body: too", got == [D + "/config?digest_…"] * 2, got)
got = logged(asks, "pve", "DELETE", D + "?purge=1", role="admin")
check("audit: role admin, which no rule limits: no names", got == [D + "?…"] * 2, got)
got = logged(asks, "pve", "GET", "/version?purge=1")
check("audit: a read: no names", got == ["/version?…"], got)
got = logged(op, "pve", "DELETE", D + "?purge=1")
check("audit: writes: open: no names", got == [D + "?…"] * 2, got)
ok_, got = refused(asks, "pve", "DELETE", D + "?destroy=s3cret", want=D + "?…:")
check("audit: a refused call: ?… in its message, no value anywhere", ok_ and "s3cret" not in got[1] + got[2], got)
hook = gateway(f"  hass:\n    type: home-assistant\n    url: '{URL}'\n    writes:\n      rules:\n"
               "        - {method: POST, path: /webhook/porch-light, query: [room]}\n")
got = logged(hook, "hass", "POST", "/webhook/porch-light?room=s3cret")
check("audit: a webhook's id stays hidden beside its query's names", got == ["/webhook/…?room_…"] * 2, got)
NAMES = [f"name{i:02}" + "x" * 44 for i in range(40)]   # more than the audit line holds
many = gateway(f"  pve:\n    type: proxmox-ve\n    url: ['{URL}']\n    writes:\n      rules:\n"
               f"        - {{method: DELETE, path: '/nodes/{{node}}/qemu/{{vmid}}', query: [{', '.join(NAMES)}]}}\n")
got = logged(many, "pve", "DELETE", D + "?" + "&".join(n + "=1" for n in NAMES))
shown = got[0].partition("?")[2].split("&") if got else []
check("audit: more query names than fit: whole names, then an … of its own", len(got) == 2 and got[0] == got[1]
      and shown[-1] == "…" and len(shown) > 10 and shown[:-1] == [n + "_…" for n in NAMES[:len(shown) - 1]], got)
post = gateway(f"  pve:\n    type: proxmox-ve\n    url: ['{URL}']\n    writes:\n      rules:\n"
               "        - {method: DELETE, path: '/nodes/{node}/qemu/{vmid}', query: [purge]}\n",
               notify=f"notify:\n  slack: {{webhook_file: {T}/no-webhook}}\n")
ok_, got = sent(post, "pve", "DELETE", D + "?purge=s3cret")
spool = "".join(open(f).read() for f in glob.glob(os.path.join(post.home, "**", "slack-spool", "*"), recursive=True, include_hidden=True))
check("post: it names the parameter, not its value (no webhook here, so it's in the spool)",
      ok_ and f"DELETE {D}?purge=…`" in spool and "s3cret" not in spool, (got, spool))
check("query: match: still holds", *refused(asks, "pve", "DELETE", "/nodes/pve-1/qemu/101?purge=1", want="{vmid}"))
check("query: another path isn't opened", *refused(asks, "pve", "DELETE", "/nodes/pve-1/lxc/901?purge=1", want="no rule"))
check("query: body: still holds",
      *refused(asks, "pve", "PUT", D + "/config?digest=a", '{"cores":1}', want="body key cores"))
check("webhook: the one a rule spells out goes", *sent(asks, "hass", "POST", "/webhook/porch-light"))
for p in ("/webhook/other", "/WEBHOOK/porch-light"):
    check(f"webhook: {p} refused, though the {{a}}/{{b}} rule would take it", *refused(asks, "hass", "POST", p))
def access(gw, target):
    rc, out, err, _ = gw.run("help", "--json", stub=stub)
    return next(t for t in json.loads(out)["targets"] if t["name"] == target)["access"]
a = access(asks, "pve")["writes"]
check("help --json: a query: rule is in allow without query (a v0.6.0 client reads it), and in allow_query with it",
      len(a["allow"]) == 2 and not any("query" in r for r in a["allow"])
      and a["allow_query"] == [dict(a["allow"][0], query=["purge", "skiplock"]), dict(a["allow"][1], query=["digest"])], a)
check("help --json: no query: rule, no allow_query key", "allow_query" not in access(rules, "pve")["writes"])
a = access(asks, "hass")
check("help --json: a webhook rule moves its guard onto every read and the other rules",
      "no-webhook-segment" not in a["path_guards"] and all("no-webhook-segment" in r["guards"] for r in a["reads"])
      and ["no-webhook-segment" in r["guards"] for r in a["writes"]["allow"]] == [False, True], a)
def messages(gw, role="agent"):
    """hass's writes mode, and each message verb's write_messages (None: no such key)."""
    rc, out, err, _ = gw.run("help", "--json", stub=stub, role=role)
    t = next(t for t in json.loads(out)["targets"] if t["name"] == "hass")
    return t["access"]["writes"]["mode"], {v["name"]: v.get("write_messages") for v in t["verbs"] if v["name"] != "call"}
wsonly = gateway(f"  hass:\n    type: home-assistant\n    url: '{URL}'\n    writes:\n      ws: "
                 "[config/entity_registry/update, subscribe_trigger, {type: call_service, roles: [scoped]}]\n", plugins=True)
for name, gw, role, want in (
        ("only ws: rules: this role's, listen's a subscription", wsonly, "agent",
         ("none", {"ws": ["config/entity_registry/update", "subscribe_trigger"], "listen": ["subscribe_trigger"]})),
        ("REST and ws: rules", rules, "agent", ("allowlist", {"ws": ["call_service"], "listen": []})),
        ("only REST rules", asks, "agent", ("allowlist", {"ws": [], "listen": []})),
        ("read-only: no key", ro, "agent", ("none", {"ws": None, "listen": None})),
        ("open: no key", op, "agent", ("announced", {"ws": None, "listen": None})),
        ("role admin: no key", wsonly, "admin", ("announced", {"ws": None, "listen": None}))):
    got = messages(gw, role)
    check(f"help --json, write_messages, {name}", got == want, got)
rc, out, err, _ = wsonly.run("help", stub=stub)
check("help: the text says them too", "write messages allowed: config/entity_registry/update, subscribe_trigger" in out, out)
check("a webhook rule's guard: without one it stays on the target", "no-webhook-segment" in access(rules, "hass")["path_guards"])
rc, out, err, _ = asks.run("help", stub=stub)
check("help: a rule's query parameters", "(query: purge, skiplock)" in out, out)
rc, out, err, _ = asks.run("classify", "pve", "DELETE", D + "?purge=1", stub=stub)
check("classify: a named parameter", json.loads(out)["allowed"] is True, out)
rc, out, err, _ = asks.run("classify", "pve", "DELETE", D + "?destroy=1", stub=stub)
check("classify: one that isn't", json.loads(out)["allowed"] is False and "destroy" in json.loads(out)["why"], out)

# --- refused at load: every call, a read too --------------------------------------------------------------------------
pv = f"  pve:\n    type: proxmox-ve\n    url: ['{URL}']\n"
check("an unknown preset refuses every call, naming the line",
      *bad_config(gateway(pv + "    writes: [vm-power]\n"), "targets.pve.writes: no preset 'vm-power'"))
check("an unknown preset under presets: likewise",
      *bad_config(gateway(pv + "    writes:\n      presets: [lights]\n"), "no preset 'lights'"))
check("a rule naming a role the gateway hasn't refuses every call",
      *bad_config(gateway(pv + "    writes:\n      rules:\n        - {method: POST, path: /x, roles: [nobody]}\n"),
                  "role nobody isn't one this gateway has"))
check("a plugin's role (scoped) without its plugin (demo.py) is one the gateway hasn't",
      *bad_config(gateway(pv + "    writes:\n      rules:\n        - {method: POST, path: /x, roles: [scoped]}\n"),
                  "role scoped isn't one this gateway has"))
def with_plugin(gw, src):
    """gw with one more plugin file in its lib/plugins/ (0644), for the left-out cases."""
    f = os.path.join(gw.dir, "lib", "plugins", "zz.py")
    with open(f, "w") as fh: fh.write(src)
    os.chmod(f, 0o644)
    return gw
def loads(gw):
    """A call isn't refused for labgate.yaml (bad-config): the rules loaded."""
    rc, out, err, audit = gw.run("pve", "GET", "/version", stub=stub)
    return "reason=bad-config" not in audit, (rc, err, audit)
ROLE_RULE = pv + "    writes:\n      rules:\n        - {method: POST, path: /x, roles: [tester]}\n"
TYPO_RULE = pv + "    writes:\n      rules:\n        - {method: POST, path: /x, roles: [tesster]}\n"
HALF = ("from labgate.plugins import Role\nPLUGIN_API = 1\ndef register(api):\n"
        "    api.role('tester', Role(('tester-only', 'no')))\n    raise RuntimeError('half-way')\n")
check("a rule naming a left-out plugin's role (claimed before it failed) still loads",
      *loads(with_plugin(gateway(ROLE_RULE), HALF)))
check("... a typo of it, with that plugin's register having run, refuses every call",
      *bad_config(with_plugin(gateway(TYPO_RULE), HALF), "role tesster isn't one this gateway has"))
check("... and one whose api.role was refused (claimed when asked for) loads too",
      *loads(with_plugin(gateway(ROLE_RULE), "from labgate.plugins import Role\nPLUGIN_API = 1\n"
                                             "def register(api):\n    api.role('tester', Role('bad'))\n")))
check("... a plugin's name or target isn't a role: roles: [zz] refuses every call",
      *bad_config(with_plugin(gateway(pv + "    writes:\n      rules:\n"
                                           "        - {method: POST, path: /x, roles: [zz]}\n"), HALF),
                  "role zz isn't one this gateway has"))
blind = with_plugin(gateway(TYPO_RULE), "raise RuntimeError('on import')\n")
check("... any name while a plugin whose register never ran is left out (what it adds isn't known)", *loads(blind))
rc, out, err, _ = blind.run("check", stub=stub)
check("... and check warns about the names nothing has",
      "writes WARNING: targets.pve.writes names role tesster, which nothing has" in out, (rc, out, err))
def plugin_target(name):
    """A plugin adding one target called name: (left out?, check's output)."""
    gw = with_plugin(gateway(pv), "from labgate.targets import Target\nPLUGIN_API = 1\ndef register(api):\n"
                                  f"    api.target({name!r}, Target(None, None, None, None))\n")
    rc, out, err, _ = gw.run("check", stub=stub)
    return "plugin zz: left out" in out, (rc, out, err)
for bad_name in ("a_b", "x", "Box", "9box"):
    left, why = plugin_target(bad_name)
    check(f"a plugin target named {bad_name!r} (not config.TARGET_NAME) leaves its plugin out", left, why)
left, why = plugin_target("zz-box")
check("... and one named like labgate.yaml's targets (zz-box) loads", not left, why)
check("roles: [admin] in a rule refuses every call",
      *bad_config(gateway(pv + "    writes:\n      rules:\n        - {method: POST, path: /x, roles: [admin]}\n"),
                  "role admin isn't limited by writes:"))
check("ws: on a type without WebSocket refuses every call",
      *bad_config(gateway(pv + "    writes:\n      ws: [call_service]\n"), "unknown key targets.pve.writes.ws"))
check("a bad one-line rule refuses every call",
      *bad_config(gateway(pv + "    writes:\n      rules: [POST nodes]\n"), "targets.pve.writes.rules"))
stub.stop()

# --- labgate.writes and config directly ------------------------------------------------------------------------------
PV = "targets:\n  proxmox-ve:\n    writes:\n"   # line 3 is writes:, 4 its first entry
def resolve(text, presets=None):
    t = config.parse(PV + text, "f.yaml").targets["proxmox-ve"]
    return writes.resolve(t.writes, presets or {}, {"agent", "scoped"}, "agent")
w = resolve("      rules: ['POST /a/{x}']\n")
R = lambda path, role="agent": w.refusal("POST", path, None, role)
check("roles default to the caller role: another role refused",
      R("/a/1") is None and "role scoped" in R("/a/1", "scoped"))
check("{name}: only [A-Za-z0-9._:-]", R("/a/v1.2:3_x-y") is None and R("/a/x y") and R("/a/"))
w = resolve("      presets: [vm-power]\n", {"vm-power": {"rules": ["POST /nodes/{node}/qemu/{vmid}/status/start"]}})
check("a preset's rules come from its module's PRESETS", R("/nodes/a/qemu/1/status/start") is None
      and R("/nodes/a/qemu/1/status/stop") is not None)
# The presets labgate ships, written out in full. A released one never changes: a labgate.yaml that names it would allow
# more (or less) after an upgrade. A wider set gets a new name, and a line of its own here.
WHERE = "area_id device_id entity_id floor_id label_id"
LIGHT = WHERE + (" brightness brightness_pct brightness_step brightness_step_pct color_name color_temp color_temp_kelvin"
                 " effect flash hs_color kelvin profile rgb_color rgbw_color rgbww_color transition white xy_color")
SHIPPED = {
    ("home-assistant", "lights"): {
        "/services/light/turn_on": LIGHT, "/services/light/toggle": LIGHT,
        "/services/light/turn_off": WHERE + " flash transition"},
    ("home-assistant", "switches"): {
        "/services/switch/turn_on": WHERE, "/services/switch/turn_off": WHERE, "/services/switch/toggle": WHERE},
    ("home-assistant", "scenes"): {"/services/scene/turn_on": WHERE + " transition"},
    ("home-assistant", "media-players"): {"/services/media_player/" + s: WHERE + extra for s, extra in {
        "turn_on": "", "turn_off": "", "toggle": "", "volume_up": "", "volume_down": "",
        "volume_mute": " is_volume_muted", "volume_set": " volume_level", "media_play_pause": "", "media_play": "",
        "media_pause": "", "media_stop": "", "media_next_track": "", "media_previous_track": "",
        "media_seek": " seek_position", "select_source": " source", "select_sound_mode": " sound_mode",
        "shuffle_set": " shuffle", "repeat_set": " repeat"}.items()},
    ("unifi-network", "restart-devices"): {
        "/proxy/network/integration/v1/sites/{site}/devices/{device}/actions": "action"},
}
VALUES = {("unifi-network", "restart-devices"): {"action": "RESTART"}}
from labgate.targets import typemap
have = {(ty, name): p for ty, m in typemap.TYPE_MODULES.items() for name, p in m.PRESETS.items()}
check("every preset shipped is pinned here, and none is gone", set(have) == set(SHIPPED), sorted(have))
for key, want in SHIPPED.items():
    p = have.get(key, {})
    w = writes.resolve(writes.Spec(presets=[(key[1], None)]), {key[1]: p}, {"agent"}, "agent")
    check(f"preset {key[1]} ({key[0]}) allows what it did when it was released, nothing more or less",
          {r.path: r.body for r in w.rules} == {k: frozenset(v.split()) for k, v in want.items()}
          and len(w.rules) == len(want) and not w.ws
          and all(r.method == "POST" and not r.query and not r.match and r.files is None
                  and {k: v.pattern for k, v in r.values.items()} == VALUES.get(key, {}) for r in w.rules),
          [(r.method, r.path, sorted(r.body or ())) for r in w.rules])
    check(f"preset {key[1]} says in one line what it allows", writes._note(p.get("note"), key[1]) != "")
check("absent resolves read-only, open any write", writes.resolve(None, {}, set(), "agent") is writes.READ_ONLY
      and writes.resolve("open", {}, set(), "agent").refusal("DELETE", "/x?y", {"a": 1}, "?") is None)
w = resolve("      rules: ['POST /nodes/{node}/qemu/{vmid}/status/start']\n")
check("the fixed segments first: another path is no rule, not a {name} that doesn't match",
      R("/nodes/bad!x/lxc/1/status/stop") == "no rule in writes: allows it"
      and "{node}" in R("/nodes/bad!x/qemu/1/status/start"))
t = config.parse(PV + "      rules: ['POST /a']\n", "f.yaml").targets["proxmox-ve"]
writes.resolve(t.writes, {}, {"agent"}, "agent")
check("resolve leaves the Spec's rules as loaded (roles filled in on copies)", t.writes.rules[0].roles is None)
check("an empty writes: says it allows nothing, not that there's no line",
      "allows nothing" in resolve("      presets: []\n").refusal("POST", "/a", None, "agent"))
w = resolve("      rules:\n        - {method: PUT, path: /c, body: [d]}\n"
            "        - {method: PUT, path: /v, body: [d], values: {d: x}}\n")
check("body: listed: no body is allowed too, unless values: needs a key",
      w.refusal("PUT", "/c", None, "agent") is None and "no d" in w.refusal("PUT", "/v", None, "agent"))
def bad(name, text, want, prefix=PV):
    try:
        config.parse(prefix + text, "f.yaml")
    except config.ConfigError as e:
        check(name, str(e).startswith(want), e)
        return
    check(name, False, "loaded")
RULES = "f.yaml:4: targets.proxmox-ve.writes.rules"
bad("a method in lower case", "      rules: [post /x]\n", RULES)
bad("a path not starting /", "      rules: [POST x]\n", RULES)
bad("a path with a query string", "      rules: ['POST /x?y=1']\n", RULES)
bad("a {name} twice", "      rules: ['POST /{a}/{a}']\n", RULES)
bad("match: a name not in the path", "      rules:\n        - {method: POST, path: /x, match: {y: '.*'}}\n", "f.yaml:5")
bad("match: a pattern Python can't read", "      rules:\n        - {method: POST, path: '/{y}', match: {y: '('}}\n",
    "f.yaml:5")
bad("values: without body:", "      rules:\n        - {method: POST, path: /x, values: {a: b}}\n", "f.yaml:5")
bad("values: a key body: doesn't list", "      rules:\n        - {method: POST, path: /x, body: [a], values: {b: c}}\n",
    "f.yaml:5")
bad("files: neither raw nor a list", "      rules:\n        - {method: POST, path: /x, files: a}\n", "f.yaml:5")
bad("files: on a method without a body", "      rules:\n        - {method: DELETE, path: /x, files: [a]}\n", "f.yaml:5")
bad("files: raw with body:", "      rules:\n        - {method: POST, path: /x, files: raw, body: [a]}\n", "f.yaml:5")
bad("files: a field body: has too", "      rules:\n        - {method: POST, path: /x, files: [a], body: [a]}\n", "f.yaml:5")
bad("files: a field query: has too", "      rules:\n        - {method: POST, path: /x, files: [a], query: [a]}\n", "f.yaml:5")
bad("files: raw with values:", "      rules:\n        - {method: POST, path: /x, files: raw, values: {a: b}}\n", "f.yaml:5")
bad("query: not a list", "      rules:\n        - {method: POST, path: /x, query: a}\n", "f.yaml:5")
bad("query: a key body: has too (Proxmox VE takes the query's value over the body's)",
    "      rules:\n        - {method: PUT, path: /x, query: [a], body: [a], values: {a: b}}\n", "f.yaml:5")
bad("a {name} after a webhook segment", "      rules: ['POST /webhook/{id}']\n", RULES)
bad("an unknown key in the full form", "      rules:\n        - {method: POST, path: /x, when: always}\n", "f.yaml:5")
bad("an unknown key under writes:", "      rules: [POST /x]\n      allow: [x]\n",
    "f.yaml:5: unknown key targets.proxmox-ve.writes.allow")
bad("writes: a word but open", "", "f.yaml:3: targets.proxmox-ve.writes: open, a list",
    prefix="targets:\n  proxmox-ve:\n    writes: yes\n")
bad("a ws rule's values on type", "      ws:\n        - {type: x, values: {type: y}}\n", "f.yaml:5",
    prefix="targets:\n  home-assistant:\n    writes:\n")
bad("an unquoted {name} in a flow mapping isn't YAML", "      rules:\n        - {method: POST, path: /a/{x}}\n",
    "f.yaml:5: not valid YAML")

# --- every writes: example in the docs loads, and allows the call beside it and not its neighbour ----------------------
REPO = os.path.dirname(TESTS)
documented = {}   # {type: [Writes, …]}, of the examples with rules alone
preset_docs = {}   # and of those that name a preset, which allow more by design
for f in [os.path.join(REPO, "README.md"), *sorted(glob.glob(os.path.join(REPO, "docs", "*.md")))]:
    for block in re.findall(r"^ *```yaml\n(.*?)^ *```", open(f).read(), re.M | re.S):
        if not re.search(r"^\s*writes:", block, re.M) or re.search(r"^\s*plugins:", block, re.M):
            continue   # a plugin's own writes: (docs/extending.md) is its plugin's to read: test_extending.py
        text = textwrap.dedent(block).replace("<64 hex digits>", "ab" * 32)
        if not re.search(r"^(targets|gateway):", text, re.M):
            text = "targets:\n" + textwrap.indent(text, "  ")
        try:
            loaded = [(t.type, writes.resolve(t.writes, typemap.TYPE_MODULES[t.type].PRESETS, {"agent"}, "agent",
                                              ws="ws" in config.TYPES[t.type]), getattr(t.writes, "presets", ()))
                      for t in config.parse(text, os.path.basename(f)).targets.values() if t.writes is not None]
            why = None if loaded else "no writes: in it"
        except (config.ConfigError, writes.RuleError) as e:
            loaded, why = [], e
        check(f"the docs' example loads: {os.path.basename(f)}: {' '.join(t for t, _, _ in loaded)}", why is None, (why, text))
        for typ, w, named in loaded:
            (preset_docs if named else documented).setdefault(typ, []).append(w)
ws = preset_docs.get("home-assistant", [])
check("the docs' examples with a preset: any light goes, a lock doesn't", ws and all(
    w.refusal("POST", "/services/light/turn_on", {"entity_id": "light.hall"}, "agent") is None
    and w.refusal("POST", "/services/lock/unlock", {"entity_id": "lock.front"}, "agent") for w in ws), len(ws))
DOOR = "/doors/11111111-2222-3333-4444-555555555555/"
V1 = "/proxy/network/integration/v1/sites/s1/"
AP = V1 + "devices/11111111-2222-3333-4444-555555555555/actions"
def form(*sends):
    return uploads.parse([("--form-file" if ":" in s else "--form-field", s) for s in sends])
ISO = "/nodes/pve-a/storage/local/upload"
for typ, yes, no in (
        ("proxmox-ve", ("POST", ISO, form("content=iso", "filename=a.iso:5")),
         ("POST", ISO, form("content=vztmpl", "filename=a.iso:5"))),
        ("proxmox-ve", ("POST", ISO, form("content=iso", "filename=a.iso:5")),
         ("POST", ISO, form("content=iso", "filename=a.img:5"))),
        ("proxmox-ve", ("POST", ISO, form("content=iso", "filename=a.iso:5")), ("POST", ISO, {"content": "iso"})),
        ("unifi-access", ("POST", "/users/u1/avatar", form("file=a.jpg:5:image/jpeg")),
         ("POST", "/api_server/certificates", form("key=k.pem:5", "cert=c.pem:5"))),
        ("unifi-access", ("PUT", DOOR + "unlock", None), ("PUT", "/doors/d2/unlock", None)),
        ("unifi-access", ("PUT", DOOR + "unlock", None), ("PUT", DOOR + "lock_rule", None)),
        ("unifi-access", ("PUT", DOOR + "unlock", None), ("PUT", DOOR + "unlock", {"actor_id": "x", "actor_name": "y"})),
        ("unifi-access", ("PUT", DOOR + "unlock", None), ("PUT", "/doors/settings/emergency", {"evacuation": True})),
        ("unifi-access", ("DELETE", "/visitors/v1?is_force=true", None), ("DELETE", "/visitors/v1?x=true", None)),
        ("unifi-protect", ("POST", "/proxy/protect/integration/v1/alarm-manager/webhook/porch-alarm", None),
         ("POST", "/proxy/protect/integration/v1/alarm-manager/webhook/other", None)),
        ("proxmox-ve", ("DELETE", "/nodes/pve-a/qemu/901?purge=1", None),
         ("DELETE", "/nodes/pve-a/qemu/901?skiplock=1", None)),
        ("unifi-protect", ("PATCH", "/proxy/protect/integration/v1/cameras/c1", {"name": "Driveway"}),
         ("PATCH", "/proxy/protect/integration/v1/cameras/c1", {"micVolume": 0})),
        ("unifi-network", ("POST", AP, {"action": "RESTART"}), ("POST", AP, {"action": "OTHER"})),
        ("unifi-network", ("POST", V1 + "firewall/policies", {"name": "x", "enabled": False}),
         ("POST", V1 + "firewall/policies", {"name": "x", "enabled": True})),
        ("unifi-network", ("POST", "/proxy/network/api/s/default/cmd/backup", {"cmd": "backup"}),
         ("POST", "/proxy/network/api/s/default/cmd/backup", {"cmd": "delete-backup"})),
        ("home-assistant", ("POST", "/services/light/turn_on", {"entity_id": "light.porch"}),
         ("POST", "/services/light/turn_on", {"entity_id": "light.hall"})),
        ("home-assistant", ("POST", "/webhook/porch-light", None), ("POST", "/webhook/other", None)),
        ("home-assistant", ("POST", "/config/automation/config/a1", {"alias": "x"}),
         ("DELETE", "/config/automation/config/a1", None)),
        ("proxmox-ve", ("POST", "/nodes/pve-a/qemu/101/status/start", None), ("DELETE", "/nodes/pve-a/qemu/101", None)),
        ("frigate", ("POST", "/reviews/viewed", {"ids": ["a"]}), ("POST", "/reviews/delete", {"ids": ["a"]})),
        ("proxmox-backup", ("POST", "/admin/datastore/store1/gc", None), ("POST", "/admin/datastore/store2/gc", None))):
    ws = documented.get(typ, [])
    check(f"the docs' {typ} examples: {yes[0]} {yes[1]} allowed", any(w.refusal(*yes, "agent") is None for w in ws), len(ws))
    check(f"... and {no[0]} {no[1]} {no[2]} by none", ws and all(w.refusal(*no, "agent") for w in ws))

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
