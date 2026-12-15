#!/usr/bin/env bash
# labgate's targets end to end: hl run from an
# install of its own (tests/stubhttp.py's Gateway) against local HTTPS stubs (its Stub), one run per type here for
# Home Assistant (REST and ws), Proxmox VE (a dead first node, then the next) and Proxmox Backup, and the names
# labgate.yaml gives: two targets of one type under different names, each with its own key slot, its own URL and
# its own audit lines; a target under its public name with no type: line; a target named after one of hl's words
# refused; device URLs from labgate.yaml only, https, for all six types (secrets.env's <NAME>_URL ignored, check
# without a line for it: ). No network beyond 127.0.0.1. Needs python3-yaml and openssl.
# Run: tests/test-labgate-targets.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 300 python3 -I - "$PWD/tests" "$T" <<'PY'
import json, os, sys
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
        return out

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
    check("hass ws: audited as hass, only the message type", any("method=WS" in l and "path=type:get_states" in l
          for l in audit_lines(log, "hass")), log)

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

# --- a target named after one of hl's own words: every call refused (bad-config) -----------------------------------
gw = gateway("targets:\n  check: {type: home-assistant, url: 'https://127.0.0.1:1'}\n", {})
rc, out, err, log = gw.run("check")
check("a target named check: refused, naming the file and line", rc == 3
      and "targets.check: check is one of labgate-api's own words" in err and "labgate.yaml:2:" in err, err)
check("a target named check: the refusal audited as bad-config", "reason=bad-config" in log, log)

# --- device URLs: labgate.yaml's only, https -------------------------------------
# A plain listener stands where a device would be: it must never see a connection, so nothing (no credential) is
# sent there. labgate.yaml's http:// is refused at load (config.URL: bad-config, exit 3). secrets.env's <NAME>_URL is
# ignored, never read, for all six types: http://, an empty value, a list, or an https URL to another host (a second
# stub, which must see nothing), the call and check still go to labgate.yaml's url. device_url's own https check
# (past config.URL) is test-labgate-config.sh's.
import socket
TYPES = (("udm", "unifi-network", {"UDM_API_KEY": "k"}), ("unvr", "unifi-protect", {"UNVR_API_KEY": "k"}),
         ("access", "unifi-access", {"ACCESS_TOKEN": "k"}), ("hass", "home-assistant", {"HASS_TOKEN": "k"}),
         ("pve", "proxmox-ve", {"PVE_TOKEN_ID": "i@pve!t", "PVE_TOKEN_SECRET": "s"}),
         ("pbs", "proxmox-backup", {"PBS_TOKEN_ID": "i@pbs!t", "PBS_TOKEN_SECRET": "s"}))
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
        rc, out, err, log = gw.run(name, "GET", "/x")
        check(f" {kind}: http:// in labgate.yaml refused at load (bad-config), nothing sent", rc == 3
              and "reason=bad-config" in log and "https://" in err and untouched(), (rc, err, log))
        for label, url in (("http://", plain), ("an empty value", ""), ("a list", f"{other.url} {plain}"),
                           ("https:// to another host", other.url)):
            gw = gateway(f"targets:\n  {name}: {{type: {kind}, url: '{ok.url}'}}\n", {**keys, f"{p}_URL": url})
            for call in ((name, "GET", "/x"), ("check",)):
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
