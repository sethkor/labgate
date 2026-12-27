#!/usr/bin/env bash
# labgate's UniFi targets end to end: hl installed on its own (tests/stubhttp.py's
# Gateway) with labgate.yaml naming udm, unvr and access by type:, each call sent to a stub HTTPS device whose
# certificate a throwaway CA signs (verified for real through SSL_CERT_FILE). Per target: the exact method, path and
# credential header the device saw (the key slot from the name, access's from its keys: line), the audit line naming
# the target, and the device's JSON on stdout. Access is pinned to the stub's own certificate (labgate.yaml's
# cert_sha256), and its pin is tested on its own: unset, wrong, or right as the documented openssl one-liner
# (http.fingerprint_command) prints it, with and without ACCESS_TLS_INSECURE=1 (which never skips it); the port the
# error names behind a CONNECT proxy; two Access targets on one endpoint, each pin checked. Access's writes: absent, a
# rule for one door and open, for the agent and admin roles, with classify and help --json. Needs python3-yaml and
# openssl (without openssl, the one-liner's case is skipped, or fails when CI is set).
# Run: tests/test-labgate-targets-unifi.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 300 python3 -I - "$PWD/tests" "$T" <<'PY'
import json, os, shutil, socket, subprocess, sys, threading
sys.dont_write_bytecode = True
TESTS, T = sys.argv[1:3]
sys.path.insert(0, TESTS)
import stubhttp
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:400]}"))
    fails += 0 if cond else 1

def audit_has(audit, *fields):
    """An audit line with every field (key=value)."""
    return any(all(f in line.split() for f in fields) for line in audit.splitlines())

with stubhttp.Stub() as stub:
    cfg = f"""gateway: {{name: gw}}
notify: none
targets:
  udm:
    type: unifi-network
    url: {stub.url}
    site: default
  unvr:
    type: unifi-protect
    url: {stub.url}
  access:
    type: unifi-access
    url: {stub.url}
    keys: {{token: UNVR_ACCESS_TOKEN}}
    cert_sha256: {stub.cert_sha256}
"""
    gw = stubhttp.Gateway(T, cfg, {"UDM_API_KEY": "udm-key", "UNVR_API_KEY": "unvr-key",
                                   "UNVR_ACCESS_TOKEN": "access-token"})

    # --- udm (unifi-network): a read, then udm backups (three calls on the console) ---
    sites = {"data": [{"id": "s1", "internalReference": "default"}]}
    stub.answer("GET", r"/proxy/network/integration/v1/sites", body=sites)
    n = len(stub.requests)
    rc, out, err, audit = gw.run("udm", "GET", "/proxy/network/integration/v1/sites", stub=stub)
    got = stub.requests[n:]
    check("udm GET: answered, the device's JSON on stdout", rc == 0 and json.loads(out) == sites, (rc, out, err))
    check("udm GET: one request, the exact method and path",
          [(r["method"], r["path"]) for r in got] == [("GET", "/proxy/network/integration/v1/sites")], got)
    check("udm GET: X-API-KEY from UDM_API_KEY (the slot from the name)",
          got and got[0]["headers"].get("x-api-key") == "udm-key", got)
    check("udm GET: the audit line names udm", audit_has(audit, "event=call", "target=udm", "method=GET"), audit)

    stub.answer("POST", r"/proxy/network/api/s/default/cmd/backup",
                body={"data": [{"filename": "autobackup_9.1.1.unf", "datetime": "2026-11-24T03:00:00Z",
                                "size": 100, "version": "9.1.1"}]})
    stub.answer("GET", r"/proxy/network/api/s/default/stat/sysinfo", body={"data": [{"version": "9.1.1"}]})
    stub.answer("HEAD", r"/proxy/network/dl/backup/9\.1\.1\.unf",
                headers={"Last-Modified": "Mon, 23 Nov 2026 22:00:00 GMT", "Content-Length": "2500"})
    n = len(stub.requests)
    rc, out, err, audit = gw.run("udm", "backups", stub=stub)
    got = stub.requests[n:]
    check("udm backups: list-backups, sysinfo, then the on-demand file's HEAD",
          [(r["method"], r["path"]) for r in got] == [
              ("POST", "/proxy/network/api/s/default/cmd/backup"), ("GET", "/proxy/network/api/s/default/stat/sysinfo"),
              ("HEAD", "/proxy/network/dl/backup/9.1.1.unf")], got)
    check("udm backups: list-backups asked for", got and json.loads(got[0]["body"]) == {"cmd": "list-backups"}, got)
    check("udm backups: every request with UDM_API_KEY", all(r["headers"].get("x-api-key") == "udm-key" for r in got))
    rows = json.loads(out) if rc == 0 else None
    check("udm backups: the automatic and the on-demand rows, newest first", rows == [
        {"kind": "auto", "name": "autobackup_9.1.1.unf", "time": "2026-11-24T03:00:00Z", "size": 100,
         "version": "9.1.1"},
        {"kind": "on-demand", "name": "/dl/backup/9.1.1.unf", "time": "2026-11-23T22:00:00Z", "size": 2500,
         "version": "9.1.1"}], (rc, out, err))
    check("udm backups: the audit line names udm and the site's path",
          audit_has(audit, "event=call", "target=udm", "method=BACKUPS",
                    "path=/proxy/network/api/s/default/cmd/backup"), audit)

    # --- unvr (unifi-protect): its integration API ---
    info = {"applicationVersion": "6.1.0"}
    stub.answer("GET", r"/proxy/protect/integration/v1/meta/info", body=info)
    n = len(stub.requests)
    rc, out, err, audit = gw.run("unvr", "GET", "/proxy/protect/integration/v1/meta/info", stub=stub)
    got = stub.requests[n:]
    check("unvr GET: answered, the device's JSON on stdout", rc == 0 and json.loads(out) == info, (rc, out, err))
    check("unvr GET: the exact method and path",
          [(r["method"], r["path"]) for r in got] == [("GET", "/proxy/protect/integration/v1/meta/info")], got)
    check("unvr GET: X-API-KEY from UNVR_API_KEY", got and got[0]["headers"].get("x-api-key") == "unvr-key", got)
    check("unvr GET: the audit line names unvr", audit_has(audit, "event=call", "target=unvr", "method=GET"), audit)

    # --- access (unifi-access): a read with UNVR_ACCESS_TOKEN (labgate.yaml's keys: line), a write refused ---
    doors = {"code": "SUCCESS", "data": [{"id": "d1", "name": "Front"}]}
    stub.answer("GET", r"/api/v1/developer/doors", body=doors)
    n = len(stub.requests)
    rc, out, err, audit = gw.run("access", "GET", "/doors", stub=stub)
    got = stub.requests[n:]
    check("access GET /doors: answered, the device's JSON on stdout", rc == 0 and json.loads(out) == doors,
          (rc, out, err))
    check("access GET /doors: under its developer API root",
          [(r["method"], r["path"]) for r in got] == [("GET", "/api/v1/developer/doors")], got)
    check("access GET /doors: Bearer from UNVR_ACCESS_TOKEN (keys: line), not ACCESS_TOKEN",
          got and got[0]["headers"].get("authorization") == "Bearer access-token", got)
    check("access GET /doors: the audit line names access",
          audit_has(audit, "event=call", "target=access", "method=GET"), audit)
    stub.answer("PUT", r"/api/v1/developer/doors/d1/unlock", body={"code": "SUCCESS"})
    n = len(stub.requests)
    rc, out, err, audit = gw.run("access", "PUT", "/doors/d1/unlock", stub=stub)
    check("access PUT unlock: refused (read-only through hl)", rc != 0 and "read-only" in err, (rc, out, err))
    check("access PUT unlock: nothing reached the device", len(stub.requests) == n, stub.requests[n:])
    check("access PUT unlock: the refusal is audited against access",
          audit_has(audit, "event=refused", "target=access", "reason=not-allowed"), audit)

    # --- access's writes: absent (read-only), a rule for one door, open; its path checks for every role; the log export a
    # read. Each case sent (or refused, nothing sent), and classify and help --json (matched as the MCP adapter does)
    # say the same ---
    sys.path.insert(0, os.path.join(os.path.dirname(TESTS), "mcp"))
    import labgate_mcp
    csv = 'time,actor,door\n2026-01-01,"A, B",Front\n'
    API = "/api/v1/developer"
    stub.answer("POST", API + r"/system/logs", body={"code": "SUCCESS", "data": {"hits": []}})
    stub.answer("POST", API + r"/system/logs/export", body=csv.encode(), headers={"Content-Type": "text/csv"})
    for m in ("PUT", "POST", "PATCH", "DELETE"):
        stub.answer(m, API + r"/(doors|visitors|users|webhooks)/.*", body={"code": "SUCCESS"})
    stub.answer("GET", API + r"/webhook/x", body={"code": "SUCCESS"})
    stub.answer("GET", API + r"/webhooks/endpoints", body={"code": "SUCCESS", "data": []})
    def door_gw(name, writes=""):
        d = os.path.join(T, f"writes-{name}")
        os.mkdir(d)
        return stubhttp.Gateway(d, f"gateway: {{name: gw}}\nnotify: none\ntargets:\n  door:\n    type: unifi-access\n"
                                f"    url: {stub.url}\n    cert_sha256: {stub.cert_sha256}\n{writes}", {"DOOR_TOKEN": "tok"})
    GWS = {"absent": door_gw("absent"),
           "a rule": door_gw("rule", "    writes:\n      rules:\n        - method: PUT\n          path: /doors/{door}/unlock\n"
                                     "          match: {door: d1}\n"),
           "open": door_gw("open", "    writes: open\n")}
    UNLOCK, OTHER = ("PUT", "/doors/d1/unlock"), ("PUT", "/doors/d2/unlock")
    LOCK, EVERY, GONE = ("PUT", "/doors/d1/lock_rule"), ("PUT", "/doors/settings/emergency"), ("DELETE", "/visitors/v1")
    BY_QUERY = ("DELETE", "/visitors/v1?is_force=true")
    HOOK = ("GET", "/webhook/x")   # a webhook segment is a write, as on every target; Access's own is webhooks
    READS = [("GET", "/doors"), ("POST", "/system/logs?page_num=1&page_size=5"), ("POST", "/system/logs/export"),
             ("GET", "/webhooks/endpoints")]
    WRITES = [UNLOCK, OTHER, LOCK, EVERY, GONE, BY_QUERY, HOOK, ("POST", "/system/logs/export/x")]
    BAD = [(m, p) for m in ("GET", "PUT") for p in (
        "/doors/%64%31/unlock", "/doors/../users/u1", "/doors//d1/unlock", "/doors/d1\\unlock", "/system/logs/../logs",
        "/doors;x/d1", "/doors#x", "/doors/./d1")]
    goes = {("absent", "agent"): [], ("a rule", "agent"): [UNLOCK], ("open", "agent"): WRITES}
    goes["absent", "admin"] = WRITES   # writes: doesn't limit admin, as on every device target
    stub.answer("POST", API + r"/system/logs/export/x", body={"code": "SUCCESS"})
    for (k, role), allowed in goes.items():
        g = GWS[k]
        doc = json.loads(g.run("help", "--json", stub=stub, role=role)[1])
        access = labgate_mcp.parse_help(doc).targets[0].access
        mode = "announced" if role == "admin" or k == "open" else "none" if k == "absent" else "allowlist"
        check(f"access writes: {k}, {role}: help --json's mode is {mode}", access.write_mode == mode, access.write_mode)
        for m, p in READS + WRITES + BAD:
            effect = "read" if (m, p) in READS else "write"
            ok = effect == "read" or (m, p) in allowed
            n = len(stub.requests)
            rc, out, err, audit = g.run("door", m, p, stub=stub, role=role)
            got = [(r["method"], r["path"].split("?")[0]) for r in stub.requests[n:]]
            check(f"access writes: {k}, {role}: {m} {p}: " + ("sent" if ok else "refused, nothing sent"),
                  (rc == 0 and got == [(m, API + p.split("?")[0])]) if ok else
                  (rc == 3 and not got and audit_has(audit, "event=refused", "target=door", "reason=not-allowed")),
                  (rc, err, got, audit))
            if ok and effect == "write":
                check("... logged before it's sent", audit_has(audit, "event=call", "target=door", "status=start"), audit)
            v = json.loads(g.run("classify", "door", m, p, stub=stub, role=role)[1])
            listed = labgate_mcp.is_read_call(access, m, p) or any(
                labgate_mcp.rule_matches(r, access, m, p) for r in access.allow)
            check("... classify and help --json agree", (v["effect"], v["allowed"]) == (effect, ok)
                  and labgate_mcp.is_read_call(access, m, p) == (effect == "read")
                  # rule_matches ignores a query string, which allow_query lists (BY_QUERY isn't in a rule here)
                  and (mode == "announced" or listed == ok), (v, listed))
    rc, out, err, audit = GWS["a rule"].run("door", *UNLOCK, '{"actor_id": "x", "actor_name": "Someone"}', stub=stub)
    check("access writes: a rule without body: takes no body, so no name for the door log",
          rc == 3 and "allows no body" in err, (rc, err))
    n = len(stub.requests)
    q = {"topic": "door_openings", "since": 1767225600, "until": 1769817600, "timezone": "Europe/London"}
    rc, out, err, audit = GWS["absent"].run("door", "POST", "/system/logs/export", "@-", "--max", "0", stub=stub,
                                            stdin=json.dumps(q))
    check("access log export: a read on a read-only target, its JSON body sent, the CSV as it came",
          rc == 0 and out == csv + "\n" and json.loads(stub.requests[n]["body"]) == q
          and not audit_has(audit, "status=start"), (rc, out, err, audit))

    # --- access's pin (cert_sha256): fail closed. Unset or wrong: refused after the handshake, before a byte of the
    # request (the token) is sent; ACCESS_TLS_INSECURE=1 never skips it. Right, as the one-liner prints it: the call
    # goes.
    port = stub.url.rsplit(":", 1)[1]
    wrong = "".join(reversed(stub.cert_sha256))
    k = 0
    def access_gw(pin_line, extra=None):
        global k
        k += 1
        d = os.path.join(T, f"pin{k}"); os.mkdir(d)
        text = f"targets:\n  access:\n    type: unifi-access\n    url: {stub.url}\n{pin_line}"
        return stubhttp.Gateway(d, text, {"ACCESS_TOKEN": "tok", **(extra or {})})
    for label, extra in (("", None), (", ACCESS_TLS_INSECURE=1 too", {"ACCESS_TLS_INSECURE": "1"})):
        n = len(stub.requests)
        rc, out, err, audit = access_gw("", extra).run("access", "GET", "/doors", stub=stub)
        check(f"access pin unset{label}: refused, nothing sent", rc != 0 and len(stub.requests) == n,
              (rc, out, err, stub.requests[n:]))
        check(f"access pin unset{label}: the error names the setting and gives the openssl one-liner",
              "no certificate pin: set targets.access.cert_sha256 in labgate.yaml" in err
              and f"openssl s_client -connect 127.0.0.1:{port} </dev/null 2>/dev/null "
                  "| openssl x509 -noout -fingerprint -sha256" in err
              and "TLS_INSECURE" not in err, err)
        n = len(stub.requests)
        rc, out, err, audit = access_gw(f"    cert_sha256: {wrong}\n", extra).run("access", "GET", "/doors", stub=stub)
        check(f"access pin mismatching{label}: refused, nothing sent", rc != 0 and len(stub.requests) == n,
              (rc, out, err, stub.requests[n:]))
        check(f"access pin mismatching{label}: not the pinned certificate, its SHA-256 start, no override offered",
              f"not the pinned certificate (SHA-256 {stub.cert_sha256[:16]}" in err and "TLS_INSECURE" not in err,
              err)
    rc, out, err, _ = access_gw("").run("check", stub=stub)
    check("access pin unset: check's cert line says so, with the one-liner",
          any(l.startswith(f"cert  127.0.0.1:{port}: no certificate pin") and "-fingerprint -sha256" in l
              for l in out.splitlines()), (rc, out, err))

    # The documented one-liner, run: http.fingerprint_command's command against the stub, its hash (after "=") the pin
    def fingerprint_command(g, host, port):
        """http.fingerprint_command(host, port), from gateway g's own lib."""
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from labgate import http; "
                "print(http.fingerprint_command(sys.argv[2], int(sys.argv[3])))")
        p = subprocess.run([sys.executable, "-I", "-c", code, os.path.join(g.dir, "lib"), host, str(port)],
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": g.home, "LANG": "C.UTF-8"},
                           capture_output=True, text=True, timeout=60)
        return p.stdout.strip() if p.returncode == 0 else f"<failed: {p.stderr.strip()[-300:]}>"
    g = access_gw("")
    cmd = fingerprint_command(g, "127.0.0.1", port)
    check("fingerprint_command 127.0.0.1: an IP address, no -servername",
          cmd.startswith(f"openssl s_client -connect 127.0.0.1:{port} </dev/null") and "-servername" not in cmd, cmd)
    for host, want in (("unifi.home.arpa", "-connect unifi.home.arpa:12445 -servername unifi.home.arpa </dev/null"),
                       ("::1", "-connect [::1]:12445 </dev/null"), ("[::1]", "-connect [::1]:12445 </dev/null")):
        c = fingerprint_command(g, host, 12445)
        check(f"fingerprint_command {host}: {want}", want in c and c.count("-servername") == (0 if ":" in host else 1),
              c)
    if shutil.which("openssl") is None:
        check("access pin matching, the one-liner's output: openssl installed (required when CI is set)",
              not os.environ.get("CI"), "no openssl")
        print("skip access pin matching, the one-liner's output: no openssl")
    else:
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=60)
        printed = p.stdout.strip().split("=", 1)[1] if "=" in p.stdout else ""
        check("the one-liner prints the stub's SHA-256 (openssl's colon form)",
              printed.replace(":", "").lower() == stub.cert_sha256 and ":" in printed, (p.returncode, p.stdout))
        n = len(stub.requests)
        rc, out, err, audit = access_gw(f"    cert_sha256: '{printed}'\n").run("access", "GET", "/doors", stub=stub)
        check("access pin matching (the one-liner's output, pasted): answered", rc == 0 and json.loads(out) == doors
              and [r["path"] for r in stub.requests[n:]] == ["/api/v1/developer/doors"], (rc, out, err))

    # Behind a CONNECT proxy (HTTPS_PROXY), the no-pin error names the target's own port, not the proxy's
    psock = socket.socket()
    psock.bind(("127.0.0.1", 0))
    psock.listen(8)
    pport, connects = psock.getsockname()[1], []
    def pipe(a, b):
        try:
            while d := a.recv(65536):
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    def proxy():
        while True:
            try:
                c, _ = psock.accept()
            except OSError:
                return
            head = b""
            while b"\r\n\r\n" not in head and (d := c.recv(4096)):
                head += d
            line = head.split(b"\r\n", 1)[0].decode()
            connects.append(line)
            h, _, pt = line.split()[1].rpartition(":")
            u = socket.create_connection((h, int(pt)))
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()
            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=proxy, daemon=True).start()
    rc, out, err, _ = access_gw("").run("access", "GET", "/doors", stub=stub,
                                        env={"HTTPS_PROXY": f"http://127.0.0.1:{pport}"})
    check("access pin unset behind a proxy: the connection went through it",
          [c.rsplit(" ", 1)[0] for c in connects[-1:]] == [f"CONNECT 127.0.0.1:{port}"], (connects, err))
    check("access pin unset behind a proxy: the one-liner names the target's port, not the proxy's",
          f"-connect 127.0.0.1:{port} " in err and f":{pport}" not in err, err)
    psock.close()

    # Two Access targets on one endpoint with different pins: each pin checked, each its own cert line
    d = os.path.join(T, "twopins")
    os.mkdir(d)
    text = (f"targets:\n  access:\n    type: unifi-access\n    url: {stub.url}\n    cert_sha256: {stub.cert_sha256}\n"
            f"  door2:\n    type: unifi-access\n    url: {stub.url}\n    cert_sha256: {wrong}\n")
    rc, out, err, _ = stubhttp.Gateway(d, text, {"ACCESS_TOKEN": "tok", "DOOR2_TOKEN": "tok"}).run("check", stub=stub)
    lines = [l for l in out.splitlines() if l.startswith(f"cert  127.0.0.1:{port}:")]
    check("two pins on one endpoint: two cert lines, the right pin ok, the wrong one a problem naming its target",
          len(lines) == 2 and any("ok, the pinned certificate" in l for l in lines)
          and any("not the pinned certificate" in l and "targets.door2.cert_sha256" in l for l in lines),
          (rc, out, err))
    rc, out, err, _ = access_gw(f"    cert_sha256: {stub.cert_sha256}\n").run("check", stub=stub)
    check("access pin matching: check's cert line ok",
          f"cert  127.0.0.1:{port}: ok, the pinned certificate" in out, (rc, out, err))

print(f"{fails} failed" if fails else "all passed")
sys.exit(1 if fails else 0)
PY
