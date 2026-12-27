#!/usr/bin/env bash
# --binary and labgate.yaml's downloads: (docs/design.md): end to end through hl installed on its own (tests/stubhttp.py's
# Gateway) against one stub HTTPS device. A file comes back byte for byte, with its type and size on stderr and in the
# audit line; no downloads: line is open, a read-only target staying read-only; none refuses it before anything is sent,
# for the admin role too; rules (path, match, query, roles); a download that counts as a write needs writes: as well; the
# size cap, with and without a Content-Length; an answer cut short, and one that never ends; the device's
# error never on stdout; without --binary a clear error; --binary where it means nothing; help --json, help and classify; bad config lines;
# every downloads: example in the docs.
# No network beyond 127.0.0.1. Needs python3-yaml and openssl. Run: tests/test-labgate-downloads.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 600 python3 -I - "$PWD" "$T" <<'PY'
import glob, json, os, re, sys, textwrap, time
sys.dont_write_bytecode = True
REPO, T = sys.argv[1:3]
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "lib"))
import stubhttp
from labgate import config, policy, writes
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:500]}"))
    fails += 0 if cond else 1

SECRETS = {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s-pve", "HASS_TOKEN": "tok-hass", "UDM_API_KEY": "k",
           "UNVR_API_KEY": "k", "ACCESS_TOKEN": "tok-access"}
n = 0
def gateway(targets, extra=""):
    global n
    n += 1
    return stubhttp.Gateway(os.path.join(T, f"gw{n}"), f"gateway: {{name: gw{extra}}}\nnotify: none\ntargets:\n{targets}",
                            SECRETS)

JPEG = b"\xff\xd8\xff\xe0" + bytes(range(256)) * 700 + b"\r\n\x00\n"   # 179 KB: several chunks, not UTF-8
SNAP = "/proxy/protect/integration/v1/cameras/abc/snapshot"
MIB = 1024 * 1024

with stubhttp.Stub() as stub:
    U = stub.url
    unvr = lambda more="": f"  unvr:\n    type: unifi-protect\n    url: {U}\n{textwrap.indent(textwrap.dedent(more), '    ')}"

    def refused(gw, *args, want="", role="agent", where="downloads"):
        k = len(stub.requests)
        rc, out, err, audit = gw.run(*args, stub=stub, role=role, binary=True)
        return (rc == 3 and out == b"" and len(stub.requests) == k and "reason=not-allowed" in audit
                and f"targets.{args[0]}.{where}" in err and want in err), (rc, out[:80], err, audit)

    def got(gw, *args, data=JPEG, role="agent", stdin=None):
        k = len(stub.requests)
        rc, out, err, audit = gw.run(*args, stub=stub, role=role, binary=True, stdin=stdin)
        return rc == 0 and out == data and len(stub.requests) == k + 1, (rc, len(out), err, audit)

    stub.answer("GET", SNAP, body=JPEG, headers={"Content-Type": "image/jpeg; a=\"b c\""})
    stub.answer("POST", r"/api/export", body=JPEG)
    stub.answer("GET", r"/api/text", body=b"plain text\n", headers={"Content-Type": "text/plain"})
    stub.answer("GET", r"/api/none", body=b"")
    stub.answer("GET", r"/proxy/network/dl/backup/9\.unf", body=JPEG)
    stub.answer("GET", r"/api2/json/nodes/a/storage/b/file-restore/download", body=JPEG)
    stub.answer("GET", r"/api/v1/developer/system/static/a/b\.mp4", body=JPEG, headers={"Content-Type": "video/mp4"})

    # --- open: the bytes, the type and size ---
    gw = gateway(unvr("downloads: open"))
    ok, r = got(gw, "unvr", "GET", SNAP, "--binary")
    check("open: a picture comes back byte for byte", ok, r)
    check("... its type and size on stderr", r[2] == f"image/jpeg, {len(JPEG)} bytes\n", r)
    check("... and in its one audit line, with no more of the type than its first part",
          r[3].count("event=") == 1 and f"status=200 size={len(JPEG)} type=image/jpeg\n" in r[3], r)
    check("... asked for as any type, not JSON", stub.requests[-1]["headers"].get("accept") == "*/*", stub.requests[-1])
    ok, r = got(gw, "unvr", "--binary", "--raw", "--", "GET", SNAP + "?highQuality=true")
    check("open: a query string goes; --raw says nothing on stderr; the option may come first", ok and r[2] == "", r)
    check("... the query isn't in the audit line", "highQuality" not in r[3] and "path=" + SNAP + "?" in r[3], r)
    check("open: the path without its leading / too", *got(gw, "unvr", "GET", SNAP[1:], "--binary"))
    rc, out, err, audit = gw.run("check", stub=stub)
    check("check: says where downloads are open", "downloads open: unvr: " in out, out)

    # --- without --binary ---
    rc, out, err, audit = gw.run("unvr", "GET", SNAP, stub=stub)
    check("no --binary: a clear error, exit 1, no traceback, nothing on stdout",
          rc == 1 and out == "" and "NotText: HTTP 200: the answer isn't text (image/jpeg," in err and "--binary" in err
          and "The call was sent" in err and "Traceback" not in err and "status=error:NotText" in audit, (rc, out, err, audit))

    # --- no downloads: line is open, within what the call may do anyway ---
    plain = gateway(unvr())
    check("no downloads: line: a picture comes back", *got(plain, "unvr", "GET", SNAP, "--binary"))
    check("... for the admin role too", *got(plain, "unvr", "GET", SNAP, "--binary", role="admin"))
    check("... a write is still refused, nothing sent: the target stays read-only",
          *refused(plain, "unvr", "POST", "/export", "--binary", where="writes", want="read-only"))
    check("... check says so", "downloads open: unvr: " in plain.run("check", stub=stub)[1])

    # --- none is off, whoever asks ---
    for text in ("downloads: none", "downloads: 'none'", "writes: open\ndownloads: none"):
        gw = gateway(unvr(text))
        for role in ("agent", "admin"):
            check(f"{text!r}: refused, nothing sent, role {role}; it says what to change", *refused(
                gw, "unvr", "GET", SNAP, "--binary", want="Take the line out to allow files", role=role))
        for more in (("{}",), ("not json",), ("{}", "x")):
            check(f"{text!r}: ... that refusal too with words it can't have: {more}", *refused(
                gw, "unvr", "GET", SNAP, *more, "--binary", want="Take the line out"))
        rc = gw.run("unvr", "GET", "/api/text", stub=stub)[0]
        check(f"{text!r}: a call without --binary isn't refused; check lists nothing", rc in (0, 1)
              and "downloads open" not in gw.run("check", stub=stub)[1])
    check("rules: [] is off", *refused(gateway(unvr("downloads: {rules: []}")), "unvr", "GET", SNAP, "--binary"))

    # --- rules ---
    gw = gateway(unvr("""\
        downloads:
          rules:
            - {method: GET, path: '/proxy/protect/integration/v1/cameras/{id}/snapshot', match: {id: 'ab[a-z]'}, query: [highQuality]}
        """))
    check("rules: the path they name", *got(gw, "unvr", "GET", SNAP, "--binary"))
    check("rules: a query parameter they name", *got(gw, "unvr", "GET", SNAP + "?highQuality=true", "--binary"))
    for q in ("?width=1", "?highQuality=1&width=1", "?high%51uality=1", "?width"):
        check(f"rules: {q} refused", *refused(gw, "unvr", "GET", SNAP + q, "--binary", want="query parameter"))
    check("rules: ; in a query refused", *refused(gw, "unvr", "GET", SNAP + "?highQuality=1;width=1", "--binary", want="nor ;"))
    check("rules: another camera refused", *refused(gw, "unvr", "GET", SNAP.replace("abc", "xyz"), "--binary",
                                                    want="{id} isn't a value"))
    for p in ("/proxy/protect/integration/v1/nvrs", SNAP + "/"):
        check(f"rules: {p} refused", *refused(gw, "unvr", "GET", p, "--binary"))
    for p in (SNAP.replace("abc", ".."), SNAP.replace("abc", "."), "/" + SNAP):   # not even a read
        check(f"rules: {p} refused, as a write", *refused(gw, "unvr", "GET", p, "--binary", where="writes"))
    check("rules: another method refused", *refused(gw, "unvr", "DELETE", SNAP, "--binary", where="writes"))
    check("rules: the admin role isn't limited by them",
          *got(gateway(unvr("downloads: {rules: [GET /x]}")), "unvr", "GET", SNAP, "--binary", role="admin"))
    two = writes.resolve_downloads(writes.Spec(rules=[writes.download_rule("GET /a"), writes.download_rule(
        {"method": "GET", "path": "/b", "roles": ["nightly"]})]), {"agent", "nightly"}, "agent")
    check("rules: only the roles they name, the caller role when they name none",
          [two.refusal("GET", p, r) is None for p, r in (("/a", "agent"), ("/a", "nightly"), ("/b", "agent"), ("/b", "nightly"))]
          == [True, False, False, True])

    # --- a download that counts as a write needs both ---
    udm = lambda more: f"  udm:\n    type: unifi-network\n    url: {U}\n" + textwrap.indent(textwrap.dedent(more), "    ")
    B = "/proxy/network/dl/backup/9.unf"
    check("a backup file: downloads: alone isn't enough", *refused(gateway(udm("downloads: open")), "udm", "GET", B,
                                                                   "--binary", where="writes"))
    check("... nor no downloads: line, which is open", *refused(gateway(udm("")), "udm", "GET", B, "--binary",
                                                               where="writes"))
    check("... nor writes: with downloads: none", *refused(gateway(udm("writes: open\ndownloads: none")),
                                                           "udm", "GET", B, "--binary"))
    ok, r = got(gateway(udm("writes: open")), "udm", "GET", B, "--binary")
    check("writes: open and no downloads: line: it goes, with a write's start line", ok and "status=start" in r[3], r)
    ok, r = got(gateway(udm("writes: {rules: ['GET /proxy/network/dl/backup/{f}']}\n"
                            "downloads: {rules: ['GET /proxy/network/dl/backup/{f}']}")), "udm", "GET", B, "--binary")
    check("... both: it goes, with a write's start line before it", ok and "status=start" in r[3]
          and r[3].index("status=start") < r[3].index("status=200"), r)
    hass = lambda more: f"  hass:\n    type: home-assistant\n    url: {U}\n" + textwrap.indent(textwrap.dedent(more), "    ")
    gw = gateway(hass("writes: open\ndownloads: open"))
    check("a POST with a body can return a file", *got(gw, "hass", "POST", "/export", "@-", "--binary", stdin='{"a": 1}'))
    check("... its body arrived as JSON", json.loads(stub.requests[-1]["body"]) == {"a": 1}
          and stub.requests[-1]["headers"].get("content-type") == "application/json", stub.requests[-1])
    check("a text file comes back as it is, no newline added", *got(gw, "hass", "GET", "/text", "--binary", data=b"plain text\n"))
    ok, r = got(gw, "hass", "GET", "/none", "--binary", data=b"")
    check("an empty file, with no content type", ok and r[2] == "none, 0 bytes\n", r)

    # --- UniFi Access: its own gate and pin; Proxmox VE: a node that's down ---
    acc = lambda pin: f"  access:\n    type: unifi-access\n    url: {U}\n    cert_sha256: {pin}\n    downloads: open\n"
    check("UniFi Access: a file, through its pinned certificate",
          *got(gateway(acc(stub.cert_sha256)), "access", "GET", "/system/static/a/b.mp4", "--binary"))
    k = len(stub.requests)
    rc, out, err, audit = gateway(acc("0" * 64)).run("access", "GET", "/system/static/a/b.mp4", "--binary", stub=stub, binary=True)
    check("... and not through another one", rc == 1 and out == b"" and "not the pinned certificate" in err
          and len(stub.requests) == k, (rc, out[:80], err))
    ok, r = got(gateway(f"  pve:\n    type: proxmox-ve\n    url: ['https://127.0.0.1:1', '{U}']\n    downloads: open\n"),
                "pve", "GET", "/nodes/a/storage/b/file-restore/download?volume=x&filepath=y", "--binary")
    check("Proxmox VE: the next node when one is down, said on stderr", ok and "trying next" in r[2], r)

    # --- errors, the cap, an answer cut short ---
    stub.answer("GET", r"/api/denied", status=403, body={"message": "no"})
    rc, out, err, audit = gw.run("hass", "GET", "/denied", "--binary", stub=stub, binary=True)
    check("the device's error: exit 1, on stderr only", rc == 1 and out == b"" and err.startswith("HTTP 403\n")
          and '"message": "no"' in err and "status=403" in audit and "size=" not in audit, (rc, out, err, audit))
    chunked = lambda b: b"".join(b"%x\r\n%s\r\n" % (len(b[i:i + 50000]), b[i:i + 50000]) for i in range(0, len(b), 50000))
    big = b"\xff" * (MIB + 10)
    stub.answer("GET", r"/api/big", body=big)
    stub.answer("GET", r"/api/bigchunked", body=chunked(big) + b"0\r\n\r\n", headers={"Transfer-Encoding": "chunked"})
    stub.answer("GET", r"/api/fits", body=big[:MIB])
    capped = gateway(hass("downloads: open"), ", max_download_mib: 1")
    rc, out, err, audit = capped.run("hass", "GET", "/big", "--binary", stub=stub, binary=True)
    check("over the cap, its size known: not a byte passed on", rc == 1 and out == b"" and "DownloadStopped" in err
          and "max_download_mib" in err and "status=error:DownloadStopped size=0" in audit, (rc, len(out), err, audit))
    rc, out, err, audit = capped.run("hass", "GET", "/bigchunked", "--binary", stub=stub, binary=True)
    check("over the cap, its size not known: stopped at the cap, exit 1, stderr says incomplete",
          rc == 1 and 0 < len(out) <= MIB and "incomplete" in err and f"size={len(out)} " in audit, (rc, len(out), err, audit))
    check("exactly the cap goes", *got(capped, "hass", "GET", "/fits", "--binary", data=big[:MIB]))
    small = gateway(hass("downloads: open"), ", max_response_mib: 1")
    check("max_response_mib doesn't limit a download", *got(small, "hass", "GET", "/big", "--binary", data=big))
    check("... chunked too", *got(small, "hass", "GET", "/bigchunked", "--binary", data=big))
    check("max_download_mib: 0 is no limit", *got(gateway(hass("downloads: open"), ", max_download_mib: 0"), "hass", "GET",
                                                  "/big", "--binary", data=big))
    stub.answer("GET", r"/api/cut", body=JPEG, headers={"Content-Length": str(len(JPEG) + 5), "Connection": "close"})
    stub.answer("GET", r"/api/cutchunked", body=chunked(JPEG), headers={"Transfer-Encoding": "chunked", "Connection": "close"})
    for p in ("/cut", "/cutchunked"):
        rc, out, err, audit = gw.run("hass", "GET", p, "--binary", stub=stub, binary=True)
        check(f"{p}: the connection cut part-way: exit 1, stderr says incomplete, the audit line has what came",
              rc == 1 and JPEG.startswith(out) and "incomplete" in err and "Traceback" not in err
              and f"status=error:DownloadStopped size={len(out)} " in audit, (rc, len(out), err, audit))

    stub.answer("GET", r"/api/unsized", body=JPEG, headers={"Content-Length": None})
    for more in ((), ("--raw",)):
        ok, r = got(gw, "hass", "GET", "/unsized", "--binary", *more)
        check(f"no size and no chunks: it goes, and stderr says it can't be checked {more}",
              ok and "didn't say how big the file is" in r[2], r)
    ok, r = got(small, "hass", "GET", "/bigchunked", "--binary", data=big)
    check("... not said when the end is marked", ok and "how big" not in r[2], r)
    # --- one that never ends: stopped once the time for a whole file is over, however little comes at a time ---
    def endless():
        end = time.monotonic() + 30
        while time.monotonic() < end:
            yield b"x" * 10
            time.sleep(0.1)
    stub.answer("GET", r"/api/endless", body=endless, headers={"Content-Length": None})
    slow = gateway(hass("downloads: open"))
    src = os.path.join(slow.dir, "lib", "labgate", "http.py")
    with open(src) as f:
        text = f.read()
    check("(the time to shorten is there)", "\nDOWNLOAD_TOTAL = 3600 " in text)
    with open(src, "w") as f:   # this gateway's own copy
        f.write(text.replace("\nDOWNLOAD_TOTAL = 3600 ", "\nDOWNLOAD_TOTAL = 2 "))
    began = time.monotonic()
    rc, out, err, audit = slow.run("hass", "GET", "/endless", "--binary", stub=stub, binary=True)
    check("a file that never ends is stopped: exit 1, stderr says incomplete, the audit line has what came",
          rc == 1 and 0 < len(out) < 1000 and time.monotonic() - began < 15 and "incomplete" in err
          and "Traceback" not in err and f"status=error:DownloadStopped size={len(out)} " in audit, (rc, len(out), err, audit))
    check("... within the time, a file goes as before", *got(slow, "hass", "GET", "/unsized", "--binary"))
    rfd, wfd = os.pipe()
    os.close(rfd)
    rc, out, err, audit = gw.run("hass", "GET", "/big", "--binary", stub=stub, binary=True, stdout=wfd)
    os.close(wfd)
    check("the client gone: exit 1, no traceback, the audit line says so", rc == 1 and "the client stopped reading" in err
          and "Traceback" not in err and "status=error:DownloadStopped size=0" in audit, (rc, err, audit))

    # --- --binary where it means nothing: usage, nothing sent ---
    k = len(stub.requests)
    for args in (("hass", "GET", "/text", "--binary", "--jq", "."), ("hass", "GET", "/text", "--binary", "--max", "5"),
                 ("hass", "HEAD", "/text", "--binary"), ("hass", "ws", '{"type":"get_states"}', "--binary"),
                 ("help", "--binary"), ("check", "--binary"), ("hass", "--binary"), ("nope", "GET", "/", "--binary")):
        rc, out, err, audit = gw.run(*args, stub=stub, binary=True)
        check(f"usage: {' '.join(args)}", rc == 2 and out == b"" and "--binary" in err and "reason=bad-binary" in audit
              and len(stub.requests) == k, (rc, out[:80], err, audit))
    # It's posted, so adding --binary never silences what would have been posted without it
    check("bad-binary is posted, with exit 2", "bad-binary" in policy.SECURITY_REFUSALS
          and "bad-binary" in policy.USAGE_REASONS)
    for args in (("--slack-flush", "--binary"), ("--raw", "--fetch-secrets", "--binary"), ("setkey", "HASS_TOKEN", "--binary"),
                 ("hass", "FOO", "/x", "--binary"), ("hass", "DELETE", "/x", "--binary", "--max", "5")):
        rc, out, err, audit = gw.run(*args, stub=stub, binary=True)
        reason = re.search(r"reason=(\S+)", audit)
        check(f"still a posted refusal: {' '.join(args)}", rc in (2, 3) and len(stub.requests) == k and reason
              and reason[1] in policy.SECURITY_REFUSALS, (rc, err, audit))
    rc, out, err, audit = gw.run("hass", "GET", "--", "--binary", stub=stub)
    check("after -- it's a path like any other word", rc == 1 and stub.requests[-1]["path"] == "/api/--binary", (rc, err))

    # --- help and classify ---
    def access(gw, name, role="agent"):
        doc = json.loads(gw.run("help", "--json", stub=stub, role=role)[1])
        return next(t for t in doc["targets"] if t["name"] == name)["access"]
    off = gateway(unvr("downloads: none"))
    check("help --json: downloads: none, no downloads key", "downloads" not in access(off, "unvr")
          and "downloads" not in access(off, "unvr", "admin"))
    a = access(plain, "unvr")
    check("help --json: no downloads: line is open", a.get("downloads") == {"flag": "--binary", "mode": "open"}
          and a["writes"]["mode"] == "none", a)
    sys.path.insert(0, os.path.join(REPO, "mcp"))
    import labgate_mcp
    def tools(gw):
        doc = labgate_mcp.parse_help(json.loads(gw.run("help", "--json", stub=stub)[1]))
        return {t.name for t in labgate_mcp.build_tools(doc) if "_fetch" in t.name}
    check("the MCP adapter: a fetch tool for reads alone on a read-only target, none with downloads: none",
          (tools(plain), tools(off)) == ({"gw_unvr_fetch"}, set()), (tools(plain), tools(off)))
    check("help --json: open", access(gw, "hass").get("downloads") == {"flag": "--binary", "mode": "open"})
    ruled = gateway(unvr("""\
        downloads:
          rules:
            - {method: GET, path: '/proxy/protect/integration/v1/cameras/{id}/snapshot', query: [highQuality]}
        """))
    d = access(ruled, "unvr").get("downloads")
    check("help --json: rules, as a regex the path matches, with their query", d and d["mode"] == "allowlist"
          and re.fullmatch(d["allow"][0]["path"], SNAP) and d["allow"][0]["methods"] == ["GET"]
          and d["allow"][0]["query"] == ["highQuality"], d)
    check("help --json: open for the admin role", access(ruled, "unvr", "admin").get("downloads", {}).get("mode") == "open")
    out = ruled.run("help", stub=stub)[1]
    check("help: a line for each rule", "  downloads: GET " in out and "(query: highQuality)" in out, out)
    def verdict(gw, *args):
        return json.loads(gw.run("classify", *args, stub=stub)[1])
    check("classify --binary: no downloads: line allows a read, not a write; none allows neither",
          [verdict(g, "unvr", m, SNAP, "--binary")["allowed"] for g in (plain, off) for m in ("GET", "POST")]
          == [True, False, False, False])
    check("classify --binary: allowed", verdict(ruled, "unvr", "GET", SNAP, "--binary")["allowed"] is True)
    v = verdict(ruled, "unvr", "GET", "/x", "--binary")
    check("classify --binary: a read outside the rules isn't", v["allowed"] is False and v["effect"] == "read"
          and "downloads" in v["why"], v)
    check("classify --binary takes --jq", gw.run("classify", "hass", "GET", "/x", "--binary", "--jq", ".allowed",
                                                 stub=stub)[:2] == (0, "true\n"))
    check("classify without it: as before", verdict(ruled, "unvr", "GET", "/x")["allowed"] is True)
    check("classify --binary: HEAD", verdict(ruled, "unvr", "HEAD", SNAP, "--binary")["allowed"] is False)

    # --- a role nothing has, while a plugin is left out: a warning, not a refusal ---
    left = gateway(unvr("downloads: {rules: [{method: GET, path: /x, roles: [nightly]}]}"))
    with open(os.path.join(left.dir, "lib", "plugins", "zz.py"), "w") as f:
        f.write("raise RuntimeError('on import')\n")
    os.chmod(f.name, 0o644)
    out = left.run("check", stub=stub)[1]
    check("check: warns about a role in downloads: that nothing has", "WARNING: targets.unvr.downloads names role nightly"
          in out, out)

    # --- lines that can't be used refuse every call ---
    known = "open, none (no files), or rules: lines"
    for text in ("downloads: yes", "downloads: [GET /x]", "downloads:", "downloads: off", "downloads: ''",
                 "downloads: null", "downloads: [none]"):   # nothing unclear is taken for open
        rc, out, err, audit = gateway(unvr(text)).run("unvr", "GET", SNAP, "--binary", stub=stub, binary=True)
        check(f"bad config: {text}", rc == 3 and out == b"" and "reason=bad-config" in audit and known in str(err),
              (rc, err))
    for text, want in (("downloads: {rules: }", "a list"), ("downloads: {presets: [a]}", "unknown key"),
                       ("downloads: {rules: GET /x}", "a list"), ("downloads: {rules: [HEAD /x]}", "HEAD"),
                       ("downloads: {rules: [GET x]}", "starts with /"), ("downloads: {rules: ['GET /x?y=1']}", "query string"),
                       ("downloads: {rules: [{method: GET, path: /x, body: [a]}]}", "unknown key body"),
                       ("downloads: {rules: [{method: GET, path: /x, query: a}]}", ".query"),
                       ("downloads: {rules: [{method: GET, path: /x, roles: admin}]}", "isn't limited by downloads:"),
                       ("downloads: {rules: [{method: GET, path: /x, roles: nobody}]}", "isn't one this gateway has"),
                       ("writes: {rules: [{method: PUT, path: /x, query: a}]}", ".query")):
        bad = gateway(unvr(text))
        rc, out, err, audit = bad.run("unvr", "GET", "/x", stub=stub)
        check(f"bad config: {text}", rc == 3 and "reason=bad-config" in audit and want in err
              and re.search(r"labgate\.yaml:\d+: ", err), (rc, err))
    for v in ("-1", "100000", "lots"):
        rc, out, err, audit = gateway(unvr(), f", max_download_mib: {v}").run("unvr", "GET", "/x", stub=stub)
        check(f"bad config: max_download_mib: {v}", rc == 3 and "max_download_mib: a whole number" in err, (rc, err))

# --- every downloads: example in the docs loads, and allows the calls beside it ----------------------------------------
examples = []
for f in sorted([os.path.join(REPO, "README.md")] + glob.glob(os.path.join(REPO, "docs", "*.md"))):
    for block in re.findall(r"^ *```yaml\n(.*?)^ *```", open(f).read(), re.M | re.S):
        if re.search(r"^\s*downloads:", block, re.M):
            examples.append((os.path.basename(f), block))
check("the docs have downloads: examples", len(examples) >= 5, len(examples))
allowed = {}   # {target: [Downloads, …]}
for name, block in examples:
    text = textwrap.dedent(block)
    if not re.search(r"^(targets|gateway):", text, re.M):
        text = "targets:\n" + textwrap.indent(text, "  ")
    try:
        cfg = config.parse(text, name)
        for t in cfg.targets.values():
            if t.downloads is not None:
                allowed.setdefault(t.name, []).append((writes.resolve_downloads(t.downloads, {"agent"}, "agent"),
                                                       writes.resolve(t.writes, {}, {"agent"}, "agent", ws=True)))
        ok, why = True, None
    except (config.ConfigError, writes.RuleError) as e:
        ok, why = False, e
    check(f"{name}'s example loads: {text.split(chr(10))[1].strip()}", ok, why)
# The calls the docs give for them (docs/devices.md's Files sections), and one each that must stay refused
CALLS = {"unifi-protect": (SNAP, "/proxy/protect/integration/v1/cameras/abc/rtsps-stream"),
         "home-assistant": ("/camera_proxy/camera.driveway", "/camera_proxy/camera.bedroom"),
         "proxmox-ve": ("/nodes/pve-a/storage/backups/file-restore/download?volume=v&filepath=Lw==",
                        "/nodes/pve-a/storage/other/file-restore/download?volume=v&filepath=Lw=="),
         "proxmox-backup": ("/admin/datastore/store1/download-decoded?backup-type=vm&backup-id=101&backup-time=1&file-name=client.log.blob",
                            "/admin/datastore/store2/download-decoded?backup-type=vm&backup-id=101&backup-time=1&file-name=x"),
         "unifi-access": ("/system/static/activities_resource/thumbnail/1_a.jpg", "/credentials/qr_codes/download/x"),
         "frigate": ("/driveway/latest.jpg", "/bedroom/latest.jpg"),
         "unifi-network": ("/proxy/network/dl/backup/9.unf", "/proxy/network/api/x")}
for t, (yes, no) in CALLS.items():
    d = allowed.get(t, [])
    check(f"the docs' {t} example allows its call", any(x.refusal("GET", yes, "agent") is None for x, _ in d), len(d))
    check(f"... and not {no}", all(x.refusal("GET", no, "agent") for x, _ in d))
check("the docs' unifi-network example has the writes: rule its call needs too",
      any(w.refusal("GET", CALLS["unifi-network"][0], None, "agent") is None for _, w in allowed.get("unifi-network", [])))

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
