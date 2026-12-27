#!/usr/bin/env bash
# Uploads (docs/design.md "Uploads: sending a file"): end to end through labgate-api installed on its own
# (tests/stubhttp.py's Gateway) against one stub HTTPS device. A form and a raw body arrive byte for byte, with their
# length and never chunked; several files from one stdin; writes: decides (absent, open, files:, body:, values:, raw);
# the size cap; too few or too many bytes on stdin break the request off; a node that's down, and a device that hangs up
# part-way (never sent twice); the audit line; options that can't be used; help --json, help and classify.
# No network beyond 127.0.0.1. Needs python3-yaml and openssl. Run: tests/test-labgate-uploads.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 600 python3 -I - "$PWD" "$T" <<'PY'
import email.parser, email.policy, json, os, re, socket, ssl, sys, textwrap, threading, time
sys.dont_write_bytecode = True
REPO, T = sys.argv[1:3]
sys.path.insert(0, os.path.join(REPO, "tests"))
sys.path.insert(0, os.path.join(REPO, "lib"))
import stubhttp
from labgate import plugins, policy, uploads
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:600]}"))
    fails += 0 if cond else 1

SECRETS = {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s-pve", "HASS_TOKEN": "tok-hass"}
n = 0
def gateway(more, url, extra="", typ="proxmox-ve", name="pve", plugins=False):
    global n
    n += 1
    return stubhttp.Gateway(os.path.join(T, f"gw{n}"), f"gateway: {{name: gw{extra}}}\nnotify: none\ntargets:\n  {name}:\n"
                            f"    type: {typ}\n    url: {url}\n" + textwrap.indent(textwrap.dedent(more), "    "),
                            SECRETS, plugins=plugins)

def form_of(req):
    """A recorded multipart request as [(field, file name or None, content type or None, bytes)], by Python's own parser."""
    m = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + req["headers"]["content-type"].encode() + b"\r\n\r\n" + req["body"])
    return [(p.get_param("name", header="content-disposition"), p.get_filename(),
             p["content-type"] and p.get_content_type(), p.get_payload(decode=True)) for p in m.iter_parts()]

ISO = bytes(range(256)) * 1000 + b"\r\n--\x00\r\n"   # 256 KB: several chunks, not text
P = "/nodes/a/storage/local/upload"
SENT = "/api2/json" + P
FILE = f"filename=my disk.iso:{len(ISO)}"
RULES = """\
    writes:
      rules:
        - {method: POST, path: '/nodes/{node}/storage/local/upload', files: [filename], body: [content],
           values: {content: iso, filename: '.*[.]iso'}}
        - {method: POST, path: /raw, files: raw}
        - {method: POST, path: /json, body: [content]}
    """

with stubhttp.Stub() as stub:
    U = stub.url
    stub.answer("POST", SENT, body={"data": "UPID:a:1"})
    for p in ("raw", "json", "two"):
        stub.answer("POST", f"/api2/json/{p}", body={"data": {"at": p}})

    def run(gw, *args, data=ISO, role="agent"):
        k = len(stub.requests)
        rc, out, err, audit = gw.run(*args, stub=stub, role=role, binary=True, stdin=data)
        return rc, out.decode(), err, audit, stub.requests[k:]

    def refused(gw, *args, want="", reason="not-allowed", rc=3, **kw):
        r = run(gw, *args, **kw)
        return r[0] == rc and not r[4] and r[1] == "" and f"reason={reason}" in r[3] and want in r[2], r

    gw = gateway(RULES, U)
    FORM = ("pve", "POST", P, "--form-field", "content=iso", "--form-file", FILE)

    # --- what arrives ---
    r = run(gw, *FORM)
    ok = r[0] == 0 and len(r[4]) == 1
    check("a form: sent once, the device's answer back", ok and r[1] == "UPID:a:1\n", r[:4])
    check("... its fields and file byte for byte, the text field first",
          ok and form_of(r[4][0]) == [("content", None, None, b"iso"),
                                      ("filename", "my disk.iso", "application/octet-stream", ISO)])
    h = r[4][0]["headers"] if ok else {}
    check("... with its length, not chunked (Proxmox VE refuses that), and the credential",
          h.get("content-length") == str(len(r[4][0]["body"])) and "transfer-encoding" not in h
          and "s-pve" in h.get("authorization", ""), h)
    check("... Content-Disposition is each part's first header, as Proxmox VE's parser needs",
          ok and re.match(rb'--(\w+)\r\nContent-Disposition: form-data; name="content"\r\n\r\niso\r\n--\1\r\n'
                          rb'Content-Disposition: form-data; name="filename"; filename="my disk.iso"\r\n', r[4][0]["body"]))
    check("... a start line first, then the file's name and size in the result line",
          "status=start" in r[3] and re.search(rf"status=200 file=my_disk\.iso size={len(ISO)}\n", r[3]), r[3])
    r = run(gw, "pve", "POST", "/raw", "--upload", str(len(ISO)), "--upload-type", "image/png", "--jq", ".at")
    check("a raw body: the bytes alone, with the type given; --jq still works", r[0] == 0 and r[1] == '"raw"\n'
          and r[4][0]["body"] == ISO and r[4][0]["headers"]["content-type"] == "image/png", r[:4])
    check("... its audit line has the size, no name", f"status=200 size={len(ISO)}\n" in r[3], r[3])
    opened = gateway("writes: open", U)
    r = run(opened, "pve", "POST", "/two", "--form-file", "key=k.pem:3:text/plain", "--form-file", "cert=c.pem:70000",
            data=b"KEY" + b"c" * 70000)
    check("two files from one stdin", r[0] == 0 and form_of(r[4][0]) == [("key", "k.pem", "text/plain", b"KEY"),
                                                                       ("cert", "c.pem", "application/octet-stream", b"c" * 70000)], r[:4])
    check("... both named in the audit line", "file=k.pem,c.pem size=70003" in r[3], r[3])
    r = run(opened, "pve", "POST", "/raw", "--upload", "0", data=b"")
    check("an empty file goes", r[0] == 0 and r[4][0]["body"] == b"", r[:4])

    # --- writes: decides ---
    check("no writes: line: refused, nothing sent", *refused(gateway("", U), *FORM, want="read-only"))
    check("... from the admin role too, so an upgrade opens nothing", *refused(gateway("", U), *FORM, role="admin",
                                                                             want="takes no files"))
    check("... and where rules have no files:", *refused(gateway("writes: {rules: [POST /json]}", U), *FORM, role="admin",
                                                         want="takes no files"))
    check("... whose JSON writes still go", run(gateway("", U), "pve", "POST", "/json", "{}", role="admin")[0] == 0)
    check("with a files: rule, admin isn't limited to it", run(gw, "pve", "POST", "/two", "--upload", str(len(ISO)),
                                                               role="admin")[0] == 0)
    check("a rule with body: and no files: never allows a form", *refused(
        gw, "pve", "POST", "/json", "--form-field", "content=iso", "--form-file", FILE, want="no file (files:)"))
    check("... nor a raw body", *refused(gw, "pve", "POST", "/json", "--upload", "5", want="no file (files:)"))
    check("a rule with files: never allows JSON", *refused(gw, "pve", "POST", P, '{"content": "iso"}', want="sends none"))
    check("... nor no body", *refused(gw, "pve", "POST", P, want="sends none"))
    check("another file field", *refused(gw, "pve", "POST", P, "--form-field", "content=iso", "--form-file", "x=a.iso:1",
                                         want="file field x"))
    check("another text field", *refused(gw, *FORM, "--form-field", "node=b", want="form field node"))
    check("a text field's value", *refused(gw, "pve", "POST", P, "--form-field", "content=vztmpl", "--form-file", FILE,
                                           want="content isn't a value"))
    check("a text field values: needs", *refused(gw, "pve", "POST", P, "--form-file", FILE, want="no content"))
    check("a file's name", *refused(gw, "pve", "POST", P, "--form-field", "content=iso", "--form-file", "filename=a.img:5",
                                    want="filename isn't a value"))
    check("a raw body where a form is allowed", *refused(gw, "pve", "POST", P, "--upload", "5", want="not a raw body"))
    for ctype in ("application/json", "text/json", "application/x-json", "text/x-json", "application/x-ndjson",
                  "application/ndjson", "application/vnd.api+json", "Application/JSON",
                  "application/x-www-form-urlencoded", "multipart/form-data", "MULTIPART/mixed"):
        raw = ("pve", "POST", "/raw", "--upload", str(len(ISO)), "--upload-type", ctype)
        check(f"files: raw refuses {ctype}, which the rule can't check", *refused(gw, *raw, want="is for parameters"))
        for who, g, role in (("writes: open", opened, "agent"), ("admin", gw, "admin")):
            r = run(g, *raw, role=role)
            check(f"... {who} may send it", r[0] == 0 and r[4][0]["headers"]["content-type"] == ctype, r[:4])
    for ctype in ("application/octet-stream", "image/svg+xml", "application/jsonx"):
        check(f"files: raw takes {ctype}", run(gw, "pve", "POST", "/raw", "--upload", str(len(ISO)), "--upload-type",
                                               ctype)[0] == 0)
    check("a form where a raw body is allowed", *refused(gw, "pve", "POST", "/raw", "--form-file", "a=b:5", want="not a form"))
    asks = gateway("writes: {rules: [{method: POST, path: /raw, files: raw, query: [name]}]}", U)
    r = run(asks, "pve", "POST", "/raw?name=s3cret", "--upload", str(len(ISO)))
    check("a files: rule with query:: the start and result lines name the parameter, never its value",
          r[0] == 0 and r[3].count("path=/raw?name_… ") == 2 and "s3cret" not in r[3], r[:4])
    check("a query string without query:", *refused(gw, "pve", "POST", P + "?content=x", *FORM[3:], want="query"))
    capped = gateway("writes: open", U, ", max_upload_mib: 1")
    MIB = 1024 * 1024
    check("over the cap: refused, nothing sent", *refused(capped, "pve", "POST", "/raw", "--upload", str(MIB + 1),
                                                          want="max_upload_mib"))
    check("exactly the cap goes", run(capped, "pve", "POST", "/raw", "--upload", str(MIB), data=b"x" * MIB)[0] == 0)
    r = run(gateway("writes: open", U, ", max_upload_mib: 0"), "pve", "POST", "/raw", "--upload", str(2 * MIB), data=b"x" * 2 * MIB)
    check("0 is no cap", r[0] == 0, r[:4])

    # --- the wrong number of bytes: the device never gets a whole request ---
    for what, data, want in (("fewer", ISO[:-1], "stdin ended after"), ("no", b"", "stdin ended after 0 of"),
                             ("more", ISO + b"x", "stdin has more than")):
        k = len(stub.requests)
        r = run(gw, *FORM, data=data)
        end = time.monotonic() + 10   # the stub records it once it sees the connection close
        while len(stub.requests) == k and time.monotonic() < end:
            time.sleep(0.05)
        whole = [q for q in stub.requests[k:] if len(q["body"]) >= int(q["headers"]["content-length"])]
        size = re.search(r"status=error:UploadStopped file=my_disk\.iso size=(\d+)\n", r[3])
        check(f"{what} bytes than said: exit 1, broken off, said so, no traceback", r[0] == 1 and r[1] == "" and want in r[2]
              and "Traceback" not in r[2] and len(stub.requests) == k + 1 and not whole and size and int(size[1]) < len(ISO), r[:4])

    # --- the device's side ---
    two = gateway(RULES, f"['https://127.0.0.1:1', '{U}']")
    r = run(two, *FORM)
    check("the next node when one is down, the file whole", r[0] == 0 and "trying next" in r[2]
          and form_of(r[4][0])[1][3] == ISO, r[:4])
    stub.answer("POST", SENT, status=403, body={"message": "Permission check failed"})
    r = run(gw, *FORM)
    check("the device's error: exit 1, its text shown, its status logged", r[0] == 1 and "HTTP 403" in r[2]
          and "Permission check failed" in r[1] and "status=403 file=" in r[3], r[:4])
    stub.answer("POST", SENT, body={"data": 1})

    # A device that takes the headers and some of the body, then hangs up: never sent again to the next node
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(stub._dir, "server.pem"), os.path.join(stub._dir, "server.key"))
    srv = socket.create_server(("127.0.0.1", 0))
    def hang_up():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1000)
            except OSError:
                pass
    threading.Thread(target=hang_up, daemon=True).start()
    big = b"x" * (8 * MIB)   # more than the sockets hold, so the sender notices
    r = run(gateway("writes: open", f"['https://127.0.0.1:{srv.getsockname()[1]}', '{U}']"), "pve", "POST", "/raw",
            "--upload", str(len(big)), data=big)
    srv.close()
    check("a device that hangs up part-way: exit 1, says it may have part of it, and no other node is tried",
          r[0] == 1 and "may have received" in r[2] and "Traceback" not in r[2] and not r[4]
          and "status=error:UploadStopped" in r[3], r[:4])

    # --- options that can't be used: bad-upload, exit 2, posted, nothing sent ---
    F = ("--form-file", "a=b:5")
    for args in (("pve", "GET", "/x", *F), ("pve", "DELETE", "/x", *F), ("pve", "POST", "/x", "{}", *F), ("check", *F),
                 ("help", *F), ("nope", "POST", "/x", *F), ("classify", "pve", "POST", "/x", *F), ("pve", "POST", "/x", *F, "--binary"),
                 ("pve", "POST", "/x", *F, *F), ("pve", "POST", "/x", *F, "--form-field", "a=1"),
                 ("pve", "POST", "/x", *F, "--upload", "5"), ("pve", "POST", "/x", "--upload", "5", "--upload", "5"),
                 ("pve", "POST", "/x", *F, "--upload-type", "a/b"), ("pve", "POST", "/x", "--form-field", "a=1"),
                 ("pve", "POST", "/x", "--upload", "-1"), ("pve", "POST", "/x", "--upload", "@/etc/passwd"),
                 ("pve", "POST", "/x", "--upload", "5", "--upload-type", "a/b\r\nX: y"),
                 ("pve", "POST", "/x", *F, "--form-field", "b=1\r\nX: y"), ("pve", "POST", "/x", *F, "--form-field", 'b"=1'),
                 *(("pve", "POST", "/x", "--form-file", v) for v in (
                     "b:5", "a=b", "a=:5", "a=../b:5", "a=/etc/passwd:5", 'a=b"c:5', "a=b\r\nc:5", "a=b :5", "a= b:5", "a=.b:5",
                     "a=b:x", "a=b:5:text", "a=b:5:a/b;c=d", f"a={'b' * 151}:5"))):
        check(f"bad-upload: {args}"[:110], *refused(opened, *args, reason="bad-upload", rc=2))
    check("bad-upload: a value that isn't UTF-8", *refused(opened, "pve", "POST", "/x", *F, "--form-field", b"b=\xff",
                                                         reason="bad-upload", rc=2, want="UTF-8"))
    check("a plugin can't take an upload option", set(uploads.OPTIONS) <= plugins.CORE_OPTIONS)
    check("bad-upload is posted", "bad-upload" in policy.SECURITY_REFUSALS and "bad-upload" in policy.USAGE_REASONS)
    r = run(opened, "pve", "POST", "/x", "--form-file")
    check("an option without its value is usage", r[0] == 2 and "needs a value" in r[2] and not r[4], r[:4])
    hass = gateway("writes: open", U, typ="home-assistant", name="hass")
    check("a call that only reads takes no file (it would go unannounced)", *refused(
        hass, "hass", "POST", "/template", *F, reason="bad-upload", rc=2, want="only reads"))
    for v in ("-1", "100000", "lots"):
        check(f"bad config: max_upload_mib: {v}", *refused(gateway("", U, f", max_upload_mib: {v}"), "pve", "GET", "/x",
                                                           reason="bad-config", want="max_upload_mib: a whole number"))

    # --- help and classify ---
    def access(gw, role="agent"):
        return json.loads(gw.run("help", "--json", stub=stub, role=role)[1])["targets"][0]["access"]
    a = access(gw)
    up = a.get("uploads", {})
    check("help --json: uploads under a key of their own, with what each takes", up.get("mode") == "allowlist"
          and [(r.get("raw"), r.get("files"), r.get("body_keys")) for r in up["allow"]]
          == [(None, ["filename"], ["content"]), (True, None, None)] and re.fullmatch(up["allow"][0]["path"], P), up)
    check("... and not among writes' rules, where a client would send JSON", len(a["writes"]["allow"]) == 1
          and a["writes"]["allow"][0]["path"] == "/json", a["writes"])
    check("... open: mode open; a read-only target: no key", access(opened)["uploads"]["mode"] == "open"
          and "uploads" not in access(gateway("", U)) and access(gw, "admin")["uploads"]["mode"] == "open"
          and "uploads" not in access(gateway("", U), "admin"))
    only = access(gateway("writes: {rules: [{method: POST, path: /raw, files: raw}]}", U))
    check("... only upload rules: writes' mode is none", only["writes"] == {"mode": "none"} and "uploads" in only, only)
    out = gw.run("help", stub=stub)[1]
    check("help: a line for each", "upload allowed: POST" in out and "--form-file (file fields: filename) (form fields: content)" in out
          and "POST /raw --upload\n" in out, out)
    v = json.loads(gw.run("classify", "pve", "POST", P, stub=stub)[1])
    check("classify: a write the gateway allows, if what's sent fits", v["effect"] == "write" and v["allowed"], v)

# --- a client that stops sending: broken off after STDIN_TIMEOUT, however the file is sent --------------------------
uploads.STDIN_TIMEOUT = 0.3
def stalled(data, size, form=False):
    """(the bytes passed on, the UploadStopped) of a Stream whose stdin gives data and then nothing, never closed."""
    r, w = os.pipe()
    os.write(w, data)
    f = uploads.File("f" if form else "", "a.iso" if form else "", size, "image/png")
    got = b""
    try:
        for piece in uploads.Stream(uploads.Upload(not form, (f,), {}), fd=r):
            got += piece
    except uploads.UploadStopped as e:
        return got, e
    finally:
        os.close(r); os.close(w)
    return got, None
got, e = stalled(b"abc", 10)
check("stdin stalls part-way: broken off, saying how far it got", got == b"abc" and e is not None and e.size == 3
      and "nothing more came on stdin for 0.3 s: broken off after 3 of 10 bytes" in str(e), (got, e))
got, e = stalled(b"abc", 3)
check("stdin left open after the last byte: broken off before it's passed on", got == b"" and e is not None
      and "all 3 bytes came, but stdin wasn't closed for 0.3 s" in str(e), (got, e))
got, e = stalled(b"abc", 10, form=True)
check("... in a form: its end never sent, so the device can't take it for whole", b"abc" in got
      and not got.endswith(b"--\r\n") and e is not None and e.size == 3, (got, e))

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
