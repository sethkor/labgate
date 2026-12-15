#!/usr/bin/env bash
# shellcheck disable=SC2086,SC2329  # A && pass || fail is meant; the words are split on purpose
# hl udm backup / backups against a fake UDM: the backup waits past the
# usual 30 s, reports its file from a HEAD, never reads a .unf; backups lists automatic and on-demand files, newest
# first, and is a read (no Slack post). No network needed. Run: tests/test-labgate-udm-backup.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
cleanup() { [[ -n ${SERVER:-} ]] && kill "$SERVER" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# TLS with tests/stubhttp.py's test CA (device URLs are https only): hl trusts it by SSL_CERT_FILE
python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import stubhttp; stubhttp._make_certs(sys.argv[2])' \
  "$PWD/tests" "$T" || exit 1
cat > "$T/server.py" <<'EOF'
import http.server, json, ssl, sys
LOG, CERTS = sys.argv[1:3]
AUTO = [{"filename": "autobackup_9.9.9_20261026_0300_1.unf", "datetime": "2026-10-26T03:00:00Z", "size": 1000,
         "version": "9.9.9", "keep_forever": False},
        {"filename": "autobackup_9.9.9_20261026_2236_2.unf", "datetime": "2026-10-26T22:36:28Z", "size": 200,
         "version": "9.9.9", "keep_forever": True, "note": "before an upgrade"},
        {"filename": "autobackup_9.9.9_20261027_0300_3.unf", "datetime": "2026-10-27T03:00:00Z", "size": 1100,
         "version": "9.9.9", "keep_forever": False}]
class H(http.server.BaseHTTPRequestHandler):
    def log(self):
        with open(LOG, "a") as f:
            f.write(f"{self.command} {self.path} key={self.headers.get('X-API-KEY')}\n")
    def reply(self, code, obj=None, headers=()):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    def do_POST(self):
        self.log()
        cmd = json.loads(self.rfile.read(int(self.headers["Content-Length"]))).get("cmd")
        if self.path != "/proxy/network/api/s/default/cmd/backup":
            return self.reply(404)
        if cmd == "list-backups":
            return self.reply(200, {"meta": {"rc": "ok"}, "data": AUTO})
        if cmd == "backup":
            return self.reply(200, {"meta": {"rc": "ok"}, "data": [{"url": "/dl/backup/9.9.9.unf"}]})
        self.reply(400, {"meta": {"rc": "error", "msg": "api.err.UnknownCmd"}})
    def do_GET(self):
        self.log()
        if self.path == "/proxy/network/api/s/default/stat/sysinfo":
            return self.reply(200, {"data": [{"version": "9.9.9", "previous_version": "9.9.8"}]})
        self.reply(500, {"error": "a GET here would read a .unf"})
    def do_HEAD(self):
        self.log()
        if self.path == "/proxy/network/dl/backup/9.9.9.unf":
            # The fake's Content-Length is the empty body's; the real UDM sends the file's. Size is checked in-process.
            return self.reply(200, headers=[("Last-Modified", "Tue, 28 Oct 2026 03:58:30 GMT")])
        self.reply(404)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERTS + "/server.pem", CERTS + "/server.key")
s.socket = ctx.wrap_socket(s.socket, server_side=True)
print(s.server_port, flush=True)
s.serve_forever()
EOF
coproc SRV { exec python3 -I "$T/server.py" "$T/requests.log" "$T"; }
SERVER=$SRV_PID
read -r PORT <&"${SRV[0]}"

# udm's URL is labgate.yaml's (a device URL's only source), in hl's own copy under $T/gw
python3 -I tests/stubhttp.py install "$T/gw" udm=https://127.0.0.1:$PORT >/dev/null || exit 1
# Slack on, with a webhook file that isn't there: a post lands in the spool, where spooled() reads it
sed -i 's|^notify: none$|notify: {slack: {webhook_file: /nonexistent/slack-webhook}}|' "$T/gw/labgate.yaml"
mkdir -p "$T/.config/labgate"
printf '%s=%s\n' UDM_API_KEY fake-udm-key > "$T/.config/labgate/secrets.env"
chmod 600 "$T/.config/labgate/secrets.env"
export SSL_CERT_FILE=$T/ca.pem HOME=$T HL_RESTRICTED=1 HL_ROLE=agent HL_AUDIT_FILE=$T/audit.log SSH_CONNECTION="198.51.100.128 50000 198.51.100.48 22"

fails=0
check() { if [[ $2 == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1"; echo "     got: ${2:0:300}"; fails=$((fails+1)); fi; }
spooled() { cat "$T"/.local/state/labgate/slack-spool/* 2>/dev/null; }

out=$("$T/gw/labgate-api" udm backups 2>&1)
check "backups: newest first, on-demand file from its HEAD" "$out" '[{"kind":"on-demand","name":"/dl/backup/9.9.9.unf","time":"2026-10-28T03:58:30Z","size":0,"version":"9.9.9"},{"kind":"auto","name":"autobackup_9.9.9_20261027_0300_3.unf"'
check "backups: a kept automatic one says so" "$out" '"keep_forever":true,"note":"before an upgrade"'
if [[ $out == *'9.9.8.unf'* ]]; then echo "FAIL backups: listed a version without a file"; fails=$((fails+1))
else echo "ok   backups: no row for a version without a file"; fi
if [[ -n $(spooled) ]]; then echo "FAIL backups: posted to Slack"; fails=$((fails+1)); else echo "ok   backups: a read, nothing posted"; fi
check "backups: logged" "$(cat "$T/audit.log")" 'target=udm method=BACKUPS path=/proxy/network/api/s/default/cmd/backup status=200'

out=$("$T/gw/labgate-api" udm backup 2>&1)
check "backup: reports its file and times" "$out" '"name":"/dl/backup/9.9.9.unf","version":"9.9.9","started":"'
check "backup: modified from the HEAD" "$out" '"modified":"2026-10-28T03:58:30Z"'
check "backup: a write, posted before it acts" "$(spooled)" 'udm BACKUP /proxy/network/api/s/default/cmd/backup'
check "backup: logged" "$(cat "$T/audit.log")" 'target=udm method=BACKUP path=/proxy/network/api/s/default/cmd/backup status=200'
check "the key goes with every call, the HEAD included" "$(grep -c 'key=fake-udm-key' "$T/requests.log")" "$(wc -l < "$T/requests.log" | tr -d ' ')"
if grep -q '^GET /proxy/network/dl/' "$T/requests.log"; then echo "FAIL a .unf was read"; fails=$((fails+1)); else echo "ok   no .unf ever read"; fi

# Only cmd/backup gets the long timeout; size from a real Content-Length; a backup with no url is an error.
python3 - "$(python3 -I tests/stubhttp.py install "$T/gw-load")" <<'PY' || fails=$((fails+1))
import importlib.machinery, importlib.util, io, sys, urllib.request
sys.path.insert(0, "tests"); import labgatecore
hl = labgatecore.load(sys.argv[1], "hl")
from labgate import http   # patched by name, each in its own module
from labgate.targets import unifi_network
ok = True
def check(name, cond):
    global ok
    print(("ok   " if cond else "FAIL ") + name); ok &= bool(cond)
seen = []
class R(io.BytesIO):
    status = 200
    def __init__(self, body, headers=None):
        super().__init__(body); self.headers = headers or {}
    def __enter__(self): return self
    def __exit__(self, *a): pass
answers = {"backup": b'{"data":[{"url":"/dl/backup/9.9.9.unf"}]}'}
def urlopen(req, context=None, timeout=None):
    seen.append((req.get_method(), req.full_url, timeout))
    if req.get_method() == "HEAD":
        return R(b"", {"Last-Modified": "Tue, 28 Oct 2026 03:58:30 GMT", "Content-Length": "25200000"})
    return R(answers["backup"])
urllib.request.urlopen = urlopen
# rest()'s one way out is open_url (its own opener): send it to whichever urlopen the case below sets
http.open_url = lambda req, ctx, timeout: urllib.request.urlopen(req, context=ctx, timeout=timeout)
ts = {"udm": ("https://udm.example", {"X-API-KEY": "k"}, False, None)}
U = hl.CFG.targets["udm"]   # labgate.yaml's udm entry: its name and site
status, out = unifi_network.udm_backup(ts, U)
check("cmd/backup waits UDM_BACKUP_TIMEOUT", seen[0] == ("POST", "https://udm.example/proxy/network/api/s/default/cmd/backup", unifi_network.UDM_BACKUP_TIMEOUT))
check("UDM_BACKUP_TIMEOUT is well past the usual 30 s", unifi_network.UDM_BACKUP_TIMEOUT >= 300)
check("the HEAD keeps the usual 30 s", seen[1][0] == "HEAD" and seen[1][2] == 30)
check("size from Content-Length", status == 200 and out["size"] == 25200000)
seen.clear()
http.rest(*ts["udm"], "GET", "/x", None)
check("other calls keep 30 s", seen[0][2] == 30)
answers["backup"] = b'{"meta":{"rc":"ok"},"data":[]}'
status, out = unifi_network.udm_backup(ts, U)
check("no url: an error, not a success", status == 502 and "without" in out["error"])
answers["backup"] = b'{"data":[{"url":"/dl/backup/../../etc.unf"}]}'
status, out = unifi_network.udm_backup(ts, U)
check("an odd url isn't followed", status == 502)
answers["backup"] = b'not json'
status, out = unifi_network.udm_backup(ts, U)
check("a non-JSON answer: an error", status == 502)
answers["backup"] = b'{"meta":{"rc":"error"}}'
status, out = unifi_network.udm_backups(ts, U)
check("list-backups without a list: an error, not an empty list", status == 502 and "without a list" in out["error"])
# The optional lookups failing never undo what already worked
import urllib.error
answers["backup"] = b'{"data":[{"url":"/dl/backup/9.9.9.unf"}]}'
real = urllib.request.urlopen
def head_refused(req, context=None, timeout=None):
    if req.get_method() == "HEAD":
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
    return real(req, context, timeout)
urllib.request.urlopen = head_refused
status, out = unifi_network.udm_backup(ts, U)
check("backup taken but its HEAD refused: still 200, name kept, size unknown",
      status == 200 and out["name"] == "/dl/backup/9.9.9.unf" and out["size"] is None and "403" in out["head_error"])
LIST = b'{"data":[{"filename":"autobackup_a.unf","datetime":"2026-10-27T03:00:00Z","size":1,"version":"9.9.9"}]}'
def sysinfo_down(req, context=None, timeout=None):
    if "sysinfo" in req.full_url:
        raise urllib.error.HTTPError(req.full_url, 500, "Server Error", {}, io.BytesIO(b""))
    return R(LIST)
urllib.request.urlopen = sysinfo_down
status, out = unifi_network.udm_backups(ts, U)
check("sysinfo fails: the automatic list still comes back, on-demand marked unknown",
      status == 200 and out[0]["name"] == "autobackup_a.unf"
      and any(r["kind"] == "on-demand" and r["name"] is None and "500" in r["error"] for r in out))
check("... every row has the same fields (size and version null on the error row)",
      all({"kind", "name", "time", "size", "version"} <= set(r) for r in out))
def head_times_out(req, context=None, timeout=None):
    if req.get_method() == "HEAD":
        raise TimeoutError("timed out")
    if "sysinfo" in req.full_url:
        return R(b'{"data":[{"version":"9.9.9"}]}')
    return R(LIST)
urllib.request.urlopen = head_times_out
status, out = unifi_network.udm_backups(ts, U)
check("a HEAD that times out: that file marked unknown, the rest kept",
      status == 200 and any(r["name"] == "/dl/backup/9.9.9.unf" and "TimeoutError" in r["error"] for r in out)
      and any(r["name"] == "autobackup_a.unf" for r in out))
check("... with size null, like every row",
      all({"kind", "name", "time", "size", "version"} <= set(r) for r in out)
      and next(r for r in out if r["name"] == "/dl/backup/9.9.9.unf")["size"] is None)
sys.exit(0 if ok else 1)
PY

[[ $fails == 0 ]] && echo "all passed"
exit "$fails"
