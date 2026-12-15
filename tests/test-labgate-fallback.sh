#!/usr/bin/env bash
# shellcheck disable=SC2329  # A && pass || fail is meant; the words are split on purpose
# hl falls back to the next PVE node when the first can't be reached. No network needed: a local
# https server stands in for the second node. Run: tests/test-labgate-fallback.sh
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
CERTS = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"data": {"version": "fake-pve-8", "path": self.path}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERTS + "/server.pem", CERTS + "/server.key")
s.socket = ctx.wrap_socket(s.socket, server_side=True)
print(s.server_port, flush=True)
s.serve_forever()
EOF
coproc SRV { exec python3 -I "$T/server.py" "$T"; }  # exec: SRV_PID is python itself, so cleanup kills it
SERVER=$SRV_PID
read -r PORT <&"${SRV[0]}"

# Port 1 on localhost refuses connections: the "dead" first node. The URLs are labgate.yaml's (a device URL's only
# source), in hl's own copy under $T/gw.
python3 -I tests/stubhttp.py install "$T/gw" "pve=https://127.0.0.1:1 https://127.0.0.1:$PORT" >/dev/null || exit 1
mkdir -p "$T/.config/labgate"
install -m 600 /dev/stdin "$T/.config/labgate/secrets.env" <<EOF
PVE_TOKEN_ID=test@pve!t
PVE_TOKEN_SECRET=
EOF

export SSL_CERT_FILE=$T/ca.pem
out=$(HOME=$T "$T/gw/labgate-api" pve GET /version --jq .version 2>"$T/err")
fails=0
if [[ $out == '"fake-pve-8"' ]]; then echo "ok   answer from the second node"; else echo "FAIL got: $out"; fails=1; fi
if grep -q "unreachable" "$T/err"; then echo "ok   says it fell back"; else echo "FAIL no fallback notice: $(cat "$T/err")"; fails=1; fi

# Only one URL and it's dead: a clean one-line error, no traceback.
python3 -I tests/stubhttp.py install "$T/gw" pve=https://127.0.0.1:1 >/dev/null || exit 1
err=$(HOME=$T "$T/gw/labgate-api" pve GET /version 2>&1)
if [[ $err == "labgate-api: URLError"* && $err != *Traceback* ]]; then echo "ok   single dead node: clean error"; else echo "FAIL got: $err"; fails=1; fi

[[ $fails == 0 ]] && echo "all passed"
exit "$fails"
