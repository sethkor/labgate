#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2086,SC2329  # A && pass || fail is meant; the words are split on purpose
# hl verifies every device's certificate, against local HTTPS servers signed by a
# throwaway CA (SSL_CERT_FILE): a verified call answers; a self-signed or misnamed certificate is refused with an
# error naming the host, OpenSSL's reason and the device's override; <DEV>_TLS_INSECURE=1 lets only that device
# through, with a warning; PVE falls back past a node whose certificate doesn't verify; min_tls: 1.3 refuses a device
# that has only TLS 1.2, for that target alone.
# No network needed. Run: tests/test-labgate-tls.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
cleanup() { [[ -n ${SERVER:-} ]] && kill "$SERVER" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# A CA and "good" (signed by it, for localhost only); "self" signed by itself. As in test-labgate-certs.sh, with the
# extensions Python 3.13's strict verification (VERIFY_X509_STRICT) wants.
ossl() { openssl "$@" >/dev/null 2>&1 || { echo "FAIL openssl $1"; exit 1; }; }
ossl req -x509 -newkey rsa:2048 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" -days 30 -subj "/CN=hl test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
ossl req -newkey rsa:2048 -nodes -keyout "$T/good.key" -out "$T/good.csr" -subj "/CN=localhost"
printf '%s\n' "subjectAltName=DNS:localhost" "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
  "extendedKeyUsage=serverAuth" "authorityKeyIdentifier=keyid" "subjectKeyIdentifier=hash" > "$T/san.ext"
ossl x509 -req -in "$T/good.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -out "$T/good.pem" -days 30 \
  -extfile "$T/san.ext"
ossl req -x509 -newkey rsa:2048 -nodes -keyout "$T/self.key" -out "$T/self.pem" -days 30 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost"

cat > "$T/server.py" <<'EOF'
import http.server, json, ssl, sys, threading
d = sys.argv[1]
def serve(name, newest=None):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"data": {"server": name, "path": self.path}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{d}/{name}.pem", f"{d}/{name}.key")
    if newest:
        ctx.maximum_version = newest
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.handle_error = lambda *a: None   # a client that refuses the certificate drops the connection: expected here
    s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_port
print(serve("good"), serve("self"), serve("good", ssl.TLSVersion.TLSv1_2), flush=True)
threading.Event().wait()
EOF
coproc SRV { exec python3 -I "$T/server.py" "$T"; }
SERVER=$SRV_PID
read -r GOOD SELF OLD <&"${SRV[0]}"

export HOME=$T SSL_CERT_FILE=$T/ca.pem
HL=$T/gw/labgate-api
secrets() {  # secrets [<target>=<url>…] [KEY=value…]: every device on the good server unless a <target>=<url> says
  # otherwise (labgate.yaml's url, a device URL's only source: ); KEY=value in secrets.env
  local u=() k=() a
  for a in "$@"; do if [[ ${a%%=*} == *[a-z]* ]]; then u+=("$a"); else k+=("$a"); fi; done
  python3 -I tests/stubhttp.py install "$T/gw" udm=https://localhost:$GOOD unvr=https://localhost:$GOOD \
    hass=https://localhost:$GOOD pve=https://localhost:$GOOD pbs=https://localhost:$GOOD ${u[@]+"${u[@]}"} >/dev/null
  mkdir -p "$T/.config/labgate"
  printf '%s\n' ${k[@]+"${k[@]}"} > "$T/.config/labgate/secrets.env"
  chmod 600 "$T/.config/labgate/secrets.env"
}
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; [[ -n ${2:-} ]] && echo "     got: ${2:0:500}"; fails=$((fails+1)); }
has() { if [[ $2 == *"$3"* ]]; then pass "$1"; else fail "$1" "$2"; fi; }
hasnt() { if [[ $2 != *"$3"* ]]; then pass "$1"; else fail "$1" "$2"; fi; }
call() { rc=0; out=$("$HL" "$@" 2>"$T/err") || rc=$?; err=$(cat "$T/err"); }

secrets
call udm GET /x --jq .data.server
[[ $rc == 0 && $out == '"good"' ]] && pass "udm: a verified certificate answers" || fail "udm verified: rc $rc" "$out $err"
hasnt "udm: no warning when verified" "$err" "WARNING"
call pbs GET /version --jq .server
[[ $rc == 0 && $out == '"good"' ]] && pass "pbs: a verified certificate answers" || fail "pbs verified: rc $rc" "$out $err"

secrets "udm=https://localhost:$SELF"
call udm GET /x
[[ $rc != 0 && -z $out ]] && pass "udm: a self-signed certificate is refused" || fail "udm self-signed: rc $rc" "$out"
has   "udm: the error names the host and OpenSSL's reason" "$err" \
  "labgate-api: CertNotVerified: localhost:$SELF: certificate doesn't verify (self-signed certificate)"
has   "udm: ... and the override" "$err" "emergency override: UDM_TLS_INSECURE=1 in secrets.env"
hasnt "udm: no traceback" "$err" "Traceback"

secrets "udm=https://127.0.0.1:$GOOD"
call udm GET /x
[[ $rc != 0 ]] && has "udm: a certificate for another name is refused" "$err" "address mismatch, certificate is not valid for '127.0.0.1'" \
  || fail "udm misnamed: rc $rc" "$out"

secrets "udm=https://localhost:$SELF" "UDM_TLS_INSECURE=1" "pbs=https://localhost:$SELF"
call udm GET /x --jq .data.server
[[ $rc == 0 && $out == '"self"' ]] && pass "override: UDM_TLS_INSECURE=1 lets the udm call through" \
  || fail "override: rc $rc" "$out $err"
has   "override: ... warning on stderr, naming the host" "$err" \
  "labgate-api: WARNING: UDM_TLS_INSECURE=1 in secrets.env: localhost:$SELF's certificate is NOT verified"
call pbs GET /version
[[ $rc != 0 ]] && has "override: only that device's (pbs still refused)" "$err" "PBS_TLS_INSECURE=1" \
  || fail "override leaked to pbs: rc $rc" "$out"
out=$("$HL" check 2>&1)
has   "check: says the override is on" "$out" "udm   WARNING: UDM_TLS_INSECURE=1, its certificate is NOT verified"
has   "check: a device that doesn't verify is an error naming why" "$out" "pbs   error: localhost:$SELF: certificate doesn't verify"

secrets "udm=https://localhost:$SELF" "UDM_TLS_INSECURE=yes"
call udm GET /x
[[ $rc != 0 ]] && pass "override: only =1 turns it on" || fail "override: UDM_TLS_INSECURE=yes let it through" "$out"

secrets "hass=https://localhost:$SELF"
call hass GET /
[[ $rc != 0 ]] && hasnt "hass: refused, and has no override" "$err" "override" || fail "hass self-signed: rc $rc" "$out"

secrets "pve=https://localhost:$SELF https://localhost:$GOOD"
call pve GET /version --jq .server
[[ $rc == 0 && $out == '"good"' ]] && pass "pve: falls back past a node whose certificate doesn't verify" \
  || fail "pve fallback: rc $rc" "$out $err"
has   "pve: ... saying why" "$err" "labgate-api: localhost:$SELF: certificate doesn't verify (self-signed certificate); emergency override: PVE_TLS_INSECURE=1"
has   "pve: ... and that it tries the next" "$err" "trying next"
secrets "pve=https://localhost:$SELF https://localhost:$SELF"
call pve GET /version
[[ $rc != 0 ]] && has "pve: every node bad is the clear error" "$err" "labgate-api: CertNotVerified: localhost:$SELF" \
  || fail "pve all bad: rc $rc" "$out"

# min_tls: 1.3. OLD has only TLS 1.2
min13() {  # min13 <target>…: min_tls: 1.3 for each, in the installed labgate.yaml
  python3 -I - "$T/gw/labgate.yaml" "$@" <<'EOF'
import sys
path, *names = sys.argv[1:]
lines = open(path).read().split("\n")
for n in names:
    lines.insert(next(i for i, l in enumerate(lines) if l.startswith(f"  {n}:")) + 1, "    min_tls: 1.3")
open(path, "w").write("\n".join(lines))
EOF
}
secrets "udm=https://localhost:$OLD" "pbs=https://localhost:$OLD" "hass=https://localhost:$OLD"
call udm GET /x --jq .data.server
[[ $rc == 0 && $out == '"good"' ]] && pass "min_tls: without it, TLS 1.2 is enough" || fail "TLS 1.2: rc $rc" "$out $err"
out=$("$HL" check 2>&1)
has   "check: says a device's TLS version" "$(grep "^cert  localhost:$OLD: ok, expires" <<<"$out")" "days); TLS 1.2"
has   "check: ... and a newer one's" "$(grep "^cert  localhost:$GOOD: ok, expires" <<<"$out")" "days); TLS 1.3"
min13 udm hass unvr
call udm GET /x
[[ $rc != 0 && -z $out ]] && pass "min_tls: 1.3 refuses a device with only TLS 1.2" || fail "min_tls: rc $rc" "$out"
has   "min_tls: ... saying which line asks for it" "$err" \
  "labgate-api: TlsTooOld: localhost:$OLD: the device didn't agree to TLS 1.3, which its min_tls: in labgate.yaml asks for"
hasnt "min_tls: ... and no override is offered" "$err" "override"
call hass GET /
[[ $rc != 0 ]] && has "min_tls: Home Assistant's too" "$err" "TlsTooOld" || fail "min_tls hass: rc $rc" "$out"
call hass ws '{"type": "get_config"}'
[[ $rc != 0 ]] && has "min_tls: ... and its WebSocket's" "$err" "TlsTooOld" || fail "min_tls hass ws: rc $rc" "$out"
call unvr GET /x --jq .data.server
[[ $rc == 0 && $out == '"good"' ]] && pass "min_tls: a device with TLS 1.3 answers" || fail "min_tls new: rc $rc" "$out $err"
call pbs GET /version --jq .server
[[ $rc == 0 && $out == '"good"' ]] && pass "min_tls: only that target's" || fail "min_tls leaked to pbs: rc $rc" "$out $err"
secrets "udm=https://localhost:$OLD" "UDM_TLS_INSECURE=1"
min13 udm
call udm GET /x
[[ $rc != 0 ]] && has "min_tls: the certificate override doesn't skip it" "$err" "TlsTooOld" \
  || fail "min_tls with the override: rc $rc" "$out"
secrets "pve=https://localhost:$OLD https://localhost:$GOOD"
min13 pve
call pve GET /version --jq .server
[[ $rc == 0 && $out == '"good"' ]] && has "min_tls: pve goes on to a node that has TLS 1.3" "$err" "didn't agree to TLS 1.3" \
  || fail "min_tls pve: rc $rc" "$out $err"

# In-process: every type's context has its min_tls; the alert a TLS stack from before 1.3 sends; check's words for the
# key exchange, which only Python 3.15 and later can give
inproc() {
  python3 -I - "$T/gw/labgate-api" <<'EOF'
import socket, ssl, sys, threading
sys.path.insert(0, "tests"); import labgatecore
labgatecore.load(sys.argv[1], "hl")
from labgate import certs, cli, config, gateway, http
V = ssl.TLSVersion
for typ, kind in config.TYPES.items():
    for pin in (None, "0" * 64) if "cert_sha256" in kind["keys"] else (None,):
        got = []
        for m in (None, "1.2", "1.3"):
            t = config.Target(typ, 1)
            t.url, t.min_tls, t.cert_sha256 = "https://device.example:8443", m, pin
            gateway.CFG.targets[typ] = t
            got.append(cli.TYPE_MODULES[typ].make(t).ctx({}).minimum_version)
        print("type", typ, "pinned" if pin else "unpinned", got == [V.TLSv1_2, V.TLSv1_2, V.TLSv1_3])
s = socket.create_server(("127.0.0.1", 0))
def old():
    while True:
        c, _ = s.accept()
        with c:
            c.recv(4096)
            c.sendall(bytes.fromhex("15030300020228"))   # an alert: fatal, handshake_failure
threading.Thread(target=old, daemon=True).start()
for m in ("1.3", None):
    try:
        http.rest(f"https://127.0.0.1:{s.getsockname()[1]}", {}, False, http.tls({}, "X", m), "GET", "/", None)
    except Exception as e:
        print("alert", m, type(e).__name__, "probably" in str(e) and "HANDSHAKE_FAILURE" in str(e))
class Sock:
    def version(self): return "TLSv1.3"
class Group(Sock):
    def group(self): return "X25519MLKEM768"
class NoGroup(Sock):
    def group(self): return None
class OldOpenSSL(Sock):
    def group(self): raise NotImplementedError
print("said", [certs.negotiated(c()) for c in (Sock, Group, NoGroup, OldOpenSSL)])
EOF
}
out=$(inproc 2>&1)
[[ $(grep -c '^type .* True$' <<<"$out") == 9 ]] && pass "min_tls: every type's context, pinned or not" \
  || fail "min_tls: a type without it" "$out"
has   "min_tls: a device from before TLS 1.3: 'probably', and OpenSSL's reason" "$out" "alert 1.3 TlsTooOld True"
has   "min_tls: ... only where it's set" "$out" "alert None URLError"
has   "check: the key exchange, where Python can tell" "$out" \
  "said ['TLS 1.3', 'TLS 1.3, key exchange X25519MLKEM768', 'TLS 1.3', 'TLS 1.3']"

[[ $fails == 0 ]] && echo "labgate-tls: all passed" || echo "labgate-tls: $fails failed"
exit $(( fails > 0 ))
