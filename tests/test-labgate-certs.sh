#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2016,SC2086,SC2329  # A && pass || fail is meant; the words are split on purpose
# hl's certificate check against local TLS servers signed by a throwaway CA (SSL_CERT_FILE):
# hl check lists every endpoint once; the daily check in --slack-flush runs once a local day from 10:00, posts
# while a certificate expires within 14 days or doesn't verify (a reminder each day), "OK again" once, never for an
# endpoint it can't reach, and never stops the flush. No network needed. Run: tests/test-labgate-certs.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
cleanup() { [[ -n ${SERVER:-} ]] && kill "$SERVER" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# A CA; "good" (60 days) and "soon" (5 days) signed by it; "self" signed by itself. All for localhost.
ossl() { openssl "$@" >/dev/null 2>&1 || { echo "FAIL openssl $1"; exit 1; }; }
# The extensions Python 3.13's strict verification (VERIFY_X509_STRICT) wants, as Let's Encrypt's chain has them
ossl req -x509 -newkey rsa:2048 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" -days 30 -subj "/CN=hl test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
for c in good:60 soon:5; do
  n=${c%%:*}
  ossl req -newkey rsa:2048 -nodes -keyout "$T/$n.key" -out "$T/$n.csr" -subj "/CN=localhost"
  printf '%s\n' "subjectAltName=DNS:localhost" "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth" "authorityKeyIdentifier=keyid" "subjectKeyIdentifier=hash" > "$T/san.ext"
  ossl x509 -req -in "$T/$n.csr" -CA "$T/ca.pem" -CAkey "$T/ca.key" -CAcreateserial -out "$T/$n.pem" -days "${c#*:}" -extfile "$T/san.ext"
done
ossl req -x509 -newkey rsa:2048 -nodes -keyout "$T/self.key" -out "$T/self.pem" -days 60 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost"

cat > "$T/server.py" <<'EOF'
import socket, ssl, sys, threading
d = sys.argv[1]
def serve(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"{d}/{name}.pem", f"{d}/{name}.key")
    s = socket.socket()
    s.bind(("127.0.0.1", 0)); s.listen(16)
    def loop():
        while True:
            c, _ = s.accept()
            try:
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(1)
            except (OSError, ssl.SSLError):
                pass
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]
ports = [serve(n) for n in ("good", "soon", "self")]
closed = socket.socket(); closed.bind(("127.0.0.1", 0)); ports.append(closed.getsockname()[1]); closed.close()
print(*ports, flush=True)
threading.Event().wait()
EOF
coproc SRV { exec python3 -I "$T/server.py" "$T"; }
SERVER=$SRV_PID
read -r GOOD SOON SELF CLOSED <&"${SRV[0]}"

HL=$T/gw/labgate-api
secrets() {  # secrets <unvr port> <hass port> [KEY=value…]: udm and pbs on the good server, PVE on it and on a closed
  # port, in labgate.yaml (a device URL's only source); KEY=value lines in secrets.env
  python3 -I tests/stubhttp.py install "$T/gw" udm=https://localhost:$GOOD unvr=https://localhost:$1 \
    hass=https://localhost:$2 "pve=https://localhost:$GOOD https://localhost:$CLOSED" pbs=https://localhost:$GOOD >/dev/null
  # Slack on, with a webhook file that isn't there: every post lands in the spool, where posts() reads it
  sed -i 's|^notify: none$|notify: {slack: {webhook_file: /nonexistent/slack-webhook}}|' "$T/gw/labgate.yaml"
  grep -q '^notify: {slack' "$T/gw/labgate.yaml" || { echo "FAIL the tests' labgate.yaml has no notify: none line"; exit 1; }
  mkdir -p "$T/.config/labgate"
  printf '%s\n' "${@:3}" > "$T/.config/labgate/secrets.env"
  chmod 600 "$T/.config/labgate/secrets.env"
}
secrets "$SOON" "$SELF"
export HOME=$T SSL_CERT_FILE=$T/ca.pem
STATE=$T/.local/state/labgate

fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; [[ -n ${2:-} ]] && echo "     got: ${2:0:400}"; fails=$((fails+1)); }
has() { if [[ $2 == *"$3"* ]]; then pass "$1"; else fail "$1" "$2"; fi; }
hasnt() { if [[ $2 != *"$3"* ]]; then pass "$1"; else fail "$1" "$2"; fi; }
posts() { cat "$STATE"/slack-spool/* 2>/dev/null; }   # no webhook here, so every post lands in the spool
nposts() { find "$STATE/slack-spool" -type f ! -name '.*' 2>/dev/null | wc -l | tr -d ' '; }
# The flush's clock: the latest 10:00 at the tests' +01:00 (09:00 UTC) plus an offset, so "days left" stays in step
# with the certificates made above whatever the date the suite runs. bday N: that local date N days on.
BASE=$(python3 -I -c 'import time; n = int(time.time()); print(n - (n - 32400) % 86400)')
at() { HL_TEST_NOW=$(( BASE + $1 )) "$HL" --slack-flush 2>&1; }
bday() { python3 -I -c 'import sys, time; print(time.strftime("%Y-%m-%d", time.gmtime(int(sys.argv[1]) + 3600)))' $(( BASE + $1 * 86400 )); }
DAY=86400

out=$("$HL" check 2>&1)
has   "check: a good certificate is ok, with its date" "$out" "cert  localhost:$GOOD: ok, expires"
has   "check: one expiring within 14 days is a problem" "$out" "cert  localhost:$SOON: expires"
has   "check: ... with the days left" "$out" "days left)"
has   "check: a certificate that doesn't verify says why" "$out" "cert  localhost:$SELF: doesn't verify (self"
has   "check: a closed port is unreachable, not a problem" "$out" "cert  localhost:$CLOSED: unreachable (ConnectionRefusedError), not checked"
n=$(grep -c "cert  localhost:$GOOD:" <<<"$out")
[[ $n == 1 ]] && pass "check: an endpoint shared by udm, pve and pbs is checked once" || fail "check: $GOOD listed $n times" "$out"

rm -rf "$STATE"
at -600 >/dev/null
[[ ! -e $STATE/certs.json && $(nposts) == 0 ]] && pass "flush: nothing before 10:00 local" || fail "flush: ran before 10:00" "$(posts)"

rc=0; at 300 >/dev/null || rc=$?
[[ $rc == 0 ]] && pass "flush: exits 0" || fail "flush: rc $rc"
p=$(posts)
has   "flush: posts the expiring certificate" "$p" "localhost:$SOON: expires"
has   "flush: posts the one that doesn't verify" "$p" "localhost:$SELF: doesn't verify"
hasnt "flush: not the good one" "$p" "localhost:$GOOD"
hasnt "flush: not the unreachable one" "$p" "localhost:$CLOSED"
has   "flush: in a code block, with where to look" "$p" 'All of them: `ssh testgw check`'
has   "flush: the day is saved" "$(cat "$STATE/certs.json")" "\"day\": \"$(bday 0)\""

at 3600 >/dev/null
[[ $(nposts) == 1 ]] && pass "flush: once a day, not every minute" || fail "flush: $(nposts) posts on one day" "$(posts)"

at $(( DAY + 300 )) >/dev/null
[[ $(nposts) == 2 ]] && pass "flush: posts again the next day while it's still wrong" || fail "flush: $(nposts) posts after day 2"

secrets "$GOOD" "$GOOD"
at $(( 2 * DAY + 300 )) >/dev/null
[[ $(nposts) == 3 ]] && has "flush: OK again once fixed, naming what was wrong" "$(posts)" "certificates OK again. Was:" \
  || fail "flush: no OK-again post" "$(posts)"
has "flush: ... and what was wrong" "$(tail -c 400 <<<"$(posts)")" "localhost:$SOON: expires"
at $(( 3 * DAY + 300 )) >/dev/null
[[ $(nposts) == 3 ]] && pass "flush: nothing the day after (all OK)" || fail "flush: posted with nothing wrong" "$(posts)"

printf 'not json' > "$STATE/certs.json"
at $(( 4 * DAY + 300 )) >/dev/null
has "flush: a corrupt state file is replaced, the check still runs" "$(cat "$STATE/certs.json")" "\"day\": \"$(bday 4)\""

# A <NAME>_URL in secrets.env is ignored: an http one, or one to another endpoint, changes
# nothing; the day's check runs on labgate.yaml's URLs (all OK, so no post), the day saved
secrets "$GOOD" "$GOOD" "HASS_URL=http://localhost:$GOOD" "UDM_URL=https://localhost:$SOON"
n0=$(nposts)
rc=0; at $(( 5 * DAY + 300 )) >/dev/null || rc=$?
[[ $rc == 0 && $(nposts) == "$n0" ]] && has "flush: secrets.env's *_URL ignored: the check runs on labgate.yaml's, all OK" \
  "$(cat "$STATE/certs.json")" "\"day\": \"$(bday 5)\"" || fail "flush: rc $rc, $(nposts) posts (was $n0)" "$(posts)"
out=$("$HL" check 2>&1)
hasnt "check: ... nor in check (no line for the http one, the soon one not probed)" "$out" "localhost:$SOON"
hasnt "check: ... no secrets.env line" "$out" "secrets.env"
# A name in HL_TARGETS hl doesn't know: targets.connections() refuses it (every call
# fails on it too); the certificate check skips the day, the flush still exits 0 ...
secrets "$GOOD" "$GOOD" "HL_TARGETS=pve gitlab"
rc=0; at $(( 6 * DAY + 300 )) >/dev/null || rc=$?
[[ $rc == 0 ]] && pass "flush: an error in the check never fails the flush" || fail "flush: rc $rc with HL_TARGETS=gitlab"
# ... and says so: one post naming the cause, once that day, the day's problems kept
[[ $(nposts) == $(( n0 + 1 )) ]] && has "flush: a configuration hl refuses: posts that today's check didn't run, naming it" \
  "$(tail -c 400 <<<"$(posts)")" ":warning: testgw: today's certificate check didn't run: \`labgate-api: " \
  || fail "flush: $(nposts) posts with HL_TARGETS=gitlab (was $n0)" "$(posts)"
has "flush: ... naming the unknown name" "$(tail -c 400 <<<"$(posts)")" "names no target labgate-api knows: gitlab"
at $(( 6 * DAY + 3600 )) >/dev/null
[[ $(nposts) == $(( n0 + 1 )) ]] && pass "flush: ... once that day, not every minute" || fail "flush: $(nposts) posts, was $n0" "$(posts)"
has "flush: ... and the day is saved" "$(cat "$STATE/certs.json")" "\"day\": \"$(bday 6)\""

# A problem whose endpoint is unreachable the next day isn't an all-clear: kept, no "OK again" until checked.
# In-process, so the same endpoint can be a problem one day and unreachable the next.
mkdir -p "$T/carry"
out=$(HOME=$T/carry python3 -I - "$(python3 -I tests/stubhttp.py install "$T/gw-load")" "$BASE" <<'PY'
import importlib.machinery, importlib.util, json, os, sys
sys.path.insert(0, "tests"); import labgatecore
hl = labgatecore.load(sys.argv[1], "hl")
posts, cur = [], []
hl.post_or_spool, hl.load_env, hl.cert_statuses = posts.append, lambda: {}, lambda env, now: list(cur)
def day(n, statuses):
    cur[:] = statuses
    os.environ["HL_TEST_NOW"] = str(int(sys.argv[2]) + n * 86400 + 300)
    hl.cert_flush()
    return json.load(open(hl.CERT_FILE))["problems"]
bad, ok_b = ("problem", "a.test:443: expires Mon 01 Jan 2030 (5 days left)"), ("ok", "b.test:443: ok, expires later")
day(0, [bad, ok_b])
print("day0", len(posts), ":lock:" in posts[-1])
st = day(1, [("unreachable", "a.test:443: unreachable (TimeoutError), not checked"), ok_b])
print("day1", len(posts), st == [bad[1]])
st = day(2, [("ok", "a.test:443: ok, expires later"), ok_b])
print("day2", len(posts), "OK again" in posts[-1] and "a.test:443: expires" in posts[-1], st == [])
# One carried, another fixed the same day: the fixed one is still announced
bad_c = ("problem", "c.test:443: doesn't verify (self-signed certificate)")
day(3, [bad, bad_c])
n3 = len(posts)
st = day(4, [("unreachable", "a.test:443: unreachable (TimeoutError), not checked"), ("ok", "c.test:443: ok, expires later")])
p = posts[-1] if len(posts) > n3 else ""
print("day4", len(posts) - n3, "OK again" in p and "c.test:443: doesn't verify" in p.split("Not checked")[0],
      "a.test:443: expires" in p.split("Not checked")[-1], st == [bad[1]])
st = day(5, [("ok", "a.test:443: ok, expires later"), ("ok", "c.test:443: ok, expires later")])
p = posts[-1]
print("day5", len(posts) - n3, "OK again" in p and "a.test:443" in p and "c.test" not in p, st == [])
# Nothing carried, one of two fixed while the other is still a problem: today's problem post only, as before
day(6, [bad, bad_c])
n6 = len(posts)
day(7, [bad, ("ok", "c.test:443: ok, expires later")])
print("day7", len(posts) - n6, ":lock:" in posts[-1] and "c.test" not in posts[-1])
PY
)
has "flush: day 0, the problem posts" "$out" "day0 1 True"
has "flush: unreachable the next day: no 'OK again', the problem kept" "$out" "day1 1 True"
has "flush: checked again and fine: 'OK again', naming it" "$out" "day2 2 True True"
has "flush: one carried and one fixed: 'OK again' for the fixed one, the carried one listed as not checked" "$out" "day4 1 True True True"
has "flush: the carried one fine later: its own 'OK again'" "$out" "day5 2 True True"
has "flush: a fix while another is still wrong: the problem post, as before" "$out" "day7 1 True"

[[ $fails == 0 ]] && echo "labgate-certs: all passed" || echo "labgate-certs: $fails failed"
exit $(( fails > 0 ))
