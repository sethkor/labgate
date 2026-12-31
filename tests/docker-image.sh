#!/usr/bin/env bash
# The Docker image as docs/docker.md runs it, end to end: packaging/docker/compose.yaml with only its image: changed, an
# agent on another machine (a network namespace with addresses of its own), an upgrade, and the scheduled jobs. CI's
# docker-image job runs it; tests/run.sh doesn't, since it needs Docker, root through sudo and port 2222:
#
#   tests/docker-image.sh IMAGE
set -euo pipefail
image=${1:?usage: tests/docker-image.sh IMAGE}
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
t=$(mktemp -d)
ns=labgate-test

ok() { echo "ok   $*"; }
fail() { echo "FAIL $*" >&2; docker logs labgate 2>&1 | tail -40 >&2 || true; exit 1; }
# A project of its own (compose.yaml's is labgate), so its volumes are never a real gateway's: cleanup deletes them
compose() { docker compose -p labgate-test --project-directory "$t" -f "$t/compose.yaml" "$@"; }
there=$(docker ps -aq --filter 'name=^/?labgate$'; docker volume ls -q --filter 'name=^labgate_(config|data)$')
if [[ -n $there ]]; then
  echo "FAIL labgate is installed on this Docker host already: this test is for one without it" >&2
  rm -rf "$t"; exit 1
fi
cleanup() {
  [[ ! -e $t/compose.yaml ]] || compose down -v >/dev/null 2>&1 || true
  docker image rm -f labgate-test:old >/dev/null 2>&1 || true
  docker network rm labgate-test-6 >/dev/null 2>&1 || true
  sudo ip netns del "$ns" 2>/dev/null || true
  rm -rf "$t"
}
trap cleanup EXIT

# The agent's machine is 192.0.2.10 and another one 192.0.2.11, both on a network of this host's (192.0.2.1)
sudo ip netns add "$ns"
sudo ip link add lgt-host type veth peer name lgt-agent netns "$ns"
sudo ip addr add 192.0.2.1/24 dev lgt-host
sudo ip link set lgt-host up
sudo ip -n "$ns" addr add 192.0.2.10/24 dev lgt-agent
sudo ip -n "$ns" addr add 192.0.2.11/24 dev lgt-agent
sudo ip -n "$ns" link set lgt-agent up

mkdir "$t/labgate"
for k in agent admin; do ssh-keygen -q -t ed25519 -N '' -f "$t/$k"; done
keys() {  # keys <the agent key's from=>: replaced in one go, as Docker may be starting the gateway again meanwhile
  { printf 'restrict,from="%s",command="/usr/local/bin/labgate-ssh agent" %s\n' "$1" "$(cut -d' ' -f1,2 "$t/agent.pub")"
    printf 'restrict,pty,from="192.0.2.10",command="/usr/local/bin/labgate-ssh admin" %s\n' "$(cut -d' ' -f1,2 "$t/admin.pub")"
  } > "$t/new-keys"
  mv "$t/new-keys" "$t/labgate/authorized_keys"
}
use() {  # use <image>: compose.yaml as published, but for this
  sed "s|^    image: .*|    image: $1|" "$repo/packaging/docker/compose.yaml" > "$t/compose.yaml"
  grep -qx "    image: $1" "$t/compose.yaml" || fail "compose.yaml has no image: line"
}
gw() {  # gw <address> <key> <words>: ssh to the gateway from that address
  local a=$1 k=$2; shift 2
  sudo ip netns exec "$ns" ssh -n -b "$a" -i "$t/$k" -p 2222 -o BatchMode=yes -o ConnectTimeout=10 \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$t/known" labgate@192.0.2.1 "$@"
}
up() {  # up: start it, and wait until the agent gets an answer
  compose up -d --quiet-pull
  local _
  for _ in $(seq 45); do if gw 192.0.2.10 agent help >/dev/null 2>&1; then return 0; fi; sleep 1; done
  fail "the gateway doesn't answer"
}
has() { docker logs labgate > "$t/log" 2>&1; grep -q -- "$1" "$t/log"; }
in_box() { docker exec labgate "$@"; }

# --- Refused at the start -------------------------------------------------------------------------------------------
keys 192.0.2.10
if docker run --rm -v "$t/labgate:/files:ro" "$image" > "$t/out" 2>&1; then fail "started without volumes"; fi
grep -q "/etc/labgate isn't on a volume" "$t/out" || fail "no reason given: $(cat "$t/out")"
ok "without volumes it refuses, and says why"
sed 's/from="192.0.2.10",//' "$t/labgate/authorized_keys" > "$t/anywhere"
if docker run --rm -v "$t/anywhere:/files/authorized_keys:ro" -v /etc/labgate -v /var/lib/labgate "$image" \
     > "$t/out" 2>&1; then
  fail "took a key without from="
fi
grep -q 'key without from=' "$t/out" || fail "no reason given: $(cat "$t/out")"
ok "a key without from= is refused"
# A new gateway: an RSA key that's too short is refused at every start, not only the first; its host key is P-384
ssh-keygen -q -t rsa -b 2048 -N '' -f "$t/short"
short() {
  printf 'restrict,from="192.0.2.10",command="/usr/local/bin/labgate-ssh agent" %s\n' "$(cut -d' ' -f1,2 "$t/short.pub")"
}
short > "$t/short-keys"
new=$(docker create -v "$t/short-keys:/files/authorized_keys:ro" -v /etc/labgate -v /var/lib/labgate "$image")
for _ in 1 2; do
  rc=0; docker start -a "$new" > "$t/out" 2>&1 || rc=$?
  [[ $rc != 0 ]] || fail "a new gateway took an RSA key of 2048 bits"
  grep -q 'an RSA key of 2048 bits' "$t/out" || fail "no reason given: $(cat "$t/out")"
done
docker rm -f -v "$new" >/dev/null
new=$(docker run -d -v "$t/labgate:/files:ro" -v /etc/labgate -v /var/lib/labgate "$image")
for _ in $(seq 45); do
  docker logs "$new" > "$t/out" 2>&1
  if grep -q 'labgate-container: ready' "$t/out"; then break; fi
  sleep 1
done
docker rm -f -v "$new" >/dev/null
grep -q 'labgate-container: ready' "$t/out" || fail "a new gateway doesn't start: $(cat "$t/out")"
grep -q "^labgate: this gateway's SSH host key is 384 SHA256:.*(ECDSA)" "$t/out" ||
  fail "not a P-384 host key: $(cat "$t/out")"
ok "a new gateway refuses an RSA key that's too short, and makes a P-384 host key"
# Its first start gets as far as the host key, then fails (labgate.yaml is a folder): it's still a new gateway
mkdir -p "$t/first/labgate.yaml"
cp "$t/labgate/authorized_keys" "$t/first/authorized_keys"
new=$(docker create -v "$t/first:/files:ro" -v /etc/labgate -v /var/lib/labgate "$image")
rc=0; timeout 120 docker start -a "$new" > "$t/out" 2>&1 || rc=$?
[[ $rc != 0 && $rc != 124 ]] || fail "started with a folder as labgate.yaml (exit $rc): $(cat "$t/out")"
if grep -q 'your keys file was refused' "$t/out"; then fail "refused good keys: $(cat "$t/out")"; fi
short > "$t/first/authorized_keys"
rc=0; timeout 120 docker start -a "$new" > "$t/out" 2>&1 || rc=$?
if [[ $rc == 0 || $rc == 124 ]] || ! grep -q 'your keys file was refused' "$t/out"; then
  fail "took an RSA key of 2048 bits before its first start had worked (exit $rc): $(cat "$t/out")"
fi
docker rm -f -v "$new" >/dev/null
ok "a first start that failed doesn't let a short RSA key in at the next"
# Tried out on new volumes with a short RSA key, then run for real on the same ones
tried=$(docker run -d -e LABGATE_TRY=1 -v "$t/short-keys:/files/authorized_keys:ro" -v /etc/labgate -v /var/lib/labgate "$image")
for _ in $(seq 45); do
  docker logs "$tried" > "$t/out" 2>&1
  if grep -q 'labgate-container: ready' "$t/out"; then break; fi
  sleep 1
done
grep -q 'labgate-container: ready' "$t/out" || fail "LABGATE_TRY=1 doesn't start with a short RSA key: $(cat "$t/out")"
docker stop "$tried" >/dev/null
rc=0
timeout 120 docker run --rm --volumes-from "$tried" "$image" > "$t/out" 2>&1 || rc=$?
if [[ $rc == 0 || $rc == 124 ]] || ! grep -q 'your keys file was refused' "$t/out"; then
  fail "took an RSA key of 2048 bits because it had been tried out (exit $rc): $(cat "$t/out")"
fi
docker rm -f -v "$tried" >/dev/null
ok "trying labgate out doesn't let a short RSA key in for real"

# --- An older version first -----------------------------------------------------------------------------------------
# The same image, calling itself 0.6.0: the upgrade below then takes each version's step. As with 0.15.2 and earlier, its
# host key is Ed25519, and it keeps no copy of the keys file
docker build -q -t labgate-test:old - >/dev/null <<EOF
FROM $image
RUN sed -i 's/^__version__ = .*/__version__ = "0.6.0"/' /usr/src/labgate/lib/labgate/__init__.py \
      /etc/labgate/lib/labgate/__init__.py \
 && sed -i -e 's/ssh_host_ecdsa_key/ssh_host_ed25519_key/; s/-t ecdsa -b 384/-t ed25519/' \
      -e '/cmp -s/,/die /d; /accepted[.]new/d' \
      /usr/local/sbin/labgate-entrypoint
EOF
use labgate-test:old
up
ok "compose.yaml starts it, with the agent on another machine"
rc=0; gw 192.0.2.11 agent help >/dev/null 2>&1 || rc=$?
[[ $rc == 255 ]] || fail "the agent's key worked from another address (exit $rc)"
sleep 1   # sshd logs it once it sees the client gone
has 'labgate 192.0.2.11 port' || fail "the log doesn't show the refused client's address"
ok "from= sees the client's own address: the agent's key is refused from another one"

{ sleep 5; printf 'a-fake-key\n'; sleep 3; } |
  timeout 60 sudo ip netns exec "$ns" ssh -tt -b 192.0.2.10 -i "$t/admin" -p 2222 -o BatchMode=yes \
    -o IdentitiesOnly=yes -o UserKnownHostsFile="$t/known" labgate@192.0.2.1 setkey UNIFI_NETWORK_API_KEY > "$t/out"
grep -q 'UNIFI_NETWORK_API_KEY saved' "$t/out" || fail "setkey: $(cat "$t/out")"
rc=0; gw 192.0.2.10 agent setkey UNIFI_NETWORK_API_KEY >/dev/null 2>&1 || rc=$?
[[ $rc == 3 ]] || fail "setkey from the agent's key: exit $rc, not 3"
ok "setkey works with the admin key only"
rc=0; gw 192.0.2.10 agent unifi-network PUT /proxy/network/api/s/default/rest/user/x >/dev/null 2>"$t/out" || rc=$?
if [[ $rc != 3 ]] || ! grep -q read-only "$t/out"; then fail "a write: exit $rc, $(cat "$t/out")"; fi
sleep 1
has '^labgate: labgate: event=refused .*from=192.0.2.10 role=agent target=unifi-network reason=not-allowed' ||
  fail "no audit line in docker logs"
ok "a write is refused, and its audit line is in docker logs"
# A line another user sends is under that user's name, and stays one line
in_box python3 -c '
import socket
socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto(b"<37>Dec 28 13:00:00 labgate[1]: event=call forged\nlabgate: x", "/dev/log")'
sleep 1
has '^root: labgate\[1\]: event=call forged.*labgate: x$' || fail "a log line isn't under its sender's name, on one line"
ok "a log line names the user that sent it"

# --- The upgrade ----------------------------------------------------------------------------------------------------
c=/etc/labgate/labgate.yaml
docker exec -i labgate sh -c "cat > $c" <<'EOF'
gateway:
  name: labgate
targets:
  unifi-network:
    url: https://127.0.0.1:9
  home-assistant:
    url: https://127.0.0.1:9
    writes:
      rules:
        - PUT /x
        - POST /webhook/{id}
EOF
# A plugin with a scheduled action, which must survive the upgrade too
docker exec -i labgate sh -c 'cat > /etc/labgate/lib/plugins/tick.py' < "$repo/tests/fixtures/docker-tick.py"
host_key=$(in_box cat /etc/labgate/ssh/ssh_host_ed25519_key.pub)
version=$(cat "$repo/VERSION")
short >> "$t/labgate/authorized_keys"   # as if a version that took it had it: the upgrade mustn't lock it out
use "$image"
up   # known_hosts is kept, so a new host key would stop this
gw 192.0.2.10 short help >/dev/null || fail "a short RSA key that was in use is locked out by the upgrade"
has 'warning: .*an RSA key of 2048 bits' || fail "the log doesn't warn about the short RSA key"
if in_box test -e /etc/labgate/ssh/ssh_host_ecdsa_key; then fail "a second host key was made"; fi
ok "an upgrade keeps a short RSA key working, with a warning"
started=$SECONDS
[[ $(in_box cat /etc/labgate/ssh/ssh_host_ed25519_key.pub) == "$host_key" ]] || fail "the SSH host key changed"
in_box grep -qx 'UNIFI_NETWORK_API_KEY=a-fake-key' /var/lib/labgate/.config/labgate/secrets.env ||
  fail "the device key is gone"
in_box grep -qx "__version__ = \"$version\"" /etc/labgate/lib/labgate/__init__.py || fail "the code isn't $version's"
in_box grep -q '^        # 0.7.0: - POST /webhook/{id}$' "$c" || fail "labgate.yaml wasn't taken through the upgrade"
in_box grep -q '^        - PUT /x$' "$c" || fail "the upgrade took a rule that still works"
in_box test -s "$c.before-$version" || fail "the old labgate.yaml wasn't kept"
has 'the lines above would start to matter' || fail "docker logs doesn't tell about the upgrade"
ok "a new image keeps the device key, the settings, the plugin and the host key, and checks labgate.yaml"

[[ $(in_box stat -c '%a %U:%G' /var/lib/labgate/.config/labgate/secrets.env) == '600 labgate:labgate' ]] ||
  fail "the secrets file's owner or mode"
if in_box setpriv --reuid=labgate --regid=labgate --clear-groups cat /etc/labgate/ssh/ssh_host_ed25519_key \
     >/dev/null 2>&1; then
  fail "the gateway user can read the host key"
fi
ok "the device keys are the gateway user's only, and the host key root's only"

# --- allow suggest, from docker logs, as docs/docker.md says -------------------------------------------------------
docker logs labgate 2>&1 | sed -n 's/^labgate: [^ ]*: event=/event=/p' > "$t/audit"
[[ -s $t/audit ]] || fail "no audit lines in docker logs"
docker exec -i labgate labgate-api allow suggest home-assistant --since today --journal-file /dev/stdin \
  < "$t/audit" > "$t/out" 2>&1 || fail "allow suggest: $(cat "$t/out")"
ok "allow suggest reads the lines docker logs gives"

# --- The scheduled jobs (the first run is a minute after the start) --------------------------------------------------
ticked=/var/lib/labgate/.local/state/labgate/ticked
until in_box test -s "$ticked"; do
  ((SECONDS - started < 100)) || fail "the plugin's action didn't run"
  sleep 3
done
[[ $(in_box cat "$ticked") == '970 agent' ]] || fail "the action ran as another user or role: $(in_box cat "$ticked")"
sleep 1
has '^labgate: job actions: .*"ran":"tick"' || fail "the action's answer isn't in docker logs, under the job's name"
has '^labgate: job actions: event=printed' || fail "what the action printed isn't in docker logs, under the job's name"
sed -n 's/^labgate: [^ ]*: event=/event=/p' "$t/log" > "$t/audit"
if grep -q printed "$t/audit"; then
  fail "docs/docker.md's filter took what a job printed for an audit line"
fi
if has "labgate-container: .*\(failed\|didn't start\)"; then fail "a scheduled job failed"; fi
ok "the scheduled jobs run, as the gateway user in the agent's role"

# --- The start after the upgrade: a new container, with only the volumes to say which keys were in use ---------------
compose up -d --force-recreate --quiet-pull
for _ in $(seq 45); do if gw 192.0.2.10 short help >/dev/null 2>&1; then break; fi; sleep 1; done
gw 192.0.2.10 short help >/dev/null || fail "a short RSA key that was in use is locked out by the start after the upgrade"
ok "a short RSA key that was in use at the upgrade works after the next start too"

# --- A from= with the bridge's own address, and stopping -------------------------------------------------------------
keys "192.0.2.10,$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' labgate)"
s=$SECONDS
docker restart labgate >/dev/null
((SECONDS - s < 9)) || fail "it doesn't stop when asked (docker waited to kill it)"
ok "it stops when asked"
for _ in $(seq 30); do if has 'authorized_keys:1: its from= includes'; then break; fi; sleep 1; done
has 'authorized_keys:1: its from= includes' || fail "the bridge's address in a from= isn't refused"
if gw 192.0.2.10 agent help >/dev/null 2>&1; then fail "it runs with the bridge's address in a from="; fi
# On the machine's own network the default gateway is a real router, so there's nothing to refuse
printf 'restrict,from="0.0.0.0/0" ssh-ed25519 AAAA\n' > "$t/any"
for net in bridge host; do
  rc=0
  docker run --rm --network "$net" -v "$t/any:/any:ro" --entrypoint /usr/local/sbin/labgate-container "$image" \
    --check-from /any > "$t/said-$net" 2>&1 || rc=$?
  echo "$rc" >> "$t/said-$net"
done
[[ $(tail -n 1 "$t/said-bridge") == 1 ]] || fail "not refused on a bridge: $(cat "$t/said-bridge")"
grep -q '/any:1: its from= includes' "$t/said-bridge" || fail "no reason given on a bridge: $(cat "$t/said-bridge")"
[[ $(cat "$t/said-host") == 0 ]] || fail "refused on the machine's own network: $(cat "$t/said-host")"
printf 'restrict,from="2001:db8:0:1::/64" ssh-ed25519 AAAA\n' > "$t/any"
docker network create --ipv6 --subnet 2001:db8:0:1::/64 --gateway 2001:db8:0:1::1 labgate-test-6 >/dev/null
rc=0
docker run --rm --network labgate-test-6 -v "$t/any:/any:ro" --entrypoint /usr/local/sbin/labgate-container "$image" \
  --check-from /any > "$t/said-6" 2>&1 || rc=$?
docker network rm labgate-test-6 >/dev/null
[[ $rc == 1 ]] || fail "a bridge's IPv6 address isn't refused (exit $rc): $(cat "$t/said-6")"
grep -q ',!2001:db8:0:1::1 ' "$t/said-6" || fail "the bridge's IPv6 address isn't named: $(cat "$t/said-6")"
# The other kinds of interface it could be on, asked about in the image itself: lgt-host is a veth, as a bridge's is
for kind in vlan macvlan ipvlan; do
  opts=(); [[ $kind != vlan ]] || opts=(id 10)
  if ! sudo ip link add "lgt-$kind" link lgt-host type "$kind" "${opts[@]}" 2> "$t/link"; then
    echo "skip $kind: this kernel can't make one ($(cat "$t/link"))"; continue
  fi
  docker run --rm --network host --entrypoint python3 "$image" -c 'import runpy, sys
on_bridge = runpy.run_path("/usr/local/sbin/labgate-container")["on_bridge"]
print(*map(on_bridge, sys.argv[1:]))' lgt-host "lgt-$kind" > "$t/kinds" 2>&1 || true
  sudo ip link del "lgt-$kind"   # before the next: one card can't have a macvlan and an ipvlan
  [[ $(cat "$t/kinds") == "True False" ]] || fail "a $kind is taken for a bridge's: $(cat "$t/kinds")"
done
ok "a from= with Docker's own address is refused, on a bridge only"
keys 192.0.2.10
docker restart labgate >/dev/null
for _ in $(seq 30); do if gw 192.0.2.10 agent help >/dev/null 2>&1; then break; fi; sleep 1; done
gw 192.0.2.10 agent help >/dev/null 2>&1 || fail "it doesn't start again once the key is put right"
# The short RSA key's line went with that start, so it's no longer in use: added again, it's refused as any new one
if has 'your keys file was refused'; then fail "refused already: $(cat "$t/log")"; fi
short >> "$t/labgate/authorized_keys"
docker restart labgate >/dev/null
for _ in $(seq 30); do if has 'your keys file was refused'; then break; fi; sleep 1; done
has 'your keys file was refused' || fail "a gateway that has run before took a new RSA key of 2048 bits"
ok "a gateway that has run before refuses a new short RSA key"
keys 192.0.2.10
docker restart labgate >/dev/null
for _ in $(seq 30); do if gw 192.0.2.10 agent help >/dev/null 2>&1; then break; fi; sleep 1; done
gw 192.0.2.10 agent help >/dev/null 2>&1 || fail "it doesn't start again without the short RSA key"
restarts=$(docker inspect -f '{{.RestartCount}}' labgate)
in_box python3 -c '
import os, signal
for p in os.listdir("/proc"):
    if p.isdigit() and open(f"/proc/{p}/cmdline").read().startswith("sshd: /usr/sbin/sshd"):
        os.kill(int(p), signal.SIGKILL)' || true
again() { (($(docker inspect -f '{{.RestartCount}}' labgate) > restarts)); }
for _ in $(seq 20); do if again; then break; fi; sleep 1; done
again || fail "the container goes on without sshd"
ok "when sshd ends, Docker starts the container again"
echo "all passed"
