#!/usr/bin/env bash
# The guided installer (packaging/proxmox/labgate-install.sh), with no Proxmox VE: stub pct, pvesh, pvesm and pveam on
# PATH, and a fake container root. The stub pct logs every call, copies what's pushed into the fake root, runs what
# the installer runs in the container there (the gateway's own Python, from the release tarball built here), and
# stands in for install.sh (copies the code, the config and the webhook into place). Checked: the authorized_keys
# written (restrict, forced command, pty only for admin, from= addresses only, a DNS name looked up), the container
# create-lxc.sh makes, the labgate.yaml init's render writes, the device key stored as setkey stores it (and never on
# a command line), the finish (ssh command, Host labgate block, first read), a generated agent key shown once and not
# kept, unifi-access's port and pin, the certificate override, the interactive questions on a pty (each answer read, a
# bad one asked again, the key typed hidden), the dry run (nothing made), the release pin
# (tools/pin-installer.sh), and refusals of bad answers before anything is made: a pattern or an unknown name as an
# address, a too-wide network, a wrong sha256, a release from before the installer, a private key, the admin key the
# agent's, http://, an unknown type, a reserved name, no key file. And on a plain Debian or Ubuntu machine (no pct): its
# questions, dry run and refusals; CI's install job runs that install for real. Needs root (CI's containers),
# python3-yaml, openssh-client.
set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(dirname "$here")
inst=$repo/packaging/proxmox/labgate-install.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fails=0
pass() { echo "ok: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
expect() { if eval "$2"; then pass "$1"; else fail "$1"; [[ -z ${3:-} ]] || sed 's/^/    /' "$3" | tail -40; fi; }

if [[ $(id -u) != 0 ]]; then echo "skipped: needs root (CI's containers)"; exit 0; fi

# A release tarball of this tree, as release.yml's (no .git, no tests)
ver=v9.9.9
mkdir -p "$T/pkg/labgate-$ver"
(cd "$repo" && tar --exclude=.git --exclude=./tests -cf - .) | tar -xf - -C "$T/pkg/labgate-$ver"
tar -czf "$T/labgate-$ver.tar.gz" -C "$T/pkg" "labgate-$ver"
sha=$(sha256sum "$T/labgate-$ver.tar.gz" | cut -d' ' -f1)
# And one like a release from before the installer: no keys.store
mkdir -p "$T/old/labgate-v0.1.0"; cp -a "$T/pkg/labgate-$ver/." "$T/old/labgate-v0.1.0"
sed -i 's/^def store(/def _not_store(/' "$T/old/labgate-v0.1.0/lib/labgate/keys.py"
tar -czf "$T/labgate-v0.1.0.tar.gz" -C "$T/old" labgate-v0.1.0
# And one with the installer, from before labgate had frigate
mkdir -p "$T/old/labgate-v0.2.0"; cp -a "$T/pkg/labgate-$ver/." "$T/old/labgate-v0.2.0"
rm "$T/old/labgate-v0.2.0/lib/labgate/targets/frigate.py"
tar -czf "$T/labgate-v0.2.0.tar.gz" -C "$T/old" labgate-v0.2.0

# One that doesn't know Ubuntu
mkdir -p "$T/old/labgate-v0.15.1"; cp -a "$T/pkg/labgate-$ver/." "$T/old/labgate-v0.15.1"
sed -i "/'ubuntu 24.04'/d" "$T/old/labgate-v0.15.1/install.sh"
tar -czf "$T/labgate-v0.15.1.tar.gz" -C "$T/old" labgate-v0.15.1

# And one from before 0.15.0: its install.sh has no --dedicated-host
mkdir -p "$T/old/labgate-v0.14.1"; cp -a "$T/pkg/labgate-$ver/." "$T/old/labgate-v0.14.1"
sed -i '/^ *--dedicated-host) /d' "$T/old/labgate-v0.14.1/install.sh"
tar -czf "$T/labgate-v0.14.1.tar.gz" -C "$T/old" labgate-v0.14.1

ssh-keygen -q -t ed25519 -N "" -C agent -f "$T/agent" </dev/null
ssh-keygen -q -t ed25519 -N "" -C admin -f "$T/admin" </dev/null
apub=$(cut -d' ' -f1,2 "$T/agent.pub")
dpub=$(cut -d' ' -f1,2 "$T/admin.pub")
printf 'test-api-key-1234\n' > "$T/devkey"
printf 'https://hooks.slack.com/services/T000/B000/XXXX\n' > "$T/webhook"

# --- Stubs ---------------------------------------------------------------------------------------------------------
B=$T/bin; mkdir -p "$B"
export STUB_ROOT=$T/ct STUB_LOG=$T/pct.log
cat > "$B/pvesh" <<'EOF'
#!/usr/bin/env bash
echo "pvesh $*" >> "$STUB_LOG"
[[ $* == "get /cluster/nextid" ]] && echo 123
[[ $* == "get /cluster/resources --type vm --output-format json" ]] && echo "${STUB_RESOURCES:-[]}"
if [[ $* == "get /cluster/nextid --vmid "* ]]; then
  id=${!#}
  [[ " ${STUB_TAKEN:-} " != *" $id "* ]] || { echo "VM $id already exists" >&2; exit 1; }
  echo "$id"
fi
EOF
cat > "$B/pvesm" <<'EOF'
#!/usr/bin/env bash
echo "pvesm $*" >> "$STUB_LOG"
printf 'Name Type Status Total Used Available %%\nlocal-zfs zfspool active 1 1 1 1%%\n'
EOF
cat > "$B/pveam" <<'EOF'
#!/usr/bin/env bash
echo "pveam $*" >> "$STUB_LOG"
case $1 in
  available) echo "system          debian-13-standard_13.1-2_$(dpkg --print-architecture).tar.zst" ;;
  list) echo "NAME SIZE" ;;
esac
exit 0
EOF
cat > "$B/curl" <<'EOF'
#!/usr/bin/env bash
echo "curl $*" >> "$STUB_LOG"; exit 1
EOF
cat > "$B/pct" <<'EOF'
#!/usr/bin/env bash
# pct, faked: the container is $STUB_ROOT
R=$STUB_ROOT
echo "pct $*" >> "$STUB_LOG"   # plain words (the checks grep them), one call a line but the helper's code and the host key's
rw() {  # the container's paths the installer uses, in the fake root
  case $1 in
    /etc/labgate/lib|/etc/labgate/labgate-api|/root/*) echo "$R$1" ;;
    HOME=/var/lib/labgate) echo "HOME=$R/var/lib/labgate" ;;
    *) echo "$1" ;;
  esac
}
case $1 in
  status) exit 2 ;;
  create|start) [[ ${STUB_FAIL:-} != "$1" ]] || { echo "$1 failed (stub)" >&2; exit 1; }; exit 0 ;;
  push) mkdir -p "$(dirname "$R$4")"; cp "$3" "$R$4"; exit 0 ;;
  exec) shift 3 ;;   # exec <vmid> --
  *) exit 0 ;;
esac
case $1 in
  getent) exit 0 ;;
  hostname) [[ ${STUB_FAIL:-} != hostname ]] || exit 1; echo "192.0.2.50 "; exit 0 ;;
  rm) exit 0 ;;   # kept, to be checked
  sh) # create-lxc.sh's host key, really made, and other keys removed: each time, one of another type is there first
    if [[ $3 == *'cd /etc/ssh'* ]]; then
      [[ ${STUB_FAIL:-} != hostkey ]] || { echo "ssh-keygen failed (stub)" >&2; exit 1; }
      mkdir -p "$R/etc/ssh"; touch "$R/etc/ssh/ssh_host_ed25519_key" "$R/etc/ssh/ssh_host_ed25519_key.pub"
      # the first boot makes it again as P-256, after install.sh
      [[ ${STUB_FAIL:-} != p256 || $3 == *ssh-keygen* ]] || echo "ecdsa-sha2-nistp256 AAAA" > "$R/etc/ssh/ssh_host_ecdsa_key.pub"
      cmd=${3//cd \/etc\/ssh/cd $R/etc/ssh}
      [[ $cmd != "$3" ]] || { echo "stub: no cd /etc/ssh to move, and it would remove this machine's own keys" >&2; exit 1; }
      exec sh -c "${cmd//timeout 60 systemctl is-system-running --wait/true}"   # not this machine's boot
    fi
    # the host keys' fingerprints, the last file unreadable
    [[ $3 != *ssh_host_* ]] || { echo "384 SHA256:stubhostkey root@labgate (ECDSA)"; echo "${STUB_HOSTKEY2:-}"; exit 1; }
    exec sh -c "${3//\/root\//$R/root/}" ;;
  */install.sh)   # install.sh, faked: the code, the config and the webhook into place
    [[ ${STUB_FAIL:-} != install ]] || { echo "install failed (stub)" >&2; exit 1; }
    [[ ${STUB_FAIL:-} != TERM && ${STUB_FAIL:-} != HUP ]] || { kill -s "$STUB_FAIL" "$PPID"; exit 0; }   # create-lxc.sh
    shift; src=$R/root/labgate-src; d=$R/etc/labgate
    mkdir -p "$d/lib"; rm -rf "$d/lib/labgate"; cp -R "$src/lib/labgate" "$d/lib/"; install -m 0755 "$src/labgate-api" "$d/"
    [[ -e $d/labgate.yaml ]] || install -m 0644 "$src/packaging/config/labgate.yaml.example" "$d/labgate.yaml"
    while [[ $# -gt 0 ]]; do
      case $1 in
        --config) install -m 0644 "$(rw "$2")" "$d/labgate.yaml" ;;
        --slack-webhook) install -m 0640 "$(rw "$2")" "$d/slack-webhook" ;;
      esac
      shift 2
    done
    exit 0 ;;
esac
[[ $1 == setsid ]] && shift 2               # setsid -w
[[ $1 == runuser ]] && shift 3              # runuser -u labgate --
args=(); for a in "$@"; do args+=("$(rw "$a")"); done
exec "${args[@]}"
EOF
chmod +x "$B"/*
plain_path=$PATH   # no Proxmox VE tools on it: a plain Debian machine
export PATH=$B:$PATH

fresh() { rm -rf "$STUB_ROOT" "$STUB_LOG"; mkdir -p "$STUB_ROOT/root"; : > "$STUB_LOG"; }

# on_pty ANSWERS-FILE CMD...: CMD on a terminal (a pty), each line of ANSWERS-FILE typed once the terminal shows a
# question (output ending ": "); what it showed (\r\n as \n), then "EXIT <code>" and "UNUSED <answers not asked
# for>". Gives up after 120 s quiet, killing it (EXIT timeout).
cat > "$T/pty.py" <<'PY'
import os, pty, select, signal, sys
answers = [a for a in open(sys.argv[1]).read().split("\n")][:-1]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[2], sys.argv[2:])
out, since = b"", b""
while True:
    r, _, _ = select.select([fd], [], [], 120)
    if not r:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        sys.stdout.write(out.decode(errors="replace").replace("\r\n", "\n") + "\nEXIT timeout\n")
        sys.exit(0)
    try:
        b = os.read(fd, 4096)
    except OSError:
        break
    if not b:
        break
    out += b
    since += b
    if answers and since.endswith(b": "):
        os.write(fd, (answers.pop(0) + "\n").encode())
        since = b""
_, status = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace").replace("\r\n", "\n"))
print(f"\nEXIT {os.waitstatus_to_exitcode(status)}\nUNUSED {len(answers)}")
PY
on_pty() { local a=$1; shift; python3 -I "$T/pty.py" "$a" "$@"; }
base=(--non-interactive --tarball "$T/labgate-$ver.tar.gz" --sha256 "$sha")
w=/usr/local/bin/labgate-ssh

# --- A full run: unifi-network, agent and admin keys -----------------------------------------------------------------
fresh
bash "$inst" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent.pub" \
  --admin-key "$T/admin.pub" --admin-address 198.51.100.7 \
  --device-type unifi-network --device-url https://127.0.0.1:1 --device-key-file "$T/devkey" --device-tls-insecure \
  > "$T/out" 2>&1
rc=$?
expect "full run: installed, the check not passed (no device), exit 3" "[[ $rc == 3 ]]" "$T/out"
printf '%s\n' "# labgate: written by labgate-install.sh. Who may call the gateway, and as which role." \
  "restrict,from=\"192.0.2.10\",command=\"$w agent\" $apub agent" \
  "restrict,pty,from=\"198.51.100.7\",command=\"$w admin\" $dpub admin" > "$T/want-keys"
expect "authorized_keys pushed as written: restrict, forced command, from=, pty for admin only" \
  "cmp -s '$T/want-keys' '$STUB_ROOT/root/labgate-keys'" "$STUB_ROOT/root/labgate-keys"
expect "create-lxc.sh made container 123 on the default storage, DHCP on vmbr0, 1 core, 256 MB" \
  "grep -q '^pct create 123 .*--cores 1 --memory 256 .*--rootfs local-zfs:2 --net0 name=eth0,bridge=vmbr0,ip=dhcp,firewall=1' '$STUB_LOG'" "$STUB_LOG"
y=$STUB_ROOT/etc/labgate/labgate.yaml
h=$STUB_ROOT/etc/ssh
expect "its only host key is a P-384 one, and sshd is told to offer it" \
  "[[ \$(cd '$h' && echo ssh_host_*) == 'ssh_host_ecdsa_key ssh_host_ecdsa_key.pub' ]] && grep -q '^ecdsa-sha2-nistp384 ' '$h/ssh_host_ecdsa_key.pub' && [[ \$(cat '$h/sshd_config.d/10-labgate-host-key.conf') == 'HostKey /etc/ssh/ssh_host_ecdsa_key' ]]" "$STUB_LOG"
expect "the host key is made before install.sh restarts sshd" \
  "awk '/HostKey/ {k=NR} /install.sh --keys/ {i=NR} END {exit !(k && i && k < i)}' '$STUB_LOG'" "$STUB_LOG"
expect "labgate.yaml from init's render: the target, its URL and site, read-only, no notifier" \
  "grep -q '^  unifi-network:' '$y' && grep -q 'type: \"unifi-network\"' '$y' && grep -q 'url: \"https://127.0.0.1:1\"' '$y' && grep -q 'site: \"default\"' '$y' && grep -q '^notify: none' '$y' && grep -q 'name: \"labgate\"' '$y' && ! grep -q '^ *writes:' '$y'" "$y"
expect "labgate.yaml loads as the gateway's" \
  "python3 -I -c 'import sys; sys.path.insert(0, \"$repo/lib\"); from labgate import config; config.parse(open(\"$y\").read(), \"$y\", later=True)'"
expect "installed with install.sh --config" "grep -q '^pct exec 123 -- /root/labgate-src/install.sh --config /root/labgate-guided.yaml\$' '$STUB_LOG'" "$STUB_LOG"
s=$STUB_ROOT/var/lib/labgate/.config/labgate/secrets.env
expect "the device key stored as setkey stores it (secrets.env, 0600)" \
  "grep -qx 'UNIFI_NETWORK_API_KEY=test-api-key-1234' '$s' && [[ \$(stat -c %a '$s') == 600 ]]"
expect "--device-tls-insecure stored as its override" "grep -qx 'UNIFI_NETWORK_TLS_INSECURE=1' '$s'"
expect "the device key never on a command line" "! grep -q test-api-key-1234 '$STUB_LOG' && ! grep -q test-api-key-1234 '$T/out'"
expect "check ran in the container as the gateway user" "grep -q 'runuser -u labgate -- env -i HOME=/var/lib/labgate .*/etc/labgate/labgate-api check' '$STUB_LOG'" "$STUB_LOG"
expect "the finish: Host labgate block, the first read, the admin alias, the host key" \
  "grep -qx 'Host labgate' '$T/out' && grep -qx '  HostName 192.0.2.50' '$T/out' && grep -qx '  User labgate' '$T/out' && grep -q \"ssh labgate unifi-network GET /proxy/network/integration/v1/sites --jq '.data\\[\\].name'\" '$T/out' && grep -qx 'Host labgate-admin' '$T/out' && grep -qF \"its key's fingerprint is SHA256:stubhostkey,\" '$T/out'" "$T/out"

# --- proxmox-ve, a DNS name for the agent, a generated agent key, Slack, no admin key --------------------------------
# On a terminal: a generated private key is shown only on one
fresh
echo > "$T/enter"
# (and the cluster's guest list unreadable: the same-name check is skipped, said)
STUB_RESOURCES='not json' on_pty "$T/enter" bash "$inst" "${base[@]}" --agent-address localhost --generate-agent-key \
  --no-admin-key --vmid 456 --ip 192.0.2.60/24 --gw 192.0.2.1 --vlan 20 --device-type proxmox-ve --device-name pve \
  --device-address 127.0.0.1 --device-token-id 'labgate@pve!gw' --device-key-file "$T/devkey" --slack-webhook "$T/webhook" > "$T/out" 2>&1
expect "second run: exit 3" "grep -qx 'EXIT 3' '$T/out'" "$T/out"
expect "the generated key: it waits for Enter before making the container" \
  "grep -qx 'UNUSED 0' '$T/out' && grep -q 'Saved it? Press Enter to make the container' '$T/out'" "$T/out"
expect "an unreadable guest list: a warning, and the run goes on" \
  "grep -q \"couldn't list the cluster's guests, so an earlier run's container wasn't looked for\" '$T/out'" "$T/out"
k=$STUB_ROOT/root/labgate-keys
expect "a DNS name is looked up: from= has its addresses, not the name" \
  "grep -q 'restrict,from=\"[^\"]*127.0.0.1' '$k' && ! grep -q localhost '$k' && grep -q 'localhost is .*127.0.0.1' '$T/out'" "$T/out"
expect "the generated agent key: in the keys file, its private key shown once, nothing kept" \
  "[[ \$(grep -c 'BEGIN OPENSSH PRIVATE KEY' '$T/out') == 1 ]] && [[ \$(grep -c 'command=\"$w agent\" ecdsa-sha2-nistp384 ' '$k') == 1 ]] && ! compgen -G '/dev/shm/labgate-key.*' >/dev/null" "$T/out"
expect "no admin key line" "! grep -q 'labgate-ssh admin' '$k'"
expect "fixed address, gateway and VLAN passed to the container" \
  "grep -q '^pct create 456 .*--net0 name=eth0,bridge=vmbr0,ip=192.0.2.60/24,firewall=1,gw=192.0.2.1,tag=20' '$STUB_LOG'" "$STUB_LOG"
y=$STUB_ROOT/etc/labgate/labgate.yaml
expect "proxmox-ve's URL with its port, Slack through the installed webhook" \
  "grep -q 'url: \"https://127.0.0.1:8006\"' '$y' && grep -q 'webhook_file: \"/etc/labgate/slack-webhook\"' '$y' && cmp -s '$T/webhook' '$STUB_ROOT/etc/labgate/slack-webhook'" "$y"
s=$STUB_ROOT/var/lib/labgate/.config/labgate/secrets.env
expect "the token ID and secret stored" "grep -qx 'PVE_TOKEN_ID=labgate@pve!gw' '$s' && grep -qx 'PVE_TOKEN_SECRET=test-api-key-1234' '$s'"
expect "proxmox-ve's first read" "grep -q 'ssh labgate pve GET /version' '$T/out' && ! grep -qx 'Host labgate-admin' '$T/out'" "$T/out"

# --- unifi-access: its API's port and its certificate pin ------------------------------------------------------------
fresh
STUB_HOSTKEY2="256 SHA256:stubother root@labgate (ED25519)" \
  bash "$inst" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent.pub" --no-admin-key \
  --device-type unifi-access --device-name door --device-address 127.0.0.1 \
  --device-cert-sha256 "sha256 Fingerprint=$(printf 'AB:%.0s' {1..31})AB" --device-key-file "$T/devkey" > "$T/out" 2>&1
y=$STUB_ROOT/etc/labgate/labgate.yaml
expect "unifi-access: port 12445, the pin as openssl prints it, the token stored" \
  "grep -q 'url: \"https://127.0.0.1:12445\"' '$y' && grep -q 'cert_sha256: \"AB:' '$y' && grep -qx 'DOOR_TOKEN=test-api-key-1234' '$STUB_ROOT/var/lib/labgate/.config/labgate/secrets.env'" "$T/out"

expect "a gateway with several host keys: every fingerprint, with its type" \
  "grep -q \"only if it's one of these\" '$T/out' && grep -qx '  SHA256:stubhostkey (ECDSA)' '$T/out' && grep -qx '  SHA256:stubother (ED25519)' '$T/out'" "$T/out"

# --- frigate: its port, a user name beside the password, and a pin only when it's given ------------------------------
fresh
frig=(--agent-address 192.0.2.10 --agent-key "$T/agent.pub" --no-admin-key --device-type frigate --device-address 127.0.0.1
      --device-key-file "$T/devkey")
bash "$inst" "${base[@]}" "${frig[@]}" --device-username viewer1 > "$T/out" 2>&1
y=$STUB_ROOT/etc/labgate/labgate.yaml s=$STUB_ROOT/var/lib/labgate/.config/labgate/secrets.env
expect "frigate: port 8971, no pin unless given, the user name and password stored" \
  "grep -q 'url: \"https://127.0.0.1:8971\"' '$y' && ! grep -q '^ *cert_sha256:' '$y' && grep -qx 'FRIGATE_USERNAME=viewer1' '$s' && grep -qx 'FRIGATE_PASSWORD=test-api-key-1234' '$s'" "$T/out"
expect "frigate's first read" "grep -q 'ssh labgate frigate GET /stats' '$T/out'" "$T/out"
fresh
bash "$inst" "${base[@]}" "${frig[@]}" --device-cert-sha256 "$(printf 'ab%.0s' {1..32})" > "$T/out" 2>&1
y=$STUB_ROOT/etc/labgate/labgate.yaml s=$STUB_ROOT/var/lib/labgate/.config/labgate/secrets.env
expect "frigate: a pin given is written, the user name is labgate by default" \
  "grep -q 'cert_sha256: \"abab' '$y' && grep -qx 'FRIGATE_USERNAME=labgate' '$s'" "$T/out"

# --- Refused before anything is made ---------------------------------------------------------------------------------
refused() {  # refused <message (grep -E)> <name> <installer args...>
  local msg=$1 name=$2; shift 2
  fresh
  if bash "$inst" "$@" > "$T/out" 2>&1; then
    fail "$name: accepted"; tail -20 "$T/out"
  elif ! grep -qE -e "$msg" "$T/out"; then
    fail "$name: refused, but not with /$msg/"; tail -20 "$T/out"
  elif grep -qE '^pct (create|exec|push)' "$STUB_LOG"; then
    fail "$name: refused, but after touching a container"
  else
    pass "$name"
  fi
}
good=(--agent-key "$T/agent.pub" --no-admin-key --device-type unifi-network --device-url https://192.0.2.1
      --device-key-file "$T/devkey")
refused "isn't an IP address, a network or a DNS name" "a pattern as the agent's address" "${base[@]}" "${good[@]}" --agent-address '192.0.2.*'
refused "can't find agent.invalid's address" "a name that doesn't resolve" "${base[@]}" "${good[@]}" --agent-address agent.invalid
refused "wider than a /8" "a too-wide network (install.sh's own check)" "${base[@]}" "${good[@]}" --agent-address 198.51.100.0/7
refused "isn't an IP address" "an address out of range" "${base[@]}" "${good[@]}" --agent-address 192.0.2.300
refused "a release from before this installer" "a release too old for it" --non-interactive \
  --tarball "$T/labgate-v0.1.0.tar.gz" --agent-address 192.0.2.10 "${good[@]}"
refused "labgate-v0.2.0.tar.gz is a release from before labgate had frigate" "a release from before the device's type" \
  --non-interactive --tarball "$T/labgate-v0.2.0.tar.gz" "${frig[@]}"
refused "its sha256 is [0-9a-f]{64}, not 0{64}" "a wrong sha256" --non-interactive --tarball "$T/labgate-$ver.tar.gz" \
  --sha256 "$(printf '0%.0s' {1..64})" --agent-address 192.0.2.10 "${good[@]}"
refused "must be 64 lower-case hex" "a malformed sha256" --non-interactive --version "$ver" --sha256 xyz \
  --agent-address 192.0.2.10 "${good[@]}"
refused "is a private key" "a private key as the agent's" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent" \
  --no-admin-key --device-type unifi-network --device-url https://192.0.2.1 --device-key-file "$T/devkey"
# Kinds of key. install.sh's own check has its tests in test-install-keys.sh; what the two share is the same text
for f in key_fields rsa_bits; do
  for s in "$inst" "$repo/install.sh"; do sed -n "/^$f() {/,/^}/p" "$s"; done > "$T/fn"
  n=$(wc -l < "$T/fn")
  expect "$f is the same here and in install.sh" \
    "(( n > 4 )) && cmp -s <(head -n $((n / 2)) '$T/fn') <(tail -n $((n / 2)) '$T/fn')" "$T/fn"
done
expect "the shortest RSA key taken is the same here and in install.sh" \
  "[[ \$(grep -ho '^MIN_RSA_BITS=[0-9]*' '$inst' '$repo/install.sh' | uniq -c | awk '{print \$1}') == 2 ]]"
key_args() {  # key_args <.pub file>: every answer, with that agent key, in kargs
  kargs=("${base[@]}" --agent-address 192.0.2.10 --agent-key "$1" --no-admin-key --device-type unifi-network
         --device-url https://192.0.2.1 --device-key-file "$T/devkey")
}
for bits in 2048 3072; do ssh-keygen -q -t rsa -b "$bits" -N "" -C x -f "$T/rsa$bits" </dev/null; done
printf 'ssh-%s AAAAB3NzaC1kc3M= x\n' dss > "$T/dsa.pub"
printf 'ssh-%s %s x\n' ed25519 "$(cut -d' ' -f2 "$T/rsa3072.pub")" > "$T/mixed.pub"
sed 's/^\(.\{200\}\).*/\1/' "$T/rsa3072.pub" > "$T/part.pub"
for k in "rsa2048:that's an RSA key of 2048 bits, which is too short" "dsa:that's a DSA key" \
         "mixed:doesn't read as an SSH public key" "part:doesn't read as an SSH public key"; do
  key_args "$T/${k%%:*}.pub"
  refused "${k#*:}" "a key refused: ${k%%:*}" "${kargs[@]}"
done
key_args "$T/rsa3072.pub"
fresh
bash "$inst" "${kargs[@]}" --dry-run > "$T/out" 2>&1; rc=$?
expect "an RSA key of 3072 bits is taken" "[[ $rc == 0 ]] && ! grep -q 'only if the gateway has OpenSSH' '$T/out'" "$T/out"
# An admin key kept in a password manager: RSA of 4096 bits, its public key copied as one line with no comment
ssh-keygen -q -t rsa -b 4096 -N "" -C x -f "$T/rsa4096" </dev/null
rpub=$(cut -d' ' -f1,2 "$T/rsa4096.pub")
printf '%s\n' "$rpub" > "$T/pm.pub"
rline="restrict,pty,from=\"198.51.100.7\",command=\"$w admin\" $rpub admin"
for k in "$T/pm.pub" "$rpub"; do
  fresh
  bash "$inst" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent.pub" --admin-key "$k" \
    --admin-address 198.51.100.7 --device-type unifi-network --device-url https://127.0.0.1:1 \
    --device-key-file "$T/devkey" --device-tls-insecure > "$T/out" 2>&1; rc=$?
  expect "--admin-key takes an RSA key of 4096 bits with no comment, as $([[ -f $k ]] && echo a file || echo the line itself)" \
    "[[ $rc == 3 ]] && grep -qxF '$rline' '$STUB_ROOT/root/labgate-keys'" "$T/out"
done
expect "the end says where the Host block for a password manager's key is" \
  "grep -q '^(If that key is in a password manager' '$T/out' && grep -q '^https://.*/docs/admin-keys.md)\$' '$T/out'" "$T/out"
# The post-quantum hybrids, made up (zeros in the shape of one), as not every OpenSSH these tests run on can make them:
# an ssh that knows neither, as Proxmox VE 9's and Debian 13's don't
mkdir "$T/oldssh"; printf '#!/bin/sh\necho ssh-ed25519\n' > "$T/oldssh/ssh"; chmod +x "$T/oldssh/ssh"
for k in "ssh-mldsa44-ed25519 1344 10.6" "ssh-mldsa87-p384 2693 10.7"; do
  read -r type n need <<<"$k"
  python3 -I -c 'import base64, struct, sys
t, n = sys.argv[1].encode(), int(sys.argv[2])
print(sys.argv[1], base64.b64encode(struct.pack(">I", len(t)) + t + struct.pack(">I", n) + bytes(n)).decode(), "x")' \
    "$type" "$n" > "$T/$type.pub"
  key_args "$T/$type.pub"
  fresh
  PATH=$T/oldssh:$PATH bash "$inst" "${kargs[@]}" --dry-run > "$T/out" 2>&1; rc=$?
  expect "a $type key is taken, saying which OpenSSH the gateway needs" \
    "[[ $rc == 0 ]] && grep -q 'only if the gateway has OpenSSH $need or later' '$T/out'" "$T/out"
done
refused "the admin key is the agent's key" "the admin key the agent's" "${base[@]}" --agent-address 192.0.2.10 \
  --agent-key "$T/agent.pub" --admin-key "$T/agent.pub" --admin-address 192.0.2.20 --device-type unifi-network \
  --device-url https://192.0.2.1 --device-key-file "$T/devkey"
refused "--admin-key FILE and --admin-address ADDR, or --no-admin-key" "no admin answer" "${base[@]}" \
  --agent-address 192.0.2.10 --agent-key "$T/agent.pub" --device-type unifi-network --device-url https://192.0.2.1 \
  --device-key-file "$T/devkey"
refused "--no-admin-key or --admin-key/--admin-address, not both" "an admin key and --no-admin-key" "${base[@]}" \
  "${good[@]}" --agent-address 192.0.2.10 --admin-key "$T/admin.pub"
refused "--no-admin-key or --admin-key/--admin-address, not both" "an admin address and --no-admin-key" \
  "${base[@]}" "${good[@]}" --agent-address 192.0.2.10 --admin-address 192.0.2.20
refused "HTTPS only" "http:// for the device" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent.pub" \
  --no-admin-key --device-type unifi-network --device-address http://192.0.2.1 --device-key-file "$T/devkey"
for port in 0 65536 99999; do
  refused "--device-url: the port after the last : must be 1 to 65535" "port $port for the device" "${base[@]}" \
    --agent-address 192.0.2.10 --agent-key "$T/agent.pub" --no-admin-key --device-type unifi-network \
    --device-url "https://192.0.2.1:$port" --device-key-file "$T/devkey"
done
refused "one of: unifi-network" "an unknown type" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent.pub" \
  --no-admin-key --device-type router --device-url https://192.0.2.1 --device-key-file "$T/devkey"
refused "labgate-api's own words" "a reserved target name" "${base[@]}" "${good[@]}" --agent-address 192.0.2.10 \
  --device-name check
refused "never on the command line" "no key file" "${base[@]}" --agent-address 192.0.2.10 --agent-key "$T/agent.pub" \
  --no-admin-key --device-type unifi-network --device-url https://192.0.2.1
refused "shows the private key on the terminal" "a generated key with no terminal to show it on" "${base[@]}" \
  --agent-address 192.0.2.10 --generate-agent-key --no-admin-key --device-type unifi-network \
  --device-url https://192.0.2.1 --device-key-file "$T/devkey"
STUB_TAKEN=777 refused "ID 777 is already used by a guest in this cluster" "a container ID taken (by any guest)" \
  "${base[@]}" "${good[@]}" --agent-address 192.0.2.10 --vmid 777
refused "a fixed --ip needs --gw" "a fixed address without its router" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --ip 192.0.2.60/24
refused "is for frigate only" "a user name for another type" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --device-username x
refused "give one \(a pinned certificate" "frigate: a pin and the certificate override" "${base[@]}" "${frig[@]}" \
  --device-cert-sha256 "$(printf 'ab%.0s' {1..32})" --device-tls-insecure
refused "for unifi-access and frigate only" "a certificate pin for another type" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --device-cert-sha256 "$(printf 'ab%.0s' {1..32})"
refused "doesn't apply to home-assistant" "the certificate override for a type without one" "${base[@]}" \
  --agent-address 192.0.2.10 --agent-key "$T/agent.pub" --no-admin-key --device-type home-assistant \
  --device-address 192.0.2.30 --device-key-file "$T/devkey" --device-tls-insecure
refused "can't read $T/no-such-webhook" "an unreadable Slack webhook file (never quietly no Slack)" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --slack-webhook "$T/no-such-webhook"
refused "a name the gateway keeps for something else" "a device name whose key would hold SLACK" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --device-name slack-x
refused "for proxmox-ve and proxmox-backup only" "a token ID for another type" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --device-token-id 'labgate@pve!gw'
STUB_RESOURCES='[{"vmid":105,"type":"qemu","name":"other","node":"pve-b"},{"vmid":789,"type":"lxc","name":"labgate","node":"pve-b"}]' \
  refused "container 789 on node pve-b is already called labgate" \
  "a gateway container left by an earlier run" "${base[@]}" "${good[@]}" --agent-address 192.0.2.10
refused "no terminal to ask on" "interactive without a terminal" --tarball "$T/labgate-$ver.tar.gz" --sha256 "$sha" </dev/null

# --- create-lxc.sh on its own, stopped part-way: it says what's left and how to remove it, and removes nothing --------
printf 'restrict,from="192.0.2.10",command="%s agent" %s x\n' "$w" "$apub" > "$T/lxc-keys"
lxc() {  # lxc <what the stub fails at>: create-lxc.sh run for container 123, its exit code in rc
  fresh; rc=0
  STUB_FAIL=$1 bash "$repo/packaging/proxmox/create-lxc.sh" --keys "$T/lxc-keys" --tarball "$T/labgate-$ver.tar.gz" \
    > "$T/out" 2>&1 || rc=$?
}
left="then remove it (pct stop 123; pct destroy 123)"
lxc create
expect "pct create fails: maybe part-made, how to tell and to remove it, not removed" \
  "[[ $rc != 0 ]] && grep -qF 'container 123 may be part-made (pct config 123 says' '$T/out' && grep -qF '$left' '$T/out' && ! grep -qE '^pct (stop|destroy)' '$STUB_LOG'" "$T/out"
lxc start
expect "pct start fails: a container with no labgate in it, how to remove it, not removed" \
  "[[ $rc != 0 ]] && grep -qF 'container 123 is made but not finished, with no labgate in it yet' '$T/out' && grep -qF '$left' '$T/out' && ! grep -qE '^pct (stop|destroy)' '$STUB_LOG'" "$T/out"
lxc hostkey
expect "its host key can't be made: stopped before the keys go in, how to remove it" \
  "[[ $rc != 0 ]] && grep -qF 'container 123 is made but not finished, with no labgate in it yet' '$T/out' && grep -qF '$left' '$T/out' && ! grep -q '^pct push' '$STUB_LOG'" "$T/out"
lxc p256
expect "its host key isn't the P-384 one at the end: said, and how to remove it" \
  "[[ $rc != 0 ]] && grep -qF 'is not the P-384 one that was made' '$T/out' && grep -qF '$left' '$T/out'" "$T/out"
lxc install
expect "install.sh fails: the keys may already work, how to remove it, not removed" \
  "[[ $rc != 0 ]] && grep -qF 'may already let in the keys you gave' '$T/out' && grep -qF '$left' '$T/out' && ! grep -qE '^pct (stop|destroy)' '$STUB_LOG'" "$T/out"
for sig in TERM HUP; do
  lxc "$sig"
  expect "SIG$sig while it installs: still says what's left" \
    "[[ $rc != 0 ]] && grep -qF 'may already let in the keys you gave' '$T/out' && grep -qF '$left' '$T/out'" "$T/out"
done
lxc hostname
expect "installed, its address unknown: finished all the same" \
  "[[ $rc == 0 ]] && grep -qF 'is running labgate at <no address yet>' '$T/out' && ! grep -qF '$left' '$T/out'" "$T/out"
lxc nothing
expect "nothing fails: exit 0, nothing said to be left" "[[ $rc == 0 ]] && ! grep -qF '$left' '$T/out'" "$T/out"
fresh; rc=0
STUB_FAIL=install bash "$inst" "${base[@]}" "${good[@]}" --agent-address 192.0.2.10 > "$T/out" 2>&1 || rc=$?
expect "the guided installer, its container unfinished: how to remove it said once" \
  "[[ $rc != 0 ]] && grep -q 'creating the container failed' '$T/out' && [[ \$(grep -c 'pct destroy 123' '$T/out') == 1 ]]" "$T/out"

# --- A dry run: what would be done, nothing made ---------------------------------------------------------------------
fresh
bash "$inst" "${base[@]}" "${good[@]}" --agent-address 192.0.2.10 --dry-run > "$T/out" 2>&1
rc=$?
expect "dry run: exit 0, create-lxc.sh's commands shown, no container touched" \
  "[[ $rc == 0 ]] && grep -q '^+ pct create 123 ' '$T/out' && ! grep -qE '^pct (create|exec|push)' '$STUB_LOG'" "$T/out"

fresh
bash "$inst" "${base[@]}" "${frig[@]}" --dry-run > "$T/out" 2>&1
expect "dry run, frigate: the summary and the would-store line name the user name's key too" \
  "grep -q 'password as FRIGATE_PASSWORD and its user name as FRIGATE_USERNAME\$' '$T/out' && grep -q 'would store FRIGATE_PASSWORD and FRIGATE_USERNAME as setkey does' '$T/out'" "$T/out"
# Every type the installer offers is a target's file under that name (its check of the release relies on it)
read -ra types <<<"$(sed -n 's/^TYPES=(\(.*\))$/\1/p' "$inst")"
missing=""
for t in "${types[@]}"; do [[ -f $repo/lib/labgate/targets/${t//-/_}.py ]] || missing+=" $t"; done
expect "every device type has its target file:${missing:- none missing}" "[[ ${#types[@]} -gt 0 && -z '$missing' ]]"

# --- Interactive: the questions on a terminal, a bad answer asked again, each answer read ---------------------------
fresh
printf '%s\n' '192.0.2.*' 192.0.2.10 make n home-assistant '' 192.0.2.30 https://192.0.2.31:8123 hidden-secret-5678 '' \
  > "$T/answers"
on_pty "$T/answers" bash "$inst" --dry-run --tarball "$T/labgate-$ver.tar.gz" --sha256 "$sha" \
  --admin-key "$T/admin.pub" --admin-address 198.51.100.7 > "$T/out" 2>&1
expect "interactive: every answer asked for, a bad address asked again, a changed URL kept, the dry run shown" \
  "grep -qx 'EXIT 0' '$T/out' && grep -qx 'UNUSED 0' '$T/out' && grep -q \"isn't an IP address, a network or a DNS name\" '$T/out' && grep -q 'home-assistant (home-assistant) at https://192.0.2.31:8123' '$T/out' && grep -q 'restrict,from=\"192.0.2.10\"' '$T/out' && grep -q \"would make the agent's key pair\" '$T/out' && grep -q 'Slack: none' '$T/out' && grep -q 'HOME_ASSISTANT_TOKEN' '$T/out'" "$T/out"
expect "interactive: the key typed is hidden" "! grep -q hidden-secret-5678 '$T/out'" "$T/out"
fresh
printf '%s\n' 192.0.2.10 make '' "$rpub" 198.51.100.7 n home-assistant '' 192.0.2.30 '' hidden-secret-5678 '' > "$T/answers"
on_pty "$T/answers" bash "$inst" --dry-run --tarball "$T/labgate-$ver.tar.gz" --sha256 "$sha" > "$T/out" 2>&1
expect "interactive: an RSA admin key of 4096 bits with no comment, pasted at the question" \
  "grep -qx 'EXIT 0' '$T/out' && grep -qx 'UNUSED 0' '$T/out' && grep -qF '$rline' '$T/out'" "$T/out"

# --- On a plain Debian machine: no pct, so labgate goes on this machine ----------------------------------------------
node_path=$PATH
export PATH=$plain_path
printf 'ID=debian\nVERSION_ID="13"\n' > "$T/debian"
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$T/ubuntu"
printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$T/ubuntu-old"
export LABGATE_OS_RELEASE=$T/debian
# It asks about SSH logins only where there's an SSH server: a stand-in, if this container has none
sshd=/usr/sbin/sshd made_sshd=0
if [[ ! -e $sshd ]]; then
  trap 'rm -rf "$T"; rm -f "$sshd"' EXIT
  printf '#!/bin/sh\nexit 0\n' > "$sshd"; chmod 0755 "$sshd"; made_sshd=1
fi
# Dry runs, refusals too: a refusal that broke would otherwise install labgate on whatever runs this
plain=("${base[@]}" "${good[@]}" --agent-address 192.0.2.10)
bash "$inst" "${plain[@]}" --shared-host --dry-run > "$T/out" 2>&1
rc=$?
expect "plain Debian, dry run: this machine, not a container; the other SSH logins kept" \
  "[[ $rc == 0 ]] && grep -q 'install labgate on this machine' '$T/out' && grep -q \"leave this machine's other SSH logins as they are\" '$T/out' && ! grep -v 'no systemd running' '$T/out' | grep -qE 'pct|container|Proxmox'" "$T/out"
expect "plain Debian, dry run: nothing made" "[[ ! -e /etc/labgate-install-unfinished && ! -e /etc/labgate ]]"
bash "$inst" "${plain[@]}" --dedicated-host --dry-run > "$T/out" 2>&1
expect "plain Debian, --dedicated-host: says that nobody else can log in over SSH" \
  "grep -q \"let ONLY labgate's user log in to this machine over SSH: nobody else, you included\" '$T/out'" "$T/out"
refused "give --shared-host .* or --dedicated-host" "plain Debian: no answer about SSH logins is never guessed" "${plain[@]}" --dry-run
: > "$T/out"   # so it fails, not passes on the last run's output, if this PATH has useradd after all
PATH=/usr/local/bin:/usr/bin:/bin bash -c '! command -v useradd >/dev/null' &&
  PATH=/usr/local/bin:/usr/bin:/bin bash "$inst" "${plain[@]}" --shared-host --dry-run > "$T/out" 2>&1
expect "plain Debian, root's PATH without sbin (plain su): the installer adds it" \
  "grep -q '^PATH=.PATH:.*:/usr/sbin:/sbin; export PATH' '$inst' && grep -q 'install labgate on this machine' '$T/out'" "$T/out"
if [[ ! -e /etc/labgate-install-unfinished ]]; then
  echo dedicated > /etc/labgate-install-unfinished
  bash "$inst" "${plain[@]}" --dry-run > "$T/out" 2>&1
  rc=$?
  rm /etc/labgate-install-unfinished
  expect "plain Debian, a dry run after a stopped run: that run's answer about SSH logins, as a real run takes it" \
    "[[ $rc == 0 ]] && grep -q 'SSH logins as that run was told: --dedicated-host' '$T/out' && grep -q 'let ONLY' '$T/out'" "$T/out"
fi
refused "--shared-host or --dedicated-host, not both" "both SSH answers" "${plain[@]}" --shared-host --dedicated-host --dry-run
refused "labgate-v0.14.1.tar.gz is a release from before 0.15.0" "plain Debian: a release too old for it" \
  --non-interactive --tarball "$T/labgate-v0.14.1.tar.gz" "${good[@]}" --agent-address 192.0.2.10 --shared-host --dry-run
LABGATE_OS_RELEASE=$T/ubuntu bash "$inst" "${plain[@]}" --shared-host --dry-run > "$T/out" 2>&1
rc=$?
expect "Ubuntu 24.04, dry run: this machine, not a container" \
  "[[ $rc == 0 ]] && grep -q 'install labgate on this machine' '$T/out'" "$T/out"
LABGATE_OS_RELEASE=$T/ubuntu refused "labgate-v0.15.1.tar.gz is a release from before labgate supported Ubuntu 24.04" "Ubuntu: a release too old for it" \
  --non-interactive --tarball "$T/labgate-v0.15.1.tar.gz" "${good[@]}" --agent-address 192.0.2.10 --shared-host --dry-run
refused "are for a container on a Proxmox VE node" "container settings on a plain machine" "${plain[@]}" --shared-host --vmid 123 --dry-run
for own in 127.0.0.1 ::1 ::1/128 $(hostname -I | awk '{print $1}'); do
  refused "is this machine's own address" "the agent on this machine ($own)" "${base[@]}" "${good[@]}" --shared-host --dry-run \
    --agent-address "$own"
done
net=$(hostname -I | awk '{print $1}'); net=${net%.*}.0/24
bash "$inst" "${base[@]}" "${good[@]}" --shared-host --dry-run --agent-address "$net" > "$T/out" 2>&1
rc=$?
expect "a network this machine is on is a fair answer for the agent's" \
  "[[ $rc == 0 ]] && grep -qF 'restrict,from=\"$net\"' '$T/out'" "$T/out"
# (not a dry run, which shows the container's steps elsewhere; install.sh would refuse this system too)
LABGATE_OS_RELEASE=$T/ubuntu-old refused "neither a Proxmox VE node nor Debian 12 or 13, or Ubuntu Server" "another system" "${plain[@]}" --shared-host
if [[ ! -e /etc/ssh/authorized_keys/labgate ]]; then
  mkdir -p /etc/ssh/authorized_keys; : > /etc/ssh/authorized_keys/labgate
  refused "already installed on this machine" "a machine that has labgate" "${plain[@]}" --shared-host --dry-run
  rm /etc/ssh/authorized_keys/labgate; rmdir /etc/ssh/authorized_keys 2>/dev/null || true
fi
# Its questions: a different machine from the agent's (yes), then the keys, SSH logins (Enter keeps them) and the device
printf '%s\n' y 192.0.2.10 make n '' home-assistant '' 192.0.2.30 '' hidden-secret-5678 '' > "$T/answers"
on_pty "$T/answers" bash "$inst" --dry-run --tarball "$T/labgate-$ver.tar.gz" --sha256 "$sha" > "$T/out" 2>&1
expect "plain Debian, interactive: every answer asked for, Enter keeps the other SSH logins" \
  "grep -qx 'EXIT 0' '$T/out' && grep -qx 'UNUSED 0' '$T/out' && grep -q \"leave this machine's other SSH logins as they are\" '$T/out' && ! grep -q hidden-secret-5678 '$T/out'" "$T/out"
printf '\n' > "$T/answers"
on_pty "$T/answers" bash "$inst" --dry-run --tarball "$T/labgate-$ver.tar.gz" --sha256 "$sha" > "$T/out" 2>&1
expect "plain Debian, interactive: Enter at 'a different machine?' stops it" \
  "grep -qx 'EXIT 1' '$T/out' && grep -q 'run this on another machine' '$T/out'" "$T/out"
if (( made_sshd )); then
  rm -f "$sshd"
  bash "$inst" "${plain[@]}" --dry-run > "$T/out" 2>&1
  expect "plain Debian with no SSH server: not asked, only the gateway's user" \
    "grep -q 'has no SSH server yet' '$T/out' && grep -q 'let ONLY' '$T/out'" "$T/out"
fi
unset LABGATE_OS_RELEASE
export PATH=$node_path
refused "are for installing on a machine of its own" "an SSH answer on a Proxmox VE node" "${base[@]}" "${good[@]}" \
  --agent-address 192.0.2.10 --shared-host

# --- The release's pin -----------------------------------------------------------------------------------------------
pinned=$T/labgate-install.sh
bash "$repo/tools/pin-installer.sh" "$ver" "$sha" "$inst" "$pinned" > "$T/out" 2>&1
expect "pin-installer.sh builds the version and sha256 in" \
  "grep -qx 'PINNED_VERSION=\"$ver\"' '$pinned' && grep -qx 'PINNED_SHA256=\"$sha\"' '$pinned'" "$T/out"
expect "pin-installer.sh refuses an already pinned file, a bad tag and a bad sha256" \
  "! bash '$repo/tools/pin-installer.sh' '$ver' '$sha' '$pinned' '$T/x' 2>/dev/null && ! bash '$repo/tools/pin-installer.sh' 9.9 '$sha' '$inst' '$T/x' 2>/dev/null && ! bash '$repo/tools/pin-installer.sh' '$ver' abc '$inst' '$T/x' 2>/dev/null"
fresh
bash "$pinned" --non-interactive --dry-run "${good[@]}" --agent-address 192.0.2.10 > "$T/out" 2>&1
expect "the pinned installer downloads its own release, unasked" \
  "grep -q 'releases/download/$ver/labgate-$ver.tar.gz' '$T/out' && grep -q '$sha' '$T/out'" "$T/out"
fresh
bash "$pinned" --non-interactive --dry-run --version v9.9.8 "${good[@]}" --agent-address 192.0.2.10 > "$T/out" 2>&1
fresh
bash "$pinned" --non-interactive --dry-run --tarball "$T/labgate-$ver.tar.gz" "${good[@]}" --agent-address 192.0.2.10 \
  > "$T/out2" 2>&1
expect "a given tarball is checked against the pinned sha256 too" \
  "grep -q \"checking --tarball against this installer's own release\" '$T/out2' && grep -q 'release checked: sha256 $sha' '$T/out2'" "$T/out2"
expect "another --version needs its own --sha256" "grep -q 'sha256 is needed with --version v9.9.8' '$T/out'" "$T/out"

# --- The installer's copies of the gateway's lists match the gateway's -----------------------------------------------
expect "VERBS, RESERVED_KEYS and PLUGIN_SECRET_KEYS match gateway.VERBS, config.RESERVED_KEYS, gateway.PLUGIN_SECRET_KEYS" \
  "python3 -I - '$inst' '$repo/lib' <<'PY'
import re, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[2])
from labgate import config, gateway
text = open(sys.argv[1]).read()
got = {k: set(re.search(rf'^{k}=\"([^\"]*)\"', text, re.M).group(1).split())
       for k in ('VERBS', 'RESERVED_KEYS', 'PLUGIN_SECRET_KEYS')}
want = {'VERBS': set(gateway.VERBS), 'RESERVED_KEYS': set(config.RESERVED_KEYS),
        'PLUGIN_SECRET_KEYS': set(gateway.PLUGIN_SECRET_KEYS)}
sys.exit(0 if got == want else f'installer {got} != gateway {want}')
PY"

(( fails == 0 )) || { echo "$fails failed"; exit 1; }
echo "all passed"
