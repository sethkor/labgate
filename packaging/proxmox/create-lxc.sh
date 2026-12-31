#!/usr/bin/env bash
# labgate on Proxmox VE: create an unprivileged Debian container (1 core, 256 MB) and install the API gateway in it
# with install.sh. Run as root on a Proxmox VE node. The main install path; the container is dedicated to the gateway.
#
#   ./create-lxc.sh --keys ./authorized_keys --version v0.1.0 --sha256 <from the release page> [options]
#   ./create-lxc.sh --keys ./authorized_keys --tarball ./labgate-v0.1.0.tar.gz [options]
#
# The release is pinned: a download is checked against the sha256 you pass (copy it from the release page, or
# better, from a checkout of the tag you've reviewed), never against one fetched from the same place.
# Root in the container has no password: reach it with `pct enter <vmid>`. Nothing else is installed or exposed.
set -euo pipefail

PROG=labgate-create-lxc
REPO_URL=https://github.com/sethkor/labgate
VMID="" HOSTNAME_="labgate" STORAGE="local-lvm" DISK_GB=2 BRIDGE="vmbr0" VLAN="" IP="dhcp" GW=""
TEMPLATE_STORAGE="local" DEBIAN=13 TARBALL="" VERSION="" SHA256="" KEYS="" CONFIG="" ANY_SOURCE="" OLD_KEYS="" DRY_RUN=0 START_TIMEOUT=120

usage() {
  cat <<EOF
Usage: $0 --keys FILE (--version vX.Y.Z --sha256 HEX | --tarball FILE) [options]
  --keys FILE              authorized_keys for the gateway (install.sh checks every line)
  --version vX.Y.Z         release to download from $REPO_URL/releases (needs --sha256)
  --sha256 HEX             the release tarball's sha256
  --tarball FILE           a release tarball you already have (its sha256 is printed; --sha256 checks it)
  --allow-any-source       accept keys without from=, or with a network wider than a /8 or /16 (0.0.0.0/0, ::/0; not recommended)
  --allow-old-keys         accept a DSA key, or an RSA key that's too short, with a warning (only to keep one already in use)
  --config FILE            the gateway's labgate.yaml (default: the release's example, edit it after)
  --vmid N                 container ID (default: the cluster's next free ID)
  --hostname NAME          (default: $HOSTNAME_)
  --storage ID             root disk storage (default: $STORAGE), --disk-gb N (default: $DISK_GB)
  --bridge BR              (default: $BRIDGE), --vlan TAG (default: none)
  --ip dhcp|CIDR           (default: dhcp; a reserved address or a fixed one is better: keys use from=, devices
                           may allow by source), --gw ADDR with a CIDR
  --template-storage ID    where the Debian template is kept (default: $TEMPLATE_STORAGE)
  --debian 12|13           (default: $DEBIAN)
  --dry-run                print the commands, change nothing
EOF
}

die() { echo "$PROG: $*" >&2; exit 1; }
say() { echo "$PROG: $*"; }
run() { if (( DRY_RUN )); then printf '+'; printf ' %q' "$@"; printf '\n'; else "$@"; fi; }

while [[ $# -gt 0 ]]; do
  case $1 in
    --keys) KEYS=${2:?}; shift 2 ;;
    --allow-any-source) ANY_SOURCE=1; shift ;;
    --allow-old-keys) OLD_KEYS=1; shift ;;
    --version) VERSION=${2:?}; shift 2 ;;
    --sha256) SHA256=${2:?}; shift 2 ;;
    --tarball) TARBALL=${2:?}; shift 2 ;;
    --config) CONFIG=${2:?}; shift 2 ;;
    --vmid) VMID=${2:?}; shift 2 ;;
    --hostname) HOSTNAME_=${2:?}; shift 2 ;;
    --storage) STORAGE=${2:?}; shift 2 ;;
    --disk-gb) DISK_GB=${2:?}; shift 2 ;;
    --bridge) BRIDGE=${2:?}; shift 2 ;;
    --vlan) VLAN=${2:?}; shift 2 ;;
    --ip) IP=${2:?}; shift 2 ;;
    --gw) GW=${2:?}; shift 2 ;;
    --template-storage) TEMPLATE_STORAGE=${2:?}; shift 2 ;;
    --debian) DEBIAN=${2:?}; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

# Checks before anything is touched
[[ -n $KEYS && -r $KEYS ]] || die "--keys FILE is required (see packaging/config/authorized_keys.example)"
[[ -z $CONFIG || -r $CONFIG ]] || die "can't read --config $CONFIG"
[[ $DEBIAN == 12 || $DEBIAN == 13 ]] || die "--debian must be 12 or 13"
[[ $HOSTNAME_ =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "--hostname '$HOSTNAME_' isn't a valid host name"
[[ $DISK_GB =~ ^[1-9][0-9]*$ ]] || die "--disk-gb must be a whole number of GB"
[[ -z $VLAN || $VLAN =~ ^[1-9][0-9]{0,3}$ ]] || die "--vlan must be a VLAN ID"
[[ $IP == dhcp || $IP =~ ^[0-9.]+/[0-9]{1,2}$ ]] || die "--ip must be dhcp or an IPv4 CIDR"
[[ -z $GW || $IP != dhcp ]] || die "--gw goes with a fixed --ip"
if [[ -n $TARBALL ]]; then
  [[ -z $VERSION ]] || die "--tarball or --version, not both"
  [[ -r $TARBALL ]] || die "can't read --tarball $TARBALL"
else
  [[ $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version vX.Y.Z (or --tarball FILE) is required"
  [[ $SHA256 =~ ^[0-9a-f]{64}$ ]] || die "--sha256 is required with --version: the tarball's sha256 from the release page"
fi
if (( ! DRY_RUN )); then
  [[ $(id -u) == 0 ]] || die "run as root on a Proxmox VE node"
  for c in pct pveam pvesh sha256sum curl; do command -v "$c" >/dev/null || die "$c not found: run this on a Proxmox VE node"; done
fi
if [[ -z $VMID ]]; then
  if (( DRY_RUN )) && ! command -v pvesh >/dev/null; then VMID=900; else VMID=$(pvesh get /cluster/nextid); fi
fi
[[ $VMID =~ ^[1-9][0-9]{2,8}$ ]] || die "--vmid must be a guest ID (100 or more)"
# Free anywhere in the cluster (a VM's ID too, or another node's guest): /cluster/nextid with a vmid says
if (( ! DRY_RUN )) && ! pvesh get /cluster/nextid --vmid "$VMID" >/dev/null; then
  die "ID $VMID is already used by a guest in this cluster (or Proxmox VE couldn't say, above): pick another --vmid"
fi

# Whatever stops this script from pct create on (a failed step, Ctrl-C, a kill): say what's left and how to remove it.
# After a dropped SSH session you see it only if this ran in tmux or screen. Never removed here: it may be what shows
# why it failed. By STATE alone, not the exit code: a signal can leave $? at 0 here.
STATE=""   # what the container is, from pct create until it's finished
finish() {
  rm -rf "$work"
  if [[ -n $STATE ]]; then
    say "container $VMID $STATE. Look at it if you like (pct enter $VMID), then remove it (pct stop $VMID; pct destroy $VMID) before you run this again" >&2
  fi
}
work=$(mktemp -d); trap finish EXIT

# 1. The release tarball, checked
if [[ -z $TARBALL ]]; then
  TARBALL=$work/labgate-$VERSION.tar.gz
  run curl -fsSL --proto '=https' -o "$TARBALL" "$REPO_URL/releases/download/$VERSION/labgate-$VERSION.tar.gz"
fi
if (( ! DRY_RUN )); then
  got=$(sha256sum "$TARBALL" | cut -d' ' -f1)
  if [[ -n $SHA256 && $got != "$SHA256" ]]; then die "$TARBALL: sha256 $got, not $SHA256: not installing"; fi
  say "tarball sha256 $got"
fi

# The keys checked by the release's own install.sh before a container exists (it checks them again inside)
if (( ! DRY_RUN )); then
  tar -xzf "$TARBALL" -C "$work" --strip-components=1 --wildcards '*/install.sh' || die "$TARBALL has no install.sh"
  [[ -z $OLD_KEYS ]] || grep -q '^ *--allow-old-keys) ' "$work/install.sh" ||
    die "$TARBALL is a release from before --allow-old-keys, and takes such a key without it: leave the option out"
  bash "$work/install.sh" --check-keys --keys "$KEYS" ${ANY_SOURCE:+--allow-any-source} ${OLD_KEYS:+--allow-old-keys} ||
    die "fix --keys first: nothing created"
fi

# 2. The Debian template (the newest debian-<N>-standard Proxmox offers), downloaded once
run pveam update >/dev/null
if (( DRY_RUN )); then
  template="debian-$DEBIAN-standard_<newest>_$(dpkg --print-architecture 2>/dev/null || echo amd64).tar.zst"
else
  # The node's own architecture: pveam offers each release for several (amd64, arm64), and the newest by name isn't
  # necessarily one this node can run
  arch=$(dpkg --print-architecture) || die "can't read this node's architecture (dpkg --print-architecture)"
  [[ $arch =~ ^[a-z0-9]+$ ]] || die "odd architecture '$arch' from dpkg"
  template=$(pveam available --section system \
    | awk -v p="debian-$DEBIAN-standard_" -v s="_$arch.tar.zst" 'index($2, p) == 1 && substr($2, length($2) - length(s) + 1) == s {print $2}' \
    | sort -V | tail -1)
  [[ -n $template ]] || die "no debian-$DEBIAN-standard template for $arch offered by pveam"
  if ! pveam list "$TEMPLATE_STORAGE" | awk '{print $1}' | grep -qx "$TEMPLATE_STORAGE:vztmpl/$template"; then
    run pveam download "$TEMPLATE_STORAGE" "$template"
  fi
fi
say "template $template"

# 3. The container: unprivileged, 1 core, 256 MB, nesting for Debian's systemd, started at boot
net="name=eth0,bridge=$BRIDGE,ip=$IP,firewall=1"
[[ -n $GW ]] && net+=",gw=$GW"
[[ -n $VLAN ]] && net+=",tag=$VLAN"
# Which one it is matters here: another run may have taken the ID in the meantime
(( DRY_RUN )) || STATE="may be part-made (pct config $VMID says whether it's there, and that it's this one: hostname $HOSTNAME_, tag labgate)"
run pct create "$VMID" "$TEMPLATE_STORAGE:vztmpl/$template" \
  --hostname "$HOSTNAME_" --ostype debian --unprivileged 1 --features nesting=1 \
  --cores 1 --memory 256 --swap 256 --rootfs "$STORAGE:$DISK_GB" --net0 "$net" \
  --onboot 1 --tags labgate --description "labgate API gateway (${VERSION:-$(basename "$TARBALL")}), created by create-lxc.sh"
(( DRY_RUN )) || STATE="is made but not finished, with no labgate in it yet"
run pct start "$VMID"

# 4. Wait for its network (DNS to the Debian mirror), then install from the tarball
if (( ! DRY_RUN )); then
  for ((i = 0; i < START_TIMEOUT; i += 2)); do
    pct exec "$VMID" -- getent hosts deb.debian.org >/dev/null 2>&1 && break
    sleep 2
  done
  (( i < START_TIMEOUT )) || die "CT $VMID has no network after ${START_TIMEOUT}s: check --bridge/--vlan/--ip"
fi
# Its SSH host key: one P-384 key, as the Docker image makes, in place of the ones Proxmox made (NIST disallows Ed25519
# and P-256 after 2027: docs/post-quantum.md). Only here, where nobody has connected yet: never on a machine or gateway
# that's in use, whose clients know its key. install.sh restarts sshd, which then offers this one only. It waits for the
# first boot to end, as Debian 13 makes missing host keys during it. An update of Debian 12's openssh-server can put the
# RSA and Ed25519 files back, but sshd still offers only the key that's named here
run pct exec "$VMID" -- sh -c 'set -e; timeout 60 systemctl is-system-running --wait >/dev/null 2>&1 || true
cd /etc/ssh; rm -f ssh_host_*_key ssh_host_*_key.pub
ssh-keygen -q -t ecdsa -b 384 -N "" -C labgate -f ssh_host_ecdsa_key
mkdir -p sshd_config.d; echo "HostKey /etc/ssh/ssh_host_ecdsa_key" > sshd_config.d/10-labgate-host-key.conf'
run pct push "$VMID" "$TARBALL" /root/labgate.tar.gz --perms 0600
run pct push "$VMID" "$KEYS" /root/labgate-keys --perms 0600
args=(--keys /root/labgate-keys ${ANY_SOURCE:+--allow-any-source} ${OLD_KEYS:+--allow-old-keys})
if [[ -n $CONFIG ]]; then
  run pct push "$VMID" "$CONFIG" /root/labgate-labgate.yaml --perms 0600
  args+=(--config /root/labgate-labgate.yaml)
fi
run pct exec "$VMID" -- sh -c 'rm -rf /root/labgate-src && mkdir /root/labgate-src && tar -xzf /root/labgate.tar.gz -C /root/labgate-src --strip-components=1'
(( DRY_RUN )) || STATE="is made but not finished: it may already let in the keys you gave, and the files copied into its /root may still be there"
run pct exec "$VMID" -- /root/labgate-src/install.sh "${args[@]}"
# A first boot slower than the wait above may have made other host keys since. sshd doesn't offer them, but the guided
# installer would list their fingerprints. If it made the P-384 one again as another type, this stops
# shellcheck disable=SC2016   # $f is for the shell in the container
run pct exec "$VMID" -- sh -c 'cd /etc/ssh && for f in ssh_host_*; do case $f in ssh_host_ecdsa_key*) ;; *) rm -f "$f" ;; esac; done
grep -q "^ecdsa-sha2-nistp384 " ssh_host_ecdsa_key.pub ||
  { echo "the SSH host key in the container is not the P-384 one that was made: its first boot replaced it" >&2; exit 1; }'
run pct exec "$VMID" -- rm -rf /root/labgate.tar.gz /root/labgate-keys /root/labgate-labgate.yaml /root/labgate-src
STATE=""

if (( ! DRY_RUN )); then
  addr=$(pct exec "$VMID" -- hostname -I | awk '{print $1}') || addr=""   # it's finished all the same
  say "CT $VMID ($HOSTNAME_) is running labgate at ${addr:-<no address yet>}"
fi
say "next: run labgate-api init in the container (pct enter $VMID) to set your devices, then from your admin machine: ssh -t labgate@<address> setkey UNIFI_NETWORK_API_KEY"
