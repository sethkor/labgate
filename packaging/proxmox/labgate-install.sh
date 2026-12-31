#!/usr/bin/env bash
# shellcheck disable=SC2329   # the answer checks are called by name (ask's CHECK), which shellcheck 0.11 can't see
# labgate's guided installer: one command, as root, then plain questions, ending with a check and the agent's first
# command. Where it runs decides where labgate goes (HERE, below):
#   - on a Proxmox VE node, into a container it makes there with the release's create-lxc.sh (which runs install.sh
#     inside it);
#   - on any other Debian 12 or 13 or Ubuntu Server 24.04 or 26.04 LTS machine (a spare PC, a VM), onto that machine,
#     with the release's install.sh.
# Either way it makes the SSH keys file, downloads and checks the pinned release, writes labgate.yaml through
# `labgate-api init`'s own render and checks, stores the device's key the way setkey does, runs `check`, and prints
# the agent's SSH command, an ~/.ssh/config block and a first read.
#
#   bash labgate-install.sh                       # asks its questions
#   bash labgate-install.sh --non-interactive ... # every answer as a flag (--help lists them)
#   bash labgate-install.sh --dry-run ...         # shows what it would do, changes nothing
#
# A release's copy (the labgate-install.sh asset) has its version and the tarball's sha256 built in
# (tools/pin-installer.sh), so check this file's own sha256 against the release's SHA256SUMS before you run it.
# Run from a checkout instead, it needs --version and --sha256 (or --tarball) of a release that has the installer
# (it refuses an older one: their gateway can't store a key for it). It never pipes a download into a
# shell, and never keeps a private key: if it makes the agent's key pair, it shows the private key once and deletes it.
set -euo pipefail
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin; export PATH   # Debian's plain su keeps a user's PATH, without these

PROG=labgate-install
REPO_URL=https://github.com/sethkor/labgate
# Filled in by the release (tools/pin-installer.sh): the release this copy installs, and its tarball's sha256
PINNED_VERSION=""
PINNED_SHA256=""
ADMIN_DOC=$REPO_URL/blob/${PINNED_VERSION:-main}/docs/admin-keys.md   # as of the release this copy installs

WRAPPER=/usr/local/bin/labgate-ssh
TYPES=(unifi-network unifi-protect unifi-access home-assistant proxmox-ve proxmox-backup frigate)
# Copies of the gateway's own lists, kept in step by tests/test-guided-install.sh: labgate-api's words (gateway.VERBS:
# no target's name), and the key names no device may use (config.RESERVED_KEYS; gateway.PLUGIN_SECRET_KEYS, where a
# trailing _ is a prefix)
VERBS=" check setkey delkey actions init allow help classify "
RESERVED_KEYS=" HL_TARGETS OP_SERVICE_ACCOUNT_TOKEN "
PLUGIN_SECRET_KEYS=" GITHUB_TOKEN MAIL_ MAILBOX_ "
CT_CONFIG=/root/labgate-guided.yaml
CT_WEBHOOK=/root/labgate-guided-webhook
CT_LIB=/etc/labgate/lib
CT_HOME=/var/lib/labgate
CT_PATH=/usr/sbin:/usr/bin:/sbin:/bin
OS_RELEASE=${LABGATE_OS_RELEASE:-/etc/os-release}   # install.sh's own override, only so tests can fake a system
KEYS_DEST=/etc/ssh/authorized_keys/labgate   # install.sh's
# There from just before install.sh changes this machine until the device's key is stored: a run that stopped between
# the two may be run again, where a finished gateway is refused (HERE only). Holds that run's answer about SSH logins
# (shared or dedicated): by the second run there's an SSH server, so "none here yet" can't be told any more
UNFINISHED=/etc/labgate-install-unfinished

INTERACTIVE=1 DRY_RUN=0
VERSION="" SHA256="" TARBALL=""
AGENT_ADDRESS="" AGENT_KEY="" GEN_AGENT_KEY=0 ADMIN_KEY="" ADMIN_ADDRESS="" NO_ADMIN=0
# shellcheck disable=SC2088   # a ~ for the home on the agent's (or admin's) machine, printed, not expanded here
AGENT_IDENTITY="~/.ssh/labgate_gw" ADMIN_IDENTITY="~/.ssh/labgate_gw_admin"
VMID="" CT_HOSTNAME="" STORAGE="" BRIDGE="" VLAN="" IP="" GW=""
GATEWAY_NAME="" DEVICE_TYPE="" DEVICE_NAME="" DEVICE_ADDRESS="" DEVICE_URL="" DEVICE_SITE="" DEVICE_CERT=""
DEVICE_TOKEN_ID="" DEVICE_USERNAME="" DEVICE_KEY_FILE="" DEVICE_TLS_INSECURE=0 SLACK_FILE=""
SSH_LOGINS=""   # HERE only: shared (other users may still log in over SSH) or dedicated (only labgate's user may)

usage() {
  cat <<EOF
Usage: $0 [options]   (as root; without options it asks for each answer)

On a Proxmox VE node it installs labgate in a container it makes. On any other machine with
Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS, it installs labgate on that machine, which should be set aside
for it and must not be the one your AI agent runs on.

The release (a release's own copy of this file has both built in${PINNED_VERSION:+: $PINNED_VERSION}):
  --version vX.Y.Z           the release to install, with --sha256
  --sha256 HEX               its tarball's sha256, from the release page
  --tarball FILE             a release tarball you already have (with --sha256 to check it)

Keys (who may call the gateway):
  --agent-address ADDR       the address the gateway sees the agent machine connect from (a jump host's, or
                             the NAT router's, if one is in between): an IP address or DNS name (a name is looked
                             up here, and the address it has now is what's used), or a network like 192.0.2.0/24;
                             comma-separated
  --agent-key FILE           the agent's public key (a .pub file, or the key line itself)
  --generate-agent-key       make the agent's key pair here instead: the private key is shown once, never kept; on a
                             terminal it then waits for Enter before making the container, even with --non-interactive
  --agent-identity PATH      where the agent keeps its private key, for the printed ~/.ssh/config (default $AGENT_IDENTITY)
  --admin-key FILE           your admin public key, made where you work (never on the agent machine)
  --admin-address ADDR       the address your admin key connects from (as --agent-address)
  --admin-identity PATH      (default $ADMIN_IDENTITY)
  --no-admin-key             no admin key now (add one later with install.sh --keys)

SSH logins (not on a Proxmox VE node; --non-interactive needs one of them if the machine has an SSH server):
  --shared-host              leave this machine's other SSH logins as they are, yours included
  --dedicated-host           let only the gateway's user log in over SSH (safer): you then need the machine's own
                             screen and keyboard, or its VM console

Container (on a Proxmox VE node; defaults shown before it's made):
  --vmid N --hostname NAME --storage ID --bridge BR --vlan TAG --ip dhcp|CIDR --gw ADDR

Device (the first one; add more later with labgate-api init --add):
  --device-type TYPE         one of: ${TYPES[*]}
  --device-name NAME         the target's name (default: its type)
  --device-address HOST      its IP address or DNS name (the URL is made from it), or
  --device-url URL           https://host[:port]
  --device-site SITE         unifi-network's site (default: default)
  --device-cert-sha256 HEX   unifi-access's certificate SHA-256; frigate's, if it made its own certificate
  --device-token-id ID       proxmox-ve and proxmox-backup: the API token's ID (user@realm!name)
  --device-username NAME     frigate: the user labgate signs in as (default: labgate)
  --device-key-file FILE     a file holding its API key, token, token secret or password (one line); never on the
                             command line
  --device-tls-insecure      don't check the device's certificate (encrypted, not verified; not recommended)
  --gateway-name NAME        the gateway's name in logs and Slack (default: the container's host name, else labgate)
  --slack-webhook FILE       a file holding a Slack webhook URL for alerts (optional)

  --non-interactive          ask nothing: every answer from the flags (or its default)
  --dry-run                  show what would be done; change nothing (with --tarball, it also checks the
                             keys file and the release, and shows create-lxc.sh's commands)
  -h, --help                 this help
EOF
}

die() { echo "$PROG: $*" >&2; exit 1; }
say() { echo "$PROG: $*"; }
note() { printf '\n%s\n' "$*"; }
run() { if (( DRY_RUN )); then printf '+'; printf ' %q' "$@"; printf '\n'; else "$@"; fi; }

while [[ $# -gt 0 ]]; do
  case $1 in
    --version) VERSION=${2:?}; shift 2 ;;
    --sha256) SHA256=${2:?}; shift 2 ;;
    --tarball) TARBALL=${2:?}; shift 2 ;;
    --agent-address) AGENT_ADDRESS=${2:?}; shift 2 ;;
    --agent-key) AGENT_KEY=${2:?}; shift 2 ;;
    --generate-agent-key) GEN_AGENT_KEY=1; shift ;;
    --agent-identity) AGENT_IDENTITY=${2:?}; shift 2 ;;
    --admin-key) ADMIN_KEY=${2:?}; shift 2 ;;
    --admin-address) ADMIN_ADDRESS=${2:?}; shift 2 ;;
    --admin-identity) ADMIN_IDENTITY=${2:?}; shift 2 ;;
    --no-admin-key) NO_ADMIN=1; shift ;;
    --shared-host|--dedicated-host)
      [[ -z $SSH_LOGINS || --$SSH_LOGINS-host == "$1" ]] || die "--shared-host or --dedicated-host, not both"
      SSH_LOGINS=${1#--}; SSH_LOGINS=${SSH_LOGINS%-host}; shift ;;
    --vmid) VMID=${2:?}; shift 2 ;;
    --hostname) CT_HOSTNAME=${2:?}; shift 2 ;;
    --storage) STORAGE=${2:?}; shift 2 ;;
    --bridge) BRIDGE=${2:?}; shift 2 ;;
    --vlan) VLAN=${2:?}; shift 2 ;;
    --ip) IP=${2:?}; shift 2 ;;
    --gw) GW=${2:?}; shift 2 ;;
    --device-type) DEVICE_TYPE=${2:?}; shift 2 ;;
    --device-name) DEVICE_NAME=${2:?}; shift 2 ;;
    --device-address) DEVICE_ADDRESS=${2:?}; shift 2 ;;
    --device-url) DEVICE_URL=${2:?}; shift 2 ;;
    --device-site) DEVICE_SITE=${2:?}; shift 2 ;;
    --device-cert-sha256) DEVICE_CERT=${2:?}; shift 2 ;;
    --device-token-id) DEVICE_TOKEN_ID=${2:?}; shift 2 ;;
    --device-username) DEVICE_USERNAME=${2:?}; shift 2 ;;
    --device-key-file) DEVICE_KEY_FILE=${2:?}; shift 2 ;;
    --device-tls-insecure) DEVICE_TLS_INSECURE=1; shift ;;
    --gateway-name) GATEWAY_NAME=${2:?}; shift 2 ;;
    --slack-webhook) SLACK_FILE=${2:?}; shift 2 ;;
    --non-interactive) INTERACTIVE=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done
(( ! NO_ADMIN )) || [[ -z $ADMIN_KEY$ADMIN_ADDRESS ]] || die "--no-admin-key or --admin-key/--admin-address, not both"

# supported_os: true on a system install.sh supports (as its check_os reads it, which checks it again); OS is then its
# id and version, like 'ubuntu 24.04'
OS=""
supported_os() {
  local id version
  id=$(sed -n 's/^ID=//p' "$OS_RELEASE" 2>/dev/null | tr -d '"' | head -1)
  version=$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE" 2>/dev/null | tr -d '"' | head -1)
  OS="$id $version"
  [[ $OS == 'debian 12' || $OS == 'debian 13' || $OS == 'ubuntu 24.04' || $OS == 'ubuntu 26.04' ]]
}
# HERE: 1 installs on this machine, 0 in a container on this Proxmox VE node. A node is Debian too, so it's looked for
# first. A dry run anywhere else shows the container's steps.
HERE=0
if ! command -v pct >/dev/null && ! command -v pveversion >/dev/null && [[ ! -d /etc/pve ]]; then
  if supported_os; then
    HERE=1
  elif (( ! DRY_RUN )); then
    die "this is neither a Proxmox VE node nor Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS: run it on one of those"
  fi
fi
# The words that differ, and how a command is run where the gateway is (IN: a prefix, empty when that's here)
IN=()
if (( HERE )); then
  [[ -z $VMID$CT_HOSTNAME$STORAGE$BRIDGE$VLAN$IP$GW ]] ||
    die "--vmid, --hostname, --storage, --bridge, --vlan, --ip and --gw are for a container on a Proxmox VE node, and this isn't one"
  BEFORE="installing anything" ON="on this machine"
else
  [[ -z $SSH_LOGINS ]] ||
    die "--shared-host and --dedicated-host are for installing on a machine of its own: in the container only labgate's user ever logs in over SSH"
  BEFORE="making the container" ON="in the container"
fi

# --- Asking ----------------------------------------------------------------------------------------------------------

# A check function takes the answer, and either sets VAL (the answer as it will be used) and returns 0, or sets ERR
# (said to the person, in plain words) and returns 1.
VAL="" ERR=""

# ask VAR FLAG PROMPT DEFAULT CHECK [hidden]: VAR from its flag if given (checked), else asked (up to 3 tries; an
# empty answer takes DEFAULT), else, with --non-interactive, DEFAULT or a refusal naming the flag.
ask() {
  local var=$1 flag=$2 prompt=$3 def=$4 check=$5 hidden=${6:-} ans tries
  if [[ -n ${!var:-} ]]; then
    "$check" "${!var}" || die "$flag: $ERR"
    printf -v "$var" '%s' "$VAL"; return 0
  fi
  if (( ! INTERACTIVE )); then
    [[ -n $def ]] || die "no answer for \"$prompt\": give $flag"
    "$check" "$def" || die "$flag: $ERR"
    printf -v "$var" '%s' "$VAL"; return 0
  fi
  for tries in 1 2 3; do
    if [[ -n $hidden ]]; then
      read -rs -p "$prompt${def:+ [$def]}: " ans || die "the input ended: nothing was changed"
      echo
    else
      read -r -p "$prompt${def:+ [$def]}: " ans || die "the input ended: nothing was changed"
    fi
    ans=${ans#"${ans%%[![:space:]]*}"} ans=${ans%"${ans##*[![:space:]]}"}
    [[ -n $ans ]] || ans=$def
    if "$check" "$ans"; then printf -v "$var" '%s' "$VAL"; return 0; fi
    echo "  $ERR" >&2
    (( tries < 3 )) || break
  done
  die "no usable answer in 3 tries: nothing was changed"
}

# yes_no PROMPT DEFAULT(y|n): true for yes. Without a terminal (--non-interactive), DEFAULT.
yes_no() {
  local ans
  (( INTERACTIVE )) || [[ $2 == y ]] || return 1
  (( INTERACTIVE )) || return 0
  read -r -p "$1 [$([[ $2 == y ]] && echo Y/n || echo y/N)]: " ans || die "the input ended: nothing was changed"
  ans=${ans:-$2}
  [[ $ans == [Yy]* ]]
}

# --- Checks for each answer ------------------------------------------------------------------------------------------

v4_ok() {
  [[ $1 =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] &&
    (( BASH_REMATCH[1] <= 255 && BASH_REMATCH[2] <= 255 && BASH_REMATCH[3] <= 255 && BASH_REMATCH[4] <= 255 ))
}

# A from= list for an address answer: IP addresses and networks as they are; a DNS name looked up now and replaced by
# its addresses (sshd's from= must hold addresses: a name there could be matched against a reverse DNS name anyone
# controlling that DNS can set). install.sh --check-keys checks the result again, with the gateway's own rules.
RESOLVED_NOTE=""
check_from() {
  local entry addrs a out=() seen=" "
  local -a entries=()
  RESOLVED_NOTE=""
  IFS=', ' read -ra entries <<<"$1"
  (( ${#entries[@]} )) || { ERR="give an IP address (like 192.0.2.10) or a DNS name (like agent.example.com)"; return 1; }
  for entry in "${entries[@]}"; do
    [[ -n $entry ]] || continue
    if [[ $entry =~ ^[0-9.]+(/[0-9]{1,2})?$ ]]; then
      v4_ok "${entry%/*}" || { ERR="$entry isn't an IP address (four numbers 0 to 255, like 192.0.2.10)"; return 1; }
      a=$entry
    elif [[ $entry =~ ^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(/[0-9]{1,3})?$ ]]; then
      a=$entry   # IPv6: install.sh --check-keys reads it fully
    elif [[ $entry =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62})?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62})?)*\.?$ && $entry =~ [A-Za-z] ]]; then
      addrs=$(getent ahosts "$entry" 2>/dev/null | awk '{print $1}' | awk '!seen[$0]++') || true
      [[ -n $addrs ]] || { ERR="can't find $entry's address from here: check the spelling, or give its IP address"; return 1; }
      RESOLVED_NOTE+="$entry is $(tr '\n' ' ' <<<"$addrs")(looked up now); "
      for a in $addrs; do [[ $seen == *" $a "* ]] || out+=("$a"); seen+="$a "; done
      continue
    else
      ERR="'$entry' isn't an IP address, a network or a DNS name (no * or ? patterns)"; return 1
    fi
    [[ $seen == *" $a "* ]] || out+=("$a"); seen+="$a "
  done
  (( ${#out[@]} )) || { ERR="no address given"; return 1; }
  VAL=$(IFS=,; echo "${out[*]}")
}

# OpenSSH's own names for them (ssh -Q key): the two ssh-mldsa ones are its post-quantum hybrids
KEY_RE='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|ssh-mldsa44-ed25519|ssh-mldsa87-p384|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp(256|384)@openssh\.com)[[:blank:]]+[A-Za-z0-9+/]+=*([[:blank:]].*)?$'
MIN_RSA_BITS=3072   # install.sh's

# key_fields BASE64: a public key's base64 as its fields, in hex, in FIELDS (the first is the key's type); fails if the
# base64 isn't whole fields from its start to its end (a key copied in part). The same in install.sh and
# packaging/proxmox/labgate-install.sh.
key_fields() {
  local hex len
  FIELDS=()
  hex=$(base64 -d <<<"$1" 2>/dev/null | od -An -v -tx1 | tr -d ' \n') || return 1
  while [[ -n $hex ]]; do
    [[ ${hex:0:8} =~ ^0000[0-9a-f]{4}$ ]] || return 1   # a field's length: no real key has one over 64 KiB
    len=$((16#${hex:0:8} * 2)) hex=${hex:8}
    (( ${#hex} >= len )) || return 1
    FIELDS+=("${hex:0:len}") hex=${hex:len}
  done
  (( ${#FIELDS[@]} > 0 ))
}

# rsa_bits BASE64: the size of the ssh-rsa key BASE64 in BITS; fails if it doesn't read as one. The same in both, too.
rsa_bits() {
  local n
  key_fields "$1" && [[ ${#FIELDS[@]} == 3 && ${FIELDS[0]} == 7373682d727361 ]] || return 1   # "ssh-rsa", e, n
  n=${FIELDS[2]}
  while [[ $n == 0* ]]; do n=${n#0}; done
  [[ -n $n ]] || return 1
  BITS=$(( (${#n} - 1) * 4 ))
  case $n in 1*) BITS=$((BITS + 1)) ;; [23]*) BITS=$((BITS + 2)) ;; [4-7]*) BITS=$((BITS + 3)) ;; *) BITS=$((BITS + 4)) ;; esac
}

# A public key: a file (its first key line) or the line itself. VAL is "type base64", without the comment.
check_pubkey() {
  local text=$1 line
  [[ $text != \~/* ]] || text=$HOME/${text#\~/}   # a path typed with ~/ (read doesn't expand it)
  if [[ -f $text ]]; then
    [[ -r $text ]] || { ERR="can't read $text"; return 1; }
    if grep -q 'PRIVATE KEY' "$text"; then
      ERR="$text is a private key: give the public one (the .pub file next to it); never copy a private key around"
      return 1
    fi
    line=$(grep -m1 -E "$KEY_RE" "$text" || grep -m1 '^ssh-dss ' "$text" || true)
  else
    [[ $text != *'PRIVATE KEY'* ]] || { ERR="that's a private key: give the public one (the .pub file's line)"; return 1; }
    line=$text
  fi
  [[ $line != ssh-dss\ * ]] || { ERR="that's a DSA key (ssh-dss), which OpenSSH stopped accepting years ago. Make a new key: ssh-keygen -t ecdsa -b 384"; return 1; }
  [[ $line =~ $KEY_RE ]] || { ERR="not an SSH public key: it starts with its type, like ecdsa-sha2-nistp384 AAAA... (the .pub file's one line), or give the .pub file's path"; return 1; }
  local a b
  read -r a b _ <<<"$line"
  # Its base64 starts with the same type. ssh-keygen checks the rest, if it knows the type: this machine's may be older
  # than the agent's
  if ! key_fields "$b" || [[ ${FIELDS[0]} != "$(printf %s "$a" | od -An -v -tx1 | tr -d ' \n')" ]] ||
     { ssh -Q key 2>/dev/null | grep -xF -- "$a" >/dev/null && ! ssh-keygen -l -f /dev/stdin <<<"$a $b" >/dev/null 2>&1; }; then
    ERR="that key doesn't read as an SSH public key (copied in part?): copy the whole line again"; return 1
  fi
  if [[ $a == ssh-rsa ]]; then
    rsa_bits "$b" || { ERR="that key doesn't read as an RSA key (copied in part?): copy the whole line again"; return 1; }
    (( BITS >= MIN_RSA_BITS )) ||
      { ERR="that's an RSA key of $BITS bits, which is too short: RSA keys need at least $MIN_RSA_BITS. Make a new key: ssh-keygen -t ecdsa -b 384 (or, in a password manager, RSA with 4096 bits)"; return 1; }
  fi
  VAL="$a $b"
}

# newer_key KEY WHOSE: say so if KEY is of a type only a recent OpenSSH takes, since the gateway's has to know it too
newer_key() {
  local need
  case $1 in
    ssh-mldsa44-ed25519\ *) need=10.6 ;;
    ssh-mldsa87-p384\ * | sk-ecdsa-sha2-nistp384@*) need=10.7 ;;
    *) return 0 ;;
  esac
  say "warning: $2 key is of the type ${1%% *}, which can log in only if the gateway has OpenSSH $need or later too. Debian 13, for one, came with 10.0. If the gateway's is older, use another key: ssh-keygen -t ecdsa -b 384"
}

check_vmid() { [[ $1 =~ ^[1-9][0-9]{2,8}$ ]] || { ERR="a container ID is a number, 100 or more"; return 1; }; VAL=$1; }
check_hostname() { [[ $1 =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || { ERR="lower-case letters, digits and -"; return 1; }; VAL=$1; }
check_word() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || { ERR="letters, digits, ., _ and - only"; return 1; }; VAL=$1; }
check_vlan() { [[ $1 == none || ( $1 =~ ^[1-9][0-9]{0,3}$ && $1 -le 4094 ) ]] || { ERR="a VLAN number (1 to 4094), or none"; return 1; }; VAL=$1; }
check_ip() {
  [[ $1 == dhcp ]] && { VAL=dhcp; return 0; }
  if [[ $1 =~ ^([0-9.]+)/([0-9]{1,2})$ ]] && v4_ok "${BASH_REMATCH[1]}" && (( BASH_REMATCH[2] <= 32 )); then
    VAL=$1; return 0
  fi
  ERR="dhcp, or an address with its network size, like 192.0.2.50/24"; return 1
}
check_gw() { [[ $1 == none ]] || v4_ok "$1" || { ERR="the router's IP address, like 192.0.2.1"; return 1; }; VAL=$1; }
check_type() {
  local t
  for t in "${TYPES[@]}"; do [[ $1 == "$t" ]] && { VAL=$1; return 0; }; done
  ERR="one of: ${TYPES[*]}"; return 1
}
check_target_name() {
  [[ $1 =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { ERR="lower-case letters, digits and -, a letter first, 2 to 31 long"; return 1; }
  [[ $VERBS != *" $1 "* ]] || { ERR="$1 is one of labgate-api's own words: pick another name"; return 1; }
  VAL=$1
}
check_gateway_name() { [[ $1 =~ ^[a-z][a-z0-9]{1,15}$ ]] || { ERR="2 to 16 lower-case letters and digits, a letter first"; return 1; }; VAL=$1; }
URL_RE='^https://([A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$'
check_url() {
  [[ $1 =~ $URL_RE ]] || { ERR="https:// then the device's name or address, and :port if it needs one; nothing after (like https://192.0.2.1 or https://pve.example.com:8006)"; return 1; }
  local port=${BASH_REMATCH[5]#:}
  [[ -z $port ]] || (( 10#$port >= 1 && 10#$port <= 65535 )) || { ERR="the port after the last : must be 1 to 65535"; return 1; }
  VAL=$1
}
check_host() {
  local h=$1
  [[ $h != http://* ]] || { ERR="labgate talks to devices over HTTPS only: give the address without http://"; return 1; }
  h=${h#https://} h=${h%/}
  [[ $h =~ ^[A-Za-z0-9.:-]+$ ]] || { ERR="the device's IP address (like 192.0.2.1) or DNS name (like unifi.example.com)"; return 1; }
  VAL=$h
}
check_site() { [[ $1 =~ ^[A-Za-z0-9_-]+$ ]] || { ERR="letters, digits, _ and - (most have just one site: default)"; return 1; }; VAL=$1; }
check_cert() {
  local c=${1#*=}   # openssl's "sha256 Fingerprint=AB:CD:..." as it prints it
  [[ $c =~ ^[0-9A-Fa-f]{64}$ || $c =~ ^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){31}$ ]] ||
    { ERR="64 hex digits, or 32 pairs with colons (what openssl prints after Fingerprint=)"; return 1; }
  VAL=$c
}
check_token_id() {
  [[ $1 =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$ ]] ||
    { ERR="user@realm!tokenname, as the device shows it (like labgate@pve!gw)"; return 1; }
  VAL=$1
}
check_username() {
  [[ $1 =~ ^[A-Za-z0-9._-]+$ ]] || { ERR="a Frigate user name: letters, digits, . _ and -"; return 1; }
  VAL=$1
}
check_secret() {
  [[ -n $1 ]] || { ERR="nothing entered"; return 1; }
  [[ $1 =~ ^[[:print:]]+$ ]] || { ERR="one line of printable characters"; return 1; }
  VAL=$1
}
check_webhook() {
  [[ -z $1 || $1 == none ]] && { VAL=none; return 0; }
  [[ $1 =~ ^https://hooks\.slack\.com/services/[A-Za-z0-9/]+$ ]] ||
    { ERR="a Slack webhook URL starts https://hooks.slack.com/services/ (or press Enter for none)"; return 1; }
  VAL=$1
}

# one_line FILE: FILE's single line (a key file, a webhook file), or a refusal
one_line() {
  [[ -r $1 ]] || die "can't read $1"
  [[ $(grep -c '' "$1") == 1 ]] || die "$1 must hold exactly one line"
  head -n1 "$1"
}

# --- Before anything else --------------------------------------------------------------------------------------------

if (( ! DRY_RUN )); then
  [[ $(id -u) == 0 ]] || die "run this as root: sudo bash $0 (or try --dry-run first)"
  need=(sha256sum tar)
  (( HERE )) || need+=(pct pvesh pveam)
  if (( HERE )) && [[ -z $TARBALL ]] && ! command -v curl >/dev/null; then
    die "curl not found, which downloads the release: run apt-get install curl, then this again"
  fi
  for c in "${need[@]}"; do
    command -v "$c" >/dev/null || die "$c not found: $( (( HERE )) && echo "install it first" || echo "run this on a Proxmox VE node, as root")"
  done
fi
if (( HERE )) && [[ ! -e $UNFINISHED && ( -e /etc/labgate/labgate.yaml || -e $KEYS_DEST ) ]]; then
  die "labgate is already installed on this machine: nothing was changed. To add a device, run labgate-api init --add as root. To upgrade it, see README.md, \"Upgrading and checking a release\""
fi
if (( INTERACTIVE )) && [[ ! -t 0 ]]; then
  die "no terminal to ask on: run it in a terminal, or give every answer as a flag with --non-interactive (--help)"
fi

# The release: pinned in a release's copy, else from the flags
if [[ -n $TARBALL ]]; then
  [[ -z $VERSION ]] || die "--tarball or --version, not both"
  [[ -r $TARBALL ]] || die "can't read --tarball $TARBALL"
  # Too old for this installer (no keys.store, below)? Said now, before any question
  grep -q '^def store(' <(tar -xzOf "$TARBALL" --wildcards '*/lib/labgate/keys.py' 2>/dev/null) ||
    die "$TARBALL is a release from before this installer (it can't store the device's key), or not a labgate release: use a newer release"
  if [[ -z $SHA256 && -n $PINNED_SHA256 ]]; then
    SHA256=$PINNED_SHA256   # a release's copy checks a tarball it's given against its own release's sha256 too
    say "checking --tarball against this installer's own release, $PINNED_VERSION (--sha256 for another)"
  fi
else
  VERSION=${VERSION:-$PINNED_VERSION}
  if [[ -z $SHA256 && $VERSION == "$PINNED_VERSION" ]]; then SHA256=$PINNED_SHA256; fi
  [[ $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "which release? --version vX.Y.Z and --sha256 from the release page (a release's own labgate-install.sh has them built in)"
  [[ -n $SHA256 ]] || die "--sha256 is needed with --version $VERSION: the tarball's sha256 from the release page"
fi
[[ -z $SHA256 || $SHA256 =~ ^[0-9a-f]{64}$ ]] || die "--sha256 must be 64 lower-case hex digits (the release page's)"

cat <<EOF
labgate guided install${VERSION:+ ($VERSION)}. It asks a few questions, then $( (( HERE )) && echo "installs labgate on this machine," || echo "makes a small container on this node")
$( (( HERE )) && echo "which will hold" || echo "that holds") your devices' keys, so the computer your AI agent runs on never has them.
EOF
if (( INTERACTIVE )); then echo "Nothing changes until you say yes at the end. Ctrl-C stops it at any time."; fi
(( ! DRY_RUN )) || say "dry run: nothing will change"
if (( HERE )); then
  if [[ -e $UNFINISHED ]]; then
    say "an earlier run on this machine didn't finish: this one starts again, and replaces /etc/labgate/labgate.yaml and the SSH keys in $KEYS_DEST (a key pair made by that run stops working)"
    say "if you finished that install by hand since, stop here (Ctrl-C) and delete $UNFINISHED"
    if [[ -z $SSH_LOGINS ]]; then
      was=$(head -c 20 "$UNFINISHED" 2>/dev/null) || was=""   # a dry run may not be root's
      [[ $was != shared && $was != dedicated ]] || SSH_LOGINS=$was
      [[ -z $SSH_LOGINS ]] || say "SSH logins as that run was told: --$SSH_LOGINS-host (give the other option to change it)"
    fi
  fi
  if (( INTERACTIVE )); then
    note "Use a machine set aside for labgate. If your AI agent runs on this one, it could get at the keys, which is what
labgate is there to prevent."
    yes_no "Is this a different machine from the one your agent runs on?" n ||
      die "stopped: run this on another machine. Nothing was changed"
  fi
fi

# --- 1. Keys ---------------------------------------------------------------------------------------------------------

note "1. The agent machine: the computer your AI agent runs on. The gateway lets its SSH key in only from the address
it sees that machine connect from. Usually that's the machine's own address, but anything in between changes it:
through a jump host, give the jump host's address; from behind NAT (or a VPN that hides its address), the address
it comes out on, such as the NAT router's (agent 192.0.2.10 behind a router at 198.51.100.7: give 198.51.100.7)."
ask AGENT_ADDRESS --agent-address "The address the gateway sees it connect from: an IP address or DNS name (like 192.0.2.10 or agent.example.com)" "" check_from
[[ -z $RESOLVED_NOTE ]] || say "${RESOLVED_NOTE%; }. The key will work only from $AGENT_ADDRESS: SSH's from= takes addresses, not names, so if the machine's address changes, update the key"
# This machine's own address as the agent's: the agent would run beside the keys. A network that holds it passes: the
# agent's machine and this one are often on the same one, and it says nothing about where the agent runs.
# It catches a mistake and isn't a security limit: an IPv6 address spelled another way than `hostname -I` does passes
if (( HERE )); then
  own=" $(hostname -I 2>/dev/null || true) "
  IFS=, read -ra froms <<<"$AGENT_ADDRESS"
  for a in "${froms[@]}"; do
    one=${a%/32}; [[ $a != *:* ]] || one=${a%/128}
    if [[ $a == 127.* || $one == ::1 || $own == *" $one "* ]]; then
      die "$a is this machine's own address: labgate must not run on the machine your agent runs on. Nothing was changed"
    fi
  done
fi

AGENT_PRIV=""
# The agent's key pair made here, in memory-backed storage where there is one: the private key is kept only in this
# shell's memory, to be shown once just before the container is made (on a terminal, the run then waits for Enter),
# and its file is deleted at once
gen_agent_key() {
  local kdir
  [[ -z $AGENT_KEY ]] || die "--agent-key or --generate-agent-key, not both"
  if (( DRY_RUN )); then
    AGENT_KEY="ecdsa-sha2-nistp384 DryRunNoKeyMade"
    say "would make the agent's key pair, show its private key once before $BEFORE (on a terminal, then wait for Enter), and keep neither"
    return 0
  fi
  [[ -t 1 ]] || die "--generate-agent-key shows the private key on the terminal, and this output isn't one (a log?): make the key on the agent machine and give --agent-key"
  command -v ssh-keygen >/dev/null || die "no ssh-keygen here to make a key: make it on the agent machine and give its .pub"
  kdir=$(mktemp -d "$([[ -d /dev/shm ]] && echo /dev/shm || echo "${TMPDIR:-/tmp}")/labgate-key.XXXXXX")
  trap 'rm -rf "$kdir"' EXIT; trap 'rm -rf "$kdir"; exit 130' INT TERM   # never left behind, even on Ctrl-C
  ssh-keygen -q -t ecdsa -b 384 -N "" -C "labgate agent" -f "$kdir/k" </dev/null || { rm -rf "$kdir"; die "ssh-keygen failed"; }
  AGENT_PRIV=$(cat "$kdir/k")
  AGENT_KEY=$(cut -d' ' -f1,2 "$kdir/k.pub")
  rm -rf "$kdir"
  trap - EXIT INT TERM
}
check_key_or_make() { if [[ $1 == make ]]; then VAL="make"; else check_pubkey "$1"; fi; }
if (( GEN_AGENT_KEY )); then
  gen_agent_key
elif [[ -z $AGENT_KEY ]] && (( INTERACTIVE )); then
  note "Its SSH public key. Best made on the agent machine itself: ssh-keygen -t ecdsa -b 384 -f ~/.ssh/labgate_gw
then paste the line from ~/.ssh/labgate_gw.pub here (it starts ecdsa-sha2-nistp384), or give that file's path.
No key yet? Type make and one is made here: its private key is shown once, after you say yes
and before $BEFORE, for you to copy; it's never kept."
  ask AGENT_KEY --agent-key "The agent's public key, its .pub file, or make" "" check_key_or_make
  if [[ $AGENT_KEY == make ]]; then AGENT_KEY=""; GEN_AGENT_KEY=1; gen_agent_key; fi
else
  ask AGENT_KEY --agent-key "The agent's public key" "" check_pubkey
fi
newer_key "$AGENT_KEY" "the agent's"

note "2. Your admin key: lets you change device keys later (ssh -t ... setkey). Make it on the computer you work from,
never on the agent machine (its whole point is that the agent can't use it):
ssh-keygen -t ecdsa -b 384 -f ~/.ssh/labgate_gw_admin
A key made in 1Password or another password manager works too (a separate one for each gateway): paste its public key
here. If it has no ECDSA P-384, choose RSA, 4096 bits. How to set ssh up for it: $ADMIN_DOC"
if [[ -z $ADMIN_KEY ]] && (( ! NO_ADMIN )); then
  if (( INTERACTIVE )); then
    if ! yes_no "Add an admin key now?" y; then
      NO_ADMIN=1
      [[ -z $ADMIN_ADDRESS ]] || say "No admin key, so --admin-address $ADMIN_ADDRESS isn't used."
    fi
  else
    die "give --admin-key FILE and --admin-address ADDR, or --no-admin-key"
  fi
fi
if (( ! NO_ADMIN )); then
  ask ADMIN_KEY --admin-key "Your admin public key (the .pub line or file)" "" check_pubkey
  newer_key "$ADMIN_KEY" "your admin"
  [[ ${ADMIN_KEY#* } != "${AGENT_KEY#* }" ]] || die "the admin key is the agent's key: the admin key must be a different one, kept off the agent machine"
  ask ADMIN_ADDRESS --admin-address "The address the gateway sees the computer you work from connect from (IP address or DNS name; see step 1)" "" check_from
  [[ -z $RESOLVED_NOTE ]] || say "${RESOLVED_NOTE%; }"
else
  say "no admin key: you can still change keys $( (( HERE )) && echo "as root on this machine" || echo "from this node (pct enter)"), or add one later"
fi

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
KEYS=$work/authorized_keys
{
  echo "# labgate: written by labgate-install.sh. Who may call the gateway, and as which role."
  echo "restrict,from=\"$AGENT_ADDRESS\",command=\"$WRAPPER agent\" $AGENT_KEY agent"
  (( NO_ADMIN )) || echo "restrict,pty,from=\"$ADMIN_ADDRESS\",command=\"$WRAPPER admin\" $ADMIN_KEY admin"
} > "$KEYS"
chmod 0600 "$KEYS"

# --- 2. Container, or this machine's SSH logins ----------------------------------------------------------------------

# On this machine: install.sh by default lets only the gateway's user log in over SSH, which on a machine with no
# screen would shut out whoever is installing it. So it's asked, and --non-interactive never guesses.
ssh_logins() {
  if [[ -z $SSH_LOGINS ]]; then
    if [[ ! -x /usr/sbin/sshd ]]; then
      SSH_LOGINS=dedicated   # nobody logs in over SSH yet, so nobody is shut out
      say "this machine has no SSH server yet: one is installed, and only the gateway's user can log in through it"
      return 0
    fi
    (( INTERACTIVE )) ||
      die "give --shared-host (other SSH logins to this machine stay as they are) or --dedicated-host (only labgate's user can log in over SSH)"
    note "3. SSH logins to this machine. Safest is to let only labgate's own user in over SSH. But then nobody else can log
in that way, you included: you'd need this machine's own screen and keyboard, or its VM console."
    if yes_no "Keep the other SSH logins as they are? (say yes if SSH is how you reach this machine)" y; then
      SSH_LOGINS=shared
    else
      SSH_LOGINS=dedicated
    fi
  fi
}

default_storage() {
  local list s
  list=$(pvesm status --content rootdir 2>/dev/null | awk 'NR > 1 && $3 == "active" {print $1}') || true
  for s in local-lvm local-zfs; do grep -qx "$s" <<<"$list" && { echo "$s"; return; }; done
  echo "${list%%$'\n'*}" | grep . || echo local-lvm
}

container_settings() {
  if [[ -z $VMID ]]; then
    if command -v pvesh >/dev/null; then
      VMID_DEF=$(pvesh get /cluster/nextid) || die "couldn't ask Proxmox VE for a free container ID (pvesh get /cluster/nextid): give --vmid"
    else
      VMID_DEF=900
    fi
  else
    VMID_DEF=$VMID
  fi
  STORAGE_DEF=${STORAGE:-$(default_storage)}
  note "3. The container that runs the gateway: Debian, 1 core, 256 MB memory, 2 GB disk. Suggested settings:
   ID $VMID_DEF, host name ${CT_HOSTNAME:-labgate}, disk on $STORAGE_DEF, network ${BRIDGE:-vmbr0}${VLAN:+ (VLAN $VLAN)}, address ${IP:-from DHCP}
A fixed address is better than DHCP's (the agent connects to it); you can also reserve one in your router."
  change=0
  (( INTERACTIVE )) && yes_no "Change any of these?" n && change=1
  if (( change )); then
    ask VMID --vmid "Container ID" "$VMID_DEF" check_vmid
    ask CT_HOSTNAME --hostname "Host name" labgate check_hostname
    ask STORAGE --storage "Storage for its disk" "$STORAGE_DEF" check_word
    ask BRIDGE --bridge "Network bridge" vmbr0 check_word
    ask VLAN --vlan "VLAN (none if you don't use VLANs)" none check_vlan
    ask IP --ip "Address: dhcp, or a fixed one with its network size (192.0.2.50/24)" dhcp check_ip
    [[ $IP == dhcp ]] || ask GW --gw "Its router (gateway) address" "" check_gw
  else
    VMID=${VMID:-$VMID_DEF} STORAGE=$STORAGE_DEF
    check_vmid "$VMID" || die "--vmid: $ERR"
    check_hostname "${CT_HOSTNAME:=labgate}" || die "--hostname: $ERR"
    check_word "$STORAGE" || die "--storage: $ERR"
    check_word "${BRIDGE:=vmbr0}" || die "--bridge: $ERR"
    [[ -z $VLAN ]] || check_vlan "$VLAN" || die "--vlan: $ERR"
    check_ip "${IP:=dhcp}" || die "--ip: $ERR"
    [[ -z $GW ]] || check_gw "$GW" || die "--gw: $ERR"
  fi
  [[ $VLAN != none ]] || VLAN=""
  GW_NONE=0; [[ $GW != none ]] || { GW=""; GW_NONE=1; }
  [[ -z $GW || $IP != dhcp ]] || die "--gw goes with a fixed --ip"
  # A gateway container left by an earlier run that stopped part-way still lets its keys in: refuse to make a second.
  # And an ID that's taken anywhere in the cluster (a VM's too): create-lxc.sh would fail on it, and the advice after that
  # failure isn't for someone else's guest. /cluster/nextid with a vmid says whether that one is free.
  if (( ! DRY_RUN )); then
    pvesh get /cluster/nextid --vmid "$VMID" >/dev/null ||
      die "ID $VMID is already used by a guest in this cluster (or Proxmox VE couldn't say, above): pick another container ID (--vmid)"
    # On any node in the cluster: "<vmid> <node>" of the first container with that name. If the cluster's guests
    # can't be listed, this check is skipped with a warning (fails open: create-lxc.sh still refuses a taken ID).
    # python3 is on every Proxmox VE node (ifupdown2 is written in it).
    old=$(pvesh get /cluster/resources --type vm --output-format json 2>/dev/null | python3 -I -c '
import json, sys
print(next(("%s %s" % (r.get("vmid"), r.get("node")) for r in json.load(sys.stdin)
            if r.get("type") == "lxc" and r.get("name") == sys.argv[1]), ""))' "$CT_HOSTNAME" 2>/dev/null) ||
      { old=""; say "warning: couldn't list the cluster's guests, so an earlier run's container wasn't looked for"; }
    [[ -z $old ]] ||
      die "container ${old% *} on node ${old#* } is already called $CT_HOSTNAME (an earlier run's?): remove it first (on that node: pct stop ${old% *}; pct destroy ${old% *}) if it's a leftover, or give another --hostname"
  fi
  if [[ $IP != dhcp && -z $GW && $GW_NONE == 0 ]]; then
    die "a fixed --ip needs --gw: your router's address (without one the container can't reach the internet to install), or --gw none"
  fi
}
if (( HERE )); then ssh_logins; else container_settings; fi

# --- 3. Device -------------------------------------------------------------------------------------------------------

note "4. Your first device (add more later with labgate-api init --add). Types:
   unifi-network (UniFi console: UDM, UDR, Cloud Gateway)   unifi-protect (UniFi cameras)   unifi-access (door access)
   home-assistant   proxmox-ve   proxmox-backup   frigate (cameras)"
ask DEVICE_TYPE --device-type "Its type" "" check_type
ask DEVICE_NAME --device-name "A short name for it (the agent uses it in each call)" "$DEVICE_TYPE" check_target_name
case $DEVICE_TYPE in
  proxmox-ve) port=:8006 ;;
  proxmox-backup) port=:8007 ;;
  home-assistant) port=:8123 ;;
  unifi-access) port=:12445 ;;   # Access's developer API: its own server and certificate, not the console's :443
  frigate) port=:8971 ;;   # the port with a sign-in; 5000 has none
  *) port="" ;;
esac
if [[ -z $DEVICE_URL ]]; then
  ask DEVICE_ADDRESS --device-address "Its address: what you type in a browser to reach it (like 192.0.2.1 or unifi.example.com)" "" check_host
  if [[ $DEVICE_ADDRESS == *:*:* ]]; then host="[$DEVICE_ADDRESS]"; else host=$DEVICE_ADDRESS; fi
  [[ $host == *:[0-9]* && $host != \[* ]] && port=""
  if (( INTERACTIVE )); then
    ask DEVICE_URL --device-url "Its URL (press Enter if this is right)" "https://$host$port" check_url
  else
    DEVICE_URL=https://$host$port
    check_url "$DEVICE_URL" || die "--device-address: $ERR"
  fi
else
  check_url "$DEVICE_URL" || die "--device-url: $ERR"
fi
if [[ $DEVICE_TYPE == unifi-network ]]; then
  ask DEVICE_SITE --device-site "Its site (most have one, called default)" default check_site
fi
if [[ $DEVICE_TYPE == unifi-access || $DEVICE_TYPE == frigate ]]; then
  hp=${DEVICE_URL#https://}
  port_re='(^[^:]+|\]):[0-9]+$'   # a port after a name, an IPv4 address or a [bracketed IPv6 address]
  [[ $hp =~ $port_re ]] || hp=$hp:443
  # A name is sent as SNI, as the gateway's own http.fingerprint_command does (a server may pick its certificate by
  # it); an address isn't
  sni=(); h=${hp%:*}; [[ $h == \[* || $h =~ ^[0-9.]+$ ]] || sni=(-servername "$h")
  own=1   # it needs a pin
  if [[ -n $DEVICE_CERT ]]; then :
  elif [[ $DEVICE_TYPE == frigate ]] && (( DEVICE_TLS_INSECURE )); then
    own=0   # nothing to pin: its certificate isn't checked
  elif [[ $DEVICE_TYPE == unifi-access ]]; then
    note "UniFi Access is checked by its certificate's fingerprint (its SHA-256), not by a name."
  elif (( INTERACTIVE )); then
    note "Unless you gave Frigate a certificate, it made its own, which names no device. labgate can check that one by its
fingerprint (its SHA-256)."
    yes_no "Did Frigate make its own certificate? (say yes if you never set one up)" y || own=0
  else
    own=0
  fi
  if [[ -z $DEVICE_CERT ]] && (( own && INTERACTIVE && ! DRY_RUN )) && command -v openssl >/dev/null && yes_no "Read it from the device now?" y; then
    fp=$(timeout 10 openssl s_client -connect "$hp" "${sni[@]}" </dev/null 2>/dev/null |
         openssl x509 -noout -fingerprint -sha256 2>/dev/null) || fp=""
    if [[ -n $fp ]]; then
      echo "  The device at $hp shows: ${fp#*=}"
      yes_no "Use it? (only if you're sure this is your device)" y && DEVICE_CERT=${fp#*=}
    else
      echo "  Couldn't read it from $hp."
    fi
  fi
  (( ! own )) || ask DEVICE_CERT --device-cert-sha256 "Its certificate SHA-256 (openssl s_client -connect $hp${sni[*]:+ ${sni[*]}} </dev/null | openssl x509 -noout -fingerprint -sha256)" "" check_cert
elif [[ -n $DEVICE_CERT ]]; then
  die "--device-cert-sha256 is for unifi-access and frigate only (the other types check the certificate's name and issuer)"
fi

# The device's key slots: labgate.yaml's key names are the target's name in capitals, - as _, plus the slot's suffix
# (lib/labgate/config.py, TYPES)
PREFIX=$(tr 'a-z-' 'A-Z_' <<<"$DEVICE_NAME")
case $DEVICE_TYPE in
  unifi-network|unifi-protect) SECRET_NAME=${PREFIX}_API_KEY SECRET_WHAT="API key"
    SECRET_HELP="Make one in the UniFi console's settings (an API key for the Integrations API)." ;;
  unifi-access) SECRET_NAME=${PREFIX}_TOKEN SECRET_WHAT="API token"
    SECRET_HELP="Make one in UniFi Access's settings." ;;
  home-assistant) SECRET_NAME=${PREFIX}_TOKEN SECRET_WHAT="long-lived access token"
    SECRET_HELP="Make one in Home Assistant: your profile, Security, Long-lived access tokens." ;;
  proxmox-ve|proxmox-backup) SECRET_NAME=${PREFIX}_TOKEN_SECRET SECRET_WHAT="API token secret"
    SECRET_HELP="Make an API token on it (Datacenter or Configuration, Permissions, API Token) for a user that may read (an Audit role)." ;;
  frigate) SECRET_NAME=${PREFIX}_PASSWORD SECRET_WHAT="user's password"
    SECRET_HELP="In Frigate, under Settings, Users, add a user for labgate with the viewer role." ;;
esac
note "Its $SECRET_WHAT. $SECRET_HELP
$( (( HERE )) && echo "It's kept on this machine, readable only by root and labgate's own user, and never shown." || echo "It goes straight into the container and is never shown or kept here.") labgate only reads with it until you allow
writes in labgate.yaml."
# The key names the gateway itself refuses for a device (config.py's RESERVED_KEYS and its SLACK rule, and the
# plugins' secrets: gateway.PLUGIN_SECRET_KEYS; its _URL and _TLS_INSECURE endings can't match a key name made
# here), refused here before any container is made
knames=("$SECRET_NAME")
[[ $DEVICE_TYPE != proxmox-* ]] || knames+=("${PREFIX}_TOKEN_ID")
[[ $DEVICE_TYPE != frigate ]] || knames+=("${PREFIX}_USERNAME")
for k in "${knames[@]}"; do
  bad=0
  [[ $k != *SLACK* && $RESERVED_KEYS != *" $k "* ]] || bad=1
  for p in $PLUGIN_SECRET_KEYS; do
    if [[ $k == "$p" || ( $p == *_ && $k == "$p"* ) ]]; then bad=1; fi
  done
  if (( bad )); then
    die "the name $DEVICE_NAME would store its key as $k, a name the gateway keeps for something else: pick another --device-name"
  fi
done
[[ -z $DEVICE_TOKEN_ID || $DEVICE_TYPE == proxmox-* ]] ||
  die "--device-token-id is for proxmox-ve and proxmox-backup only"
if [[ $DEVICE_TYPE == proxmox-* ]]; then
  ask DEVICE_TOKEN_ID --device-token-id "The API token's ID (like labgate@pve!gw)" "" check_token_id
fi
[[ -z $DEVICE_USERNAME || $DEVICE_TYPE == frigate ]] || die "--device-username is for frigate only"
if [[ $DEVICE_TYPE == frigate ]]; then
  ask DEVICE_USERNAME --device-username "The Frigate user labgate signs in as" labgate check_username
  if (( DEVICE_TLS_INSECURE )) && [[ -n $DEVICE_CERT ]]; then
    die "--device-tls-insecure and --device-cert-sha256: give one (a pinned certificate is always checked)"
  fi
fi
DEVICE_SECRET=""
if [[ -n $DEVICE_KEY_FILE ]]; then
  DEVICE_SECRET=$(one_line "$DEVICE_KEY_FILE")
  check_secret "$DEVICE_SECRET" || die "--device-key-file: $ERR"
elif (( INTERACTIVE )); then
  ask DEVICE_SECRET --device-key-file "The $SECRET_WHAT (typing is hidden)" "" check_secret hidden
else
  die "give --device-key-file FILE: a file holding the device's $SECRET_WHAT (never on the command line)"
fi

if [[ -z $GATEWAY_NAME ]]; then
  if [[ $CT_HOSTNAME =~ ^[a-z][a-z0-9]{1,15}$ ]]; then GATEWAY_NAME=$CT_HOSTNAME; else GATEWAY_NAME=labgate; fi
fi
check_gateway_name "$GATEWAY_NAME" || die "--gateway-name: $ERR"
if (( DEVICE_TLS_INSECURE )) && [[ $DEVICE_TYPE == home-assistant || $DEVICE_TYPE == unifi-access ]]; then
  die "--device-tls-insecure doesn't apply to $DEVICE_TYPE: labgate always checks its certificate (home-assistant: a certificate the gateway trusts; unifi-access: its pin)"
fi

# --- 4. Slack (optional) ---------------------------------------------------------------------------------------------

WEBHOOK=""
if [[ -n $SLACK_FILE ]]; then
  w=$(one_line "$SLACK_FILE")   # an assignment, so one_line's refusal stops the run (an argument's wouldn't)
  [[ -n $w && $w != none ]] || die "--slack-webhook: $SLACK_FILE holds no webhook URL"
  check_webhook "$w" || die "--slack-webhook: $ERR"; WEBHOOK=$VAL
elif (( INTERACTIVE )); then
  note "5. Slack (optional): labgate can post its alerts (refused calls, key changes, writes) to a Slack channel
through an incoming webhook (docs/slack.md). Press Enter to skip; you can add it later."
  ask WEBHOOK --slack-webhook "Slack webhook URL (typing is hidden)" none check_webhook hidden
fi
WEBHOOK=${WEBHOOK:-none}
if [[ $WEBHOOK != none ]]; then
  ( umask 077; printf '%s\n' "$WEBHOOK" > "$work/slack-webhook" )
fi

# --- What happens next -----------------------------------------------------------------------------------------------

note "Ready. This will:
  - $([[ -n $VERSION ]] && echo "download labgate $VERSION" || echo "use $TARBALL"), and check its sha256${SHA256:+ ($SHA256)}
  - $( (( HERE )) && echo "install labgate on this machine, with the packages it needs and automatic security updates
  - $( [[ $SSH_LOGINS == shared ]] && echo "leave this machine's other SSH logins as they are" || echo "let ONLY labgate's user log in to this machine over SSH: nobody else, you included")" ||
    echo "create container $VMID ($CT_HOSTNAME) on $STORAGE, network $BRIDGE${VLAN:+ VLAN $VLAN}, address $IP, and install labgate in it")
  - let the agent's key in from $AGENT_ADDRESS (API calls only)$( (( NO_ADMIN )) || echo "
  - let your admin key in from $ADMIN_ADDRESS (also setkey and delkey)")
  - add $DEVICE_NAME ($DEVICE_TYPE) at $DEVICE_URL${DEVICE_SITE:+, site $DEVICE_SITE}, read-only, and store its $SECRET_WHAT as $SECRET_NAME${DEVICE_USERNAME:+ and its user name as ${PREFIX}_USERNAME}
  - Slack: $([[ $WEBHOOK == none ]] && echo none || echo "alerts to your webhook")$( (( ! DEVICE_TLS_INSECURE )) || echo "
  - NOT check the device's certificate (--device-tls-insecure)")
The SSH keys file (public keys only):"
sed 's/^/    /' "$KEYS"
if (( INTERACTIVE && ! DRY_RUN )); then
  yes_no "Go ahead?" n || die "stopped: nothing was changed"
fi

# --- The release, checked --------------------------------------------------------------------------------------------

if [[ -z $TARBALL ]]; then
  TARBALL=$work/labgate-$VERSION.tar.gz
  if (( DRY_RUN )); then
    run curl -fsSL --proto '=https' -o "$TARBALL" "$REPO_URL/releases/download/$VERSION/labgate-$VERSION.tar.gz"
  else
    command -v curl >/dev/null || die "curl not found"
    say "downloading $VERSION"
    curl -fsSL --proto '=https' -o "$TARBALL" "$REPO_URL/releases/download/$VERSION/labgate-$VERSION.tar.gz" ||
      die "couldn't download $VERSION from $REPO_URL/releases: nothing was changed"
  fi
fi
SRC=""
if [[ -f $TARBALL ]]; then
  got=$(sha256sum "$TARBALL" | cut -d' ' -f1)
  if [[ -n $SHA256 && $got != "$SHA256" ]]; then
    die "$(basename "$TARBALL"): its sha256 is $got, not $SHA256: not installing it (a wrong file or a changed one)"
  fi
  [[ -n $SHA256 ]] || say "$(basename "$TARBALL"): sha256 $got (no --sha256 given to check it against)"
  SHA256=$got
  SRC=$work/src
  mkdir "$SRC"
  tar -xzf "$TARBALL" -C "$SRC" --strip-components=1 || die "$TARBALL isn't a labgate release tarball"
  for f in install.sh packaging/proxmox/create-lxc.sh lib/labgate/keys.py; do
    [[ -f $SRC/$f ]] || die "$TARBALL has no $f: not a labgate release"
  done
  # A release before the installer's has no keys.store (nor init's cert_sha256): refuse it before anything is made
  grep -q '^def store(' "$SRC/lib/labgate/keys.py" ||
    die "$TARBALL is a release from before this installer (it can't store the device's key): use a newer release"
  # Nor can a release from before this device's type (a target's file is its type, - as _) load its labgate.yaml
  [[ -f $SRC/lib/labgate/targets/${DEVICE_TYPE//-/_}.py ]] ||
    die "$(basename "$TARBALL") is a release from before labgate had $DEVICE_TYPE: use a newer release. Nothing was changed"
  # On this machine its install.sh is always told about SSH logins, with an option that came in 0.15.0
  (( ! HERE )) || grep -q '^ *--dedicated-host) ' "$SRC/install.sh" ||
    die "$(basename "$TARBALL") is a release from before 0.15.0, which this installer can't put on this machine: use a newer release. Nothing was changed"
  # Nor does one from before 0.15.2 know Ubuntu: its install.sh would stop part-way
  (( ! HERE )) || [[ $OS != ubuntu* ]] || grep -qF "'$OS'" "$SRC/install.sh" ||
    die "$(basename "$TARBALL") is a release from before labgate supported Ubuntu ${OS#* }: use a newer release. Nothing was changed"
  say "release checked: sha256 $SHA256"
  # The keys file, checked by the release's own install.sh (the rules the gateway itself keeps)
  bash "$SRC/install.sh" --check-keys --keys "$KEYS" || die "the keys file above was refused: nothing was changed"
fi

# --- The container ---------------------------------------------------------------------------------------------------

lxc=()
(( HERE )) || lxc=(--keys "$KEYS" --tarball "$TARBALL" --sha256 "$SHA256" --vmid "$VMID" --hostname "$CT_HOSTNAME"
     --storage "$STORAGE" --bridge "$BRIDGE" --ip "$IP")
[[ -z $VLAN ]] || lxc+=(--vlan "$VLAN")
[[ -z $GW ]] || lxc+=(--gw "$GW")
if (( DRY_RUN && HERE )); then
  # install.sh's own dry run reads labgate.yaml, so it needs python3-yaml, which a new machine hasn't got yet
  if [[ -n $SRC ]] && python3 -I -c 'import yaml' 2>/dev/null; then
    bash "$SRC/install.sh" --dry-run --keys "$KEYS" "--$SSH_LOGINS-host"
  else
    run "<the release's install.sh>" --keys "$KEYS" --config "<labgate.yaml>" "--$SSH_LOGINS-host"
    say "install.sh's own commands aren't shown: that needs --tarball FILE (the release's tarball) and python3-yaml"
  fi
elif (( DRY_RUN )); then
  if [[ -n $SRC ]]; then
    bash "$SRC/packaging/proxmox/create-lxc.sh" "${lxc[@]}" --dry-run
  else
    run "<the release's packaging/proxmox/create-lxc.sh>" "${lxc[@]}"
    say "a dry run without --tarball downloads nothing, so the keys file isn't checked by install.sh, the release isn't checked to be new enough for this installer and for $DEVICE_TYPE, and create-lxc.sh's own commands aren't shown: give --tarball FILE (the release's tarball) for those"
  fi
fi
if (( DRY_RUN )); then
  say "would $( (( HERE )) && echo "also, on this machine" || echo "then, in container $VMID"): write labgate.yaml (gateway $GATEWAY_NAME; $DEVICE_NAME, $DEVICE_TYPE, $DEVICE_URL, read-only) through init's checks and install it with install.sh --config$([[ $WEBHOOK == none ]] || echo " --slack-webhook")"
  say "would store $SECRET_NAME${DEVICE_TOKEN_ID:+ and ${PREFIX}_TOKEN_ID}${DEVICE_USERNAME:+ and ${PREFIX}_USERNAME}$( (( ! DEVICE_TLS_INSECURE )) || echo " and ${PREFIX}_TLS_INSECURE") as setkey does, then run labgate-api check"
  exit 0
fi
# The generated private key, before anything can stop the run: its public half goes into the container next
if [[ -n $AGENT_PRIV ]]; then
  cat <<EOF

========================================================================================================================
The agent's PRIVATE key, shown this once, now, and not kept anywhere here. On the agent machine, save it as
$AGENT_IDENTITY (chmod 600 it), and never copy it anywhere else:

$AGENT_PRIV
========================================================================================================================
EOF
  AGENT_PRIV=""
  # What comes next prints a lot, which could scroll the key away before it's copied (a web shell keeps little)
  if [[ -t 0 ]]; then
    read -r -p "Saved it? Press Enter to $( (( HERE )) && echo "install labgate" || echo "make the container"): " _ || die "the input ended: nothing was changed (the key above isn't used anywhere yet)"
  fi
fi
# Where the gateway is: Python with the gateway's own modules (/etc/labgate/lib), as root for the config and as the
# gateway user for its keys. Never a secret on a command line: the key value goes in on stdin.
PY=$(cat <<'PY'
import os, sys
sys.dont_write_bytecode = True
lib, cmd, args = sys.argv[1], sys.argv[2], sys.argv[3:]
sys.path.insert(0, lib)
P = "labgate-install"
if cmd == "config":
    # init's own render and checks (labgate.setup), on the answers checked by the installer
    from labgate import config, setup
    out, name, notify, webhook, tname, ttype, url, site, cert = args
    t = {"name": tname, "type": ttype, "url": url, "writes": "absent"}
    if site:
        t["site"] = site
    if cert:
        t["cert_sha256"] = cert
    answers = {"name": name, "caller_role": config.DEFAULTS["caller_role"], "notify": notify,
               "webhook_file": webhook, "targets": [t]}
    text = setup.render(answers)
    try:
        setup.validate(text, out)
    except config.ConfigError as e:
        sys.exit(f"{P}: these answers don't make a labgate.yaml the gateway can load: {e}")
    if os.path.lexists(out):
        os.unlink(out)
    setup._write_new(out, text)
    print(f"{P}: labgate.yaml written ({tname}, {ttype}, {url})")
elif cmd == "setkey":
    # setkey's own checks and lock (labgate.keys.store), the value from stdin rather than a terminal
    from labgate import gateway, keys, policy
    name, where = args
    n = keys.store(name, sys.stdin.readline())
    print(f"{P}: {name} stored ({n} characters)")
    # setkey's audit line is written only for an SSH caller: a notice line under the gateway's name instead (outside
    # the audit lines' format), so the change is on record even with notify: none; and with a notifier, the same line
    # setkey posts (a certificate override with its emergency icon). Never the value.
    text = (f"{keys._icon('setkey', name)} {gateway.GW}: the guided installer, on {where}: "
            f"`setkey {name}` saved")
    policy.journal_notice(text)
    if policy.notifying() and not policy.post(text):
        print(f"{P}: warning: couldn't post {name}'s change to Slack (check the webhook)")
else:
    sys.exit(f"{P}: unknown helper command {cmd}")
PY
)
# as_gw CMD...: CMD where the gateway is, as the gateway user, in a session of its own, its output stripped to plain text
# and given at most 15 minutes, as install.sh's as_user does (nothing it prints can drive your terminal). Its stdin is
# the caller's: a pipe for a key, /dev/null for check (run_check), never this terminal.
as_gw() {
  timeout -k 10 900 "${IN[@]}" setsid -w runuser -u labgate -- env -i HOME=$CT_HOME PATH=$CT_PATH "$@" 2>&1 |
    LC_ALL=C tr -cd '\11\12\40-\176'
}
SETKEY_FROM="$( (( HERE )) && echo "the gateway itself" || echo "the Proxmox VE node")"
ct_setkey() {   # ct_setkey NAME VALUE
  printf '%s\n' "$2" | as_gw python3 -I -c "$PY" "$CT_LIB" setkey "$1" "$SETKEY_FROM" || die "storing $1 failed (above): $LEFT"
}

cfg_site=""; [[ $DEVICE_TYPE != unifi-network ]] || cfg_site=$DEVICE_SITE
if [[ $WEBHOOK == none ]]; then notify=none wfile=""; else notify=slack wfile=/etc/labgate/slack-webhook; fi
cfg=("$GATEWAY_NAME" "$notify" "$wfile" "$DEVICE_NAME" "$DEVICE_TYPE" "$DEVICE_URL" "$cfg_site" "$DEVICE_CERT")

install_in_container() {
  bash "$SRC/packaging/proxmox/create-lxc.sh" "${lxc[@]}" ||
    die "creating the container failed (above). If the lines above say container $VMID was left, do what they say before you run this again"
  say "(create-lxc.sh's \"next:\" line above is for a manual install: this installer does those steps itself)"
  LEFT="container $VMID is made but not finished, and it already lets the keys above in: remove it (pct stop $VMID; pct destroy $VMID) before you run this again, or finish it by hand (README.md, Install)"
  IN=(pct exec "$VMID" --)
  say "writing labgate.yaml in container $VMID"
  pct exec "$VMID" -- python3 -I -c "$PY" "$CT_LIB" config "$CT_CONFIG" "${cfg[@]}" || die "labgate.yaml wasn't written (above): $LEFT"
  # Installed by the release's own install.sh, which checks it again (and the webhook) before it's used
  pct push "$VMID" "$TARBALL" /root/labgate.tar.gz --perms 0600 || die "couldn't copy the release into container $VMID: $LEFT"
  iargs=(--config "$CT_CONFIG")
  if [[ $WEBHOOK != none ]]; then
    pct push "$VMID" "$work/slack-webhook" "$CT_WEBHOOK" --perms 0600 || die "couldn't copy the webhook into container $VMID: $LEFT"
    iargs+=(--slack-webhook "$CT_WEBHOOK")
  fi
  pct exec "$VMID" -- sh -c 'rm -rf /root/labgate-src && mkdir /root/labgate-src && tar -xzf /root/labgate.tar.gz -C /root/labgate-src --strip-components=1' ||
    die "couldn't unpack the release in container $VMID: $LEFT"
  pct exec "$VMID" -- /root/labgate-src/install.sh "${iargs[@]}" || die "install.sh refused the config (above): $LEFT"
  pct exec "$VMID" -- rm -rf /root/labgate.tar.gz /root/labgate-src "$CT_CONFIG" "$CT_WEBHOOK" ||
    say "warning: couldn't remove the copies in container $VMID's /root (the release, its config and webhook): remove them by hand"
  say "(install.sh's \"Next:\" line above is for a manual install: this installer does those steps itself)"
}

# On this machine labgate.yaml is made first, with the release's own code, so one run of install.sh puts everything in
# place: the gateway never runs with the example's settings
install_here() {
  if ! python3 -I -c 'import yaml' 2>/dev/null; then
    say "installing python3-yaml, which reads and checks labgate.yaml"
    local apt=(env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600)
    if ! "${apt[@]}" update -q || ! "${apt[@]}" install -y -q --no-install-recommends python3 python3-yaml; then
      die "couldn't install python3-yaml (above): labgate isn't installed. Check that this machine reaches the internet, then run this again"
    fi
  fi
  python3 -I -c "$PY" "$SRC/lib" config "$work/labgate.yaml" "${cfg[@]}" ||
    die "labgate.yaml wasn't written (above): labgate isn't installed"
  local args=(--keys "$KEYS" --config "$work/labgate.yaml" "--$SSH_LOGINS-host")
  [[ $WEBHOOK == none ]] || args+=(--slack-webhook "$work/slack-webhook")
  LEFT="labgate is only partly installed on this machine, and may already let the keys above in: run this installer again to finish it (or finish by hand, then delete $UNFINISHED)"
  echo "$SSH_LOGINS" > "$UNFINISHED" || die "couldn't write $UNFINISHED: labgate isn't installed"
  bash "$SRC/install.sh" "${args[@]}" || die "install.sh failed (above): $LEFT"
  say "(install.sh's \"Next:\" line above is for a manual install: this installer does those steps itself)"
}

if (( HERE )); then install_here; else install_in_container; fi

say "storing the device's $SECRET_WHAT $ON"
ct_setkey "$SECRET_NAME" "$DEVICE_SECRET"
DEVICE_SECRET=""
[[ -z $DEVICE_TOKEN_ID ]] || ct_setkey "${PREFIX}_TOKEN_ID" "$DEVICE_TOKEN_ID"
[[ -z $DEVICE_USERNAME ]] || ct_setkey "${PREFIX}_USERNAME" "$DEVICE_USERNAME"
(( ! DEVICE_TLS_INSECURE )) || ct_setkey "${PREFIX}_TLS_INSECURE" 1
(( ! HERE )) || rm -f "$UNFINISHED"

# --- Check -----------------------------------------------------------------------------------------------------------

run_check() {
  say "checking: labgate-api check (the gateway calls $DEVICE_NAME with its key)"
  CHECK=$(as_gw /etc/labgate/labgate-api check </dev/null) || true
  echo "    ${CHECK//$'\n'/$'\n'    }"
  grep -Eq "^$DEVICE_NAME +ok\$" <<<"$CHECK"
}
OK=1
if ! run_check; then
  OK=0
  if grep -Eiq "^$DEVICE_NAME .*certificate" <<<"$CHECK" && [[ $DEVICE_TYPE != home-assistant && -z $DEVICE_CERT ]] &&
     (( ! DEVICE_TLS_INSECURE )); then
    note "The gateway couldn't check $DEVICE_NAME's certificate: most home devices come with one that nothing can check.
The right fix is a certificate the gateway can check (docs/names-and-certificates.md). For now you can turn the check
off for this device: the connection stays encrypted, but something on your network could pretend to be it.
Turn it back on later: $( (( NO_ADMIN )) && echo "$( (( HERE )) && echo "as root on this machine," || echo "on this node, pct enter $VMID, then") remove ${PREFIX}_TLS_INSECURE from the gateway user's secrets.env" || echo "ssh labgate-admin delkey ${PREFIX}_TLS_INSECURE")"
    if (( INTERACTIVE )) && yes_no "Turn off certificate checks for $DEVICE_NAME for now?" n; then
      # The gateway is installed and its key stored by now: a failure here is said, and the run goes on to print how
      # to connect (and exits 3), rather than dying with advice to remove a working gateway
      if printf '1\n' | as_gw python3 -I -c "$PY" "$CT_LIB" setkey "${PREFIX}_TLS_INSECURE" "$SETKEY_FROM"; then
        run_check && OK=1
      else
        say "warning: the override wasn't stored (above). Set it later: $( (( NO_ADMIN )) && echo "$( (( HERE )) && echo "as root on this machine," || echo "pct enter $VMID, then") add ${PREFIX}_TLS_INSECURE=1 to the gateway user's secrets.env" || echo "ssh labgate-admin setkey ${PREFIX}_TLS_INSECURE (the Host block below), and type 1")"
      fi
    fi
  fi
fi

# --- What the agent runs ---------------------------------------------------------------------------------------------

ADDR=$("${IN[@]}" hostname -I 2>/dev/null | awk '{print $1}') || ADDR=""
ADDR=${ADDR:-"<the gateway's address>"}
MORE=""   # a PC with several network ports: the first may not be the one the agent reaches
if (( HERE )); then
  all=$(hostname -I 2>/dev/null) || all=""
  read -ra addrs <<<"$all"
  (( ${#addrs[@]} < 2 )) || MORE="This machine has several addresses (${addrs[*]}): use the one the agent can reach."
fi
# Every host key the gateway has, whatever its type: which one ssh shows depends on the agent's ssh. Lines like
# "SHA256:... (ECDSA)"
# shellcheck disable=SC2016   # $f is for the shell in the container
HOSTKEYS=$("${IN[@]}" sh -c 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f "$f"; done' 2>/dev/null |
  awk '$2 ~ /^SHA256:/ {print $2, $NF}') || true   # one unreadable file doesn't hide the others
TRUST="The first time, ssh asks whether to trust the gateway."
if [[ $HOSTKEYS == *$'\n'* ]]; then
  TRUST="The first time, ssh asks whether to trust the gateway, and shows its key's fingerprint. Say yes only if it's one of these:
  ${HOSTKEYS//$'\n'/$'\n'  }"
elif [[ -n $HOSTKEYS ]]; then
  TRUST="The first time, ssh asks whether to trust the gateway: its key's fingerprint is ${HOSTKEYS% *},
so say yes only if that's the one it shows."
fi
case $DEVICE_TYPE in
  unifi-network) FIRST="$DEVICE_NAME GET /proxy/network/integration/v1/sites --jq '.data[].name'" WHAT="its sites' names" ;;
  unifi-protect) FIRST="$DEVICE_NAME GET /proxy/protect/integration/v1/meta/info" WHAT="Protect's version" ;;
  unifi-access) FIRST="$DEVICE_NAME GET /doors" WHAT="its doors" ;;
  home-assistant) FIRST="$DEVICE_NAME GET /" WHAT="\"API running.\"" ;;
  proxmox-ve|proxmox-backup) FIRST="$DEVICE_NAME GET /version" WHAT="its version" ;;
  frigate) FIRST="$DEVICE_NAME GET /stats --jq '.cameras|keys'" WHAT="its cameras' names" ;;
esac

cat <<EOF

labgate is running $( (( HERE )) && echo "on this machine" || echo "in container $VMID ($CT_HOSTNAME)") at $ADDR.
$( (( HERE )) && echo "If its address comes from DHCP, reserve it in your router so it doesn't change." || true)$([[ $IP == dhcp ]] && echo "Its address came from DHCP: reserve it in your router so it doesn't change.")${MORE:+
$MORE}

On the agent machine, add this to ~/.ssh/config:

Host labgate
  HostName $ADDR
  User labgate
  IdentityFile $AGENT_IDENTITY
  IdentitiesOnly yes

Then the first call, which should print $WHAT:

  ssh labgate $FIRST

(Without the alias: ssh -i $AGENT_IDENTITY labgate@$ADDR $FIRST)
$TRUST
EOF
if (( ! NO_ADMIN )); then
  cat <<EOF

On the computer you work from (not the agent machine), for changing keys later:

Host labgate-admin
  HostName $ADDR
  User labgate
  IdentityFile $ADMIN_IDENTITY
  IdentitiesOnly yes
  RequestTTY yes

  ssh labgate-admin setkey $SECRET_NAME

(If that key is in a password manager, there's no such file, and ssh needs a different Host block:
$ADMIN_DOC)
EOF
fi
if (( OK )); then
  say "done: $DEVICE_NAME answered the gateway's check"
  exit 0
fi
cat <<EOF

$PROG: installed, but $DEVICE_NAME didn't answer the check yet (above). Common causes: the URL or the key is wrong,
the device's certificate can't be checked (docs/names-and-certificates.md), or $( (( HERE )) && echo "this machine" || echo "the container") can't reach the device.
Fix it, then check again $( (( HERE )) && echo "as root on this machine: " || echo "on this node: pct exec $VMID -- ")runuser -u labgate -- /etc/labgate/labgate-api check
EOF
exit 3
