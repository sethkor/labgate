#!/usr/bin/env bash
# labgate install.sh: installs the API gateway (labgate-api) on a dedicated machine with Debian 12 or 13, or Ubuntu
# Server 24.04 or 26.04 LTS (an LXC container, a VM, or the Docker image). Every other install path wraps this
# one. Idempotent: run it again to upgrade (from a newer release tree) or to replace the SSH keys or config.
#
#   sudo ./install.sh --keys ./authorized_keys [--config ./labgate.yaml] [--slack-webhook ./webhook] [--dry-run]
#
# What it does, run from an unpacked release tree:
#   - installs python3 and python3-yaml (the config's loader; from the system's packages, never pip), openssh-server, jq
#     (the CLI's --jq runs jq(1)), ca-certificates, tzdata (and unattended-upgrades unless --no-auto-updates);
#   - creates the service user `labgate` (no password; home /var/lib/labgate, which holds its secrets and state);
#   - installs the gateway into the install dir /etc/labgate, all root-owned so the service user can't change its own
#     code or config: the entry labgate-api, the wrapper labgate-ssh, lib/labgate/ (swapped whole), lib/plugins/
#     (yours, kept across upgrades), labgate.yaml (root 0644, which the CLI requires; checked with the release's own
#     loader before it's installed; upgrading, lines that would start to matter are commented out of it, the old file
#     kept beside it, and other changes that affect it are told: upgrade_config) and the Slack webhook files; links
#     /usr/local/bin/labgate-api and labgate-ssh
#     to them;
#   - creates the secrets file (default ~/.config/labgate/secrets.env, mode 0600; never overwritten) and the state
#     dir (default ~/.local/state/labgate), or labgate.yaml's gateway.secrets_file and gateway.state_dir, AS the
#     service user (runuser), so the kernel refuses anything outside its reach; root makes only the home itself, and
#     fixes the owner or mode of what's already there through descriptors opened without following links. The
#     paths must be strictly below the home, with no . or .., no symlink from the home down, and the secrets file
#     neither in the state dir nor on one of the directories made for it: checked first (dry run too), so a bad
#     path is refused, readably, before anything changes;
#   - installs the SSH keys to /etc/ssh/authorized_keys/labgate (root-owned), each one checked: only the options
#     restrict (first), command="labgate-ssh <role>", from=, pty (admin only), expiry-time= and verify-required,
#     each once, no backslash; no DSA key, and no RSA key under 3072 bits (--allow-old-keys, or one that's installed
#     already: a warning); and a from= of addresses and networks only (no host names, no patterns), networks
#     at least a /8 (IPv4) or /16 (IPv6) (none, or a wider one such as 0.0.0.0/0, needs --allow-any-source);
#   - writes an sshd drop-in (key-only logins, no forwarding, no user rc, tighter limits before authentication; on a
#     dedicated machine only `labgate` may log in at all; with --shared-host the limits that would reach other users
#     are left at sshd's defaults, and later runs keep that until one has --dedicated-host), checks it with
#     `sshd -t` and restarts ssh.service, never reloads it (when sshd is socket-activated, as on Debian 13 and Ubuntu,
#     ssh.socket keeps holding the port);
#   - installs the Slack flush timer and a small persistent journal.
# It refuses to run on any other system (check_os), and on a Proxmox VE host itself (put the gateway in a guest).
set -euo pipefail

PROG=labgate-install
SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)   # fed on stdin (bash -s): no file, so the current dir
OS_RELEASE=${LABGATE_OS_RELEASE:-/etc/os-release}   # overridable only so tests can fake a system
USER_NAME=labgate
INSTALL_DIR=/etc/labgate                     # the entry's real directory: the CLI reads <install dir>/labgate.yaml
HOME_DIR=/var/lib/labgate                    # the service user's ~ (SECRETS_FILE and STATE_DIR default under it)
BIN_DIR=/usr/local/bin
KEYS_DEST=/etc/ssh/authorized_keys/$USER_NAME
SSHD_DROPIN=/etc/ssh/sshd_config.d/50-labgate.conf
# How two of the drop-in's lines start: the one saying install.sh wrote it, and the one only --shared-host writes.
# was_shared looks for both. Every release since 0.1.0 has written them so: after a change here, look for the old too.
SSHD_MANAGED="# Managed by labgate install.sh:"
SSHD_SHARED="# --shared-host:"
JOURNAL_DROPIN=/etc/systemd/journald.conf.d/50-labgate.conf
UNIT_DIR=/etc/systemd/system
WRAPPER=$BIN_DIR/labgate-ssh   # TODO(contract): the wrapper's installed path (the design names it, not where it lives)
ROLE_RE='^[a-z][a-z0-9-]{0,31}$'
MIN_RSA_BITS=3072   # the least that's 128 bits strong (NIST SP 800-57 part 1); no key type taken here is weaker

DRY_RUN=0 KEYS="" CONFIG="" WEBHOOK="" ROUTINE_WEBHOOK="" SKIP_CODE=0 KEYS_ONLY=0 CHECK_KEYS=0 SHARED_HOST=0
DEDICATED_HOST=0 ANY_SOURCE=0 OLD_KEYS=0 AUTO_UPDATES=1

usage() {
  cat <<EOF
Usage: $0 [options]
  --keys FILE         authorized_keys for the gateway user (each key: restrict, command="$WRAPPER <role>", from=)
  --config FILE       install FILE as $INSTALL_DIR/labgate.yaml (otherwise an existing one is kept, or the example)
  --slack-webhook FILE  install FILE (one https://hooks.slack.com/... line) as $INSTALL_DIR/slack-webhook
  --slack-routine-webhook FILE  the same for the routine channel, as $INSTALL_DIR/slack-webhook-routine
  --dry-run           print what would change; change nothing (no root needed)
  --keys-only         only check and install --keys (to replace a key, say)
  --check-keys        only check --keys and exit; changes nothing, runs anywhere (create-lxc.sh uses it first)
  --allow-any-source  accept keys without from=, or with a wide network (wider than a /8 or /16; 0.0.0.0/0, ::/0)
                      (for trying it out in Docker)
  --allow-old-keys    warn about a DSA key, or an RSA key under $MIN_RSA_BITS bits, instead of refusing it (one that's already
                      installed here is only warned about anyway)
  --shared-host       don't restrict sshd to the gateway user, and leave other users' sshd limits alone (a machine
                      you also log in to; not recommended). Later runs keep this
  --dedicated-host    undo an earlier --shared-host: only the gateway user may log in over SSH (what a first install
                      does anyway)
  --no-auto-updates   don't install unattended-upgrades (you rebuild or patch the machine yourself)
  --skip-code         don't install the gateway code (testing the scaffold only)
  -h, --help          this help
EOF
}

die() { echo "$PROG: $*" >&2; exit 1; }
say() { echo "$PROG: $*"; }

parse_args() {
  while [[ $# -gt 0 ]]; do
    case $1 in
      --keys) KEYS=${2:?--keys needs a file}; shift 2 ;;
      --config) CONFIG=${2:?--config needs a file}; shift 2 ;;
      --slack-webhook) WEBHOOK=${2:?--slack-webhook needs a file}; shift 2 ;;
      --slack-routine-webhook) ROUTINE_WEBHOOK=${2:?--slack-routine-webhook needs a file}; shift 2 ;;
      --dry-run) DRY_RUN=1; shift ;;
      --keys-only) KEYS_ONLY=1; shift ;;
      --check-keys) CHECK_KEYS=1; shift ;;
      --allow-any-source) ANY_SOURCE=1; shift ;;
      --allow-old-keys) OLD_KEYS=1; shift ;;
      --shared-host) SHARED_HOST=1; shift ;;
      --dedicated-host) DEDICATED_HOST=1; shift ;;
      --no-auto-updates) AUTO_UPDATES=0; shift ;;
      --skip-code) SKIP_CODE=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "unknown option: $1" ;;
    esac
  done
  if (( SHARED_HOST && DEDICATED_HOST )); then
    usage >&2; die "--shared-host and --dedicated-host are opposites: give one of them, or neither"
  fi
}

# run CMD...: run it, or under --dry-run print it.
run() {
  if (( DRY_RUN )); then printf '+'; printf ' %q' "$@"; printf '\n'; else "$@"; fi
}

# root_only_dir DIR: true if DIR is a directory (not a link) that only root can write: root's, and not group- or
# other-writable. Linux only (stat -c, find -perm /): put checks it before every real write.
root_only_dir() {
  [[ -d $1 && ! -L $1 && $(stat -c %u "$1" 2>/dev/null) == 0 && -z $(find "$1" -maxdepth 0 -perm /022 2>/dev/null) ]]
}

# put MODE OWNER:GROUP DEST < content: write DEST only if its content, mode or owner differ. Returns 0 if it
# changed (or would), 1 if it was already right. Only for root's own files: DEST's directory must be one only root
# can write (never the service user's home: what's there the service user makes itself, own_paths), checked first.
# Only root can have put anything there, so a DEST.labgate-new already there is what an interrupted run of ours
# left: it's removed (rm -f unlinks a link, never follows it), said so, and the write goes on. Never written
# through either way (install -T: a file, never into a directory).
# Every caller has put in an || or an if, where set -e is off inside it, so each step that can fail (a full disk, an
# immutable file) stops the run itself, its temporary files removed: DEST then still is what it was.
put() {
  local mode=$1 owner=$2 dest=$3 tmp dir
  dir=$(dirname "$dest")
  tmp=$(mktemp) || die "can't make a temporary file (above): $dest not written"
  cat > "$tmp" || { rm -f "$tmp"; die "can't write a temporary file (above): $dest not written"; }
  if [[ -f $dest && ! -L $dest ]] && cmp -s "$tmp" "$dest" &&
     [[ $(stat -c '%a %U:%G' "$dest" 2>/dev/null) == "${mode#0} $owner" ]]; then
    rm -f "$tmp"; return 1
  fi
  if (( DRY_RUN )); then
    say "would write $dest ($mode $owner)"; rm -f "$tmp"; return 0
  fi
  root_only_dir "$dir" || { rm -f "$tmp"; die "$dir isn't a directory only root can write: refusing to write $dest there"; }
  if [[ -e $dest.labgate-new || -L $dest.labgate-new ]]; then
    rm -f "$dest.labgate-new" || { rm -f "$tmp"; die "can't remove a stale $dest.labgate-new: refusing to write $dest"; }
    say "removed a stale $dest.labgate-new (an interrupted run's)"
  fi
  install -T -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$tmp" "$dest.labgate-new" ||
    { rm -f "$tmp" "$dest.labgate-new"; die "can't write $dest.labgate-new (above): $dest not written"; }
  mv -fT "$dest.labgate-new" "$dest" ||
    { rm -f "$tmp" "$dest.labgate-new"; die "can't put the new $dest in place (above): $dest not written"; }
  rm -f "$tmp"
  say "wrote $dest"
}

check_os() {
  [[ -r $OS_RELEASE ]] || die "no $OS_RELEASE: not a supported system (Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS only)"
  local id version
  # Read, not sourced: only two fields, unquoted or quoted
  id=$(sed -n 's/^ID=//p' "$OS_RELEASE" | tr -d '"' | head -1)
  version=$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE" | tr -d '"' | head -1)
  # Only what CI installs it on. The guided installer looks for these words in a release it's to put on Ubuntu
  case "$id $version" in
    'debian 12' | 'debian 13') id=Debian ;;
    'ubuntu 24.04' | 'ubuntu 26.04') id=Ubuntu ;;
    *) die "this is '${id:-unknown} ${version:-}', not Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS: refusing (other systems aren't supported)" ;;
  esac
  if [[ -d /etc/pve ]] || command -v pveversion >/dev/null 2>&1; then
    die "this is a Proxmox VE host: put the gateway in its own guest (packaging/proxmox/create-lxc.sh), not on the host"
  fi
  say "$id $version"
}

check_root() {
  (( DRY_RUN )) || [[ $(id -u) == 0 ]] || die "run as root (or with --dry-run)"
}

# v6_groups ADDR: the eight 16-bit groups of the IPv6 address ADDR (:: and a dotted IPv4 tail allowed), as hex
# numbers on one line; fails if ADDR isn't one.
v6_groups() {
  local a=$1 head tail g n
  local -a hs=() ts=() out=()
  # A dotted IPv4 tail: a real IPv4 address (v4_addr: octets 0 to 255, no leading zeros), as two groups
  if [[ $a == *.* ]]; then
    local pre v4 o1 o2 o3 o4
    [[ $a =~ ^(.*:)([^:]+)$ ]] || return 1
    pre=${BASH_REMATCH[1]} v4=${BASH_REMATCH[2]}
    v4_addr "$v4" || return 1
    IFS=. read -r o1 o2 o3 o4 <<<"$v4"
    a=$pre$(printf '%x:%x' $((o1 * 256 + o2)) $((o3 * 256 + o4)))
  fi
  if [[ $a == *::* ]]; then
    head=${a%%::*} tail=${a#*::}
    [[ $tail != *::* ]] || return 1
  else
    head=$a tail=""
  fi
  IFS=: read -ra hs <<<"$head"
  IFS=: read -ra ts <<<"$tail"
  for g in ${hs[@]+"${hs[@]}"} ${ts[@]+"${ts[@]}"}; do [[ $g =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1; done
  [[ $head != *: && $tail != *: ]] || return 1
  n=$(( ${#hs[@]} + ${#ts[@]} ))
  if [[ $a == *::* ]]; then (( n <= 7 )) || return 1; else (( n == 8 )) || return 1; fi
  out=(${hs[@]+"${hs[@]}"})
  while (( ${#out[@]} + ${#ts[@]} < 8 )); do out+=(0); done
  out+=(${ts[@]+"${ts[@]}"})
  echo "${out[*]}"
}

# IPv6 prefixes that hold an IPv4 address (in hex groups, without colons), each with the shortest prefix length a
# from= network that overlaps it may have: the IPv4 rule (a /8 at least) applied to the address inside. 6to4 (the
# address at bit 16), Teredo (the client's at bit 96), NAT64's well-known prefix (bit 96) and its local-use one (bit
# 48), IPv4-mapped and IPv4-compatible (bit 96). So 6to4's whole /16, or a /16 that holds Teredo's /32, is refused.
V6_EMBEDS=("24 16 2002" "104 32 2001 0" "104 96 64 ff9b 0 0 0 0" "56 48 64 ff9b 1" "104 96 0 0 0 0 0 ffff"
           "104 96 0 0 0 0 0 0")

# v6_overlap "GROUPS" LEN "GROUPS" LEN: true if the two IPv6 networks overlap (share their first min(LEN) bits)
v6_overlap() {
  local -a a=() b=()
  read -ra a <<<"$1"; read -ra b <<<"$3"
  local m=$(( $2 < $4 ? $2 : $4 )) i bits mask
  for (( i = 0; i < 8; i++ )); do
    bits=$(( m - 16 * i ))
    (( bits > 0 )) || break
    mask=65535
    if (( bits < 16 )); then mask=$(( (65535 << (16 - bits)) & 65535 )); fi
    (( (16#${a[i]:-0} & mask) == (16#${b[i]:-0} & mask) )) || return 1
  done
}

# v4_addr ADDR: true if ADDR is a dotted IPv4 address: four octets, each 0 to 255, none with a leading zero
v4_addr() {
  [[ $1 =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
  (( BASH_REMATCH[1] <= 255 && BASH_REMATCH[2] <= 255 && BASH_REMATCH[3] <= 255 && BASH_REMATCH[4] <= 255 ))
}

# from_limits LIST: whether the from= list LIST limits the source address, by addresses only. Every entry, negated
# or not, must be an address (192.0.2.10, 2001:db8::10) or a network (192.0.2.0/24, 2001:db8::/48): no host names
# and no patterns (* or ?), which sshd would also match against the client's reverse DNS name when UseDNS is on,
# a setting labgate leaves alone (it reaches every user of a shared host). With addresses only, that name can't
# widen a key whatever UseDNS says (sshd ignores a reverse name that looks like an address). Then:
#   0  every entry that isn't negated (!x only takes addresses away) is narrow enough, and there's one at least:
#      a network at least a /8 (IPv4) or a /16 (IPv6), and one that overlaps an IPv6 prefix holding IPv4 addresses
#      keeping the IPv4 rule for the address inside (V6_EMBEDS);
#   1  a network that isn't (--allow-any-source lets it through);
#   2  no entry that isn't negated (the key would never get in);
#   3  a dotted octet with a leading zero (sshd reads 010 in a network as octal 8);
#   4  an entry that isn't an address or a network: a host name, a pattern, anything else.
# 2 to 4 are refused even with --allow-any-source. sshd lets a key in when its address matches one plain entry and
# no negated one, so one wide entry widens the whole key. This catches mistakes (a forgotten mask, a copied
# wildcard); it doesn't make from= narrow: any /8 passes, and so do many entries that cover a lot.
from_limits() {
  local list=$1 entry e addr len pos=0 wide=0 groups spec
  local -a entries=() sp=()
  IFS=, read -ra entries <<<"$list"
  for entry in ${entries[@]+"${entries[@]}"}; do
    [[ -n $entry ]] || continue
    e=${entry#!} addr=${entry#!} len=""
    if [[ $e =~ ^[0-9.]+(/[0-9]+)?$ && $e =~ (^|\.)0[0-9] ]]; then return 3; fi
    if [[ $e == */* ]]; then
      addr=${e%/*} len=${e##*/}
      [[ $len =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 4
    fi
    if v4_addr "$addr"; then
      [[ -z $len ]] || (( len <= 32 )) || return 4
      [[ $entry != '!'* ]] || continue
      pos=1
      if [[ -n $len ]] && (( len < 8 )); then wide=1; fi
    elif [[ $addr == *:* ]] && groups=$(v6_groups "$addr"); then
      [[ -z $len ]] || (( len <= 128 )) || return 4
      [[ $entry != '!'* ]] || continue
      pos=1
      [[ -n $len ]] || continue
      if (( len < 16 )); then wide=1; fi
      for spec in "${V6_EMBEDS[@]}"; do
        read -ra sp <<<"$spec"
        if v6_overlap "$groups" "$len" "${sp[*]:2}" "${sp[1]}" && (( len < sp[0] )); then wide=1; fi
      done
    else
      return 4
    fi
  done
  (( pos )) || return 2
  (( ! wide )) || return 1
}

# The options a key line may have: an allowlist, so anything else (cert-authority, no-touch-required, permitopen=,
# environment=, principals=...) is refused. Flags take no value; the others need one. pty is the admin role's only.
KEY_FLAGS=",restrict,pty,verify-required,"
KEY_VALUED=",command,from,expiry-time,"
# One option: a name, then ="value" or nothing, then a comma (another option follows) or blanks (the key follows;
# the end of the line is refused after, as no key)
KEY_OPT_RE='^([A-Za-z0-9-]+)(="([^"]*)")?(,|[[:blank:]]+|$)'
KEY_TYPE_RE='^(ssh-|ecdsa-|sk-)[A-Za-z0-9@.-]+[[:blank:]]+[A-Za-z0-9+/]+=*([[:blank:]]|$)'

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

# weak_key TYPE BASE64: true if a new key of that kind is refused, with the reason in WEAK. Only DSA and RSA are looked
# at: a type this script doesn't know passes, so a newer OpenSSH's keys need no newer labgate (warn_key_types says when
# this machine's OpenSSH doesn't know one).
weak_key() {
  case $1 in
    ssh-dss) WEAK="a DSA key (ssh-dss): OpenSSH stopped accepting them years ago, so it can't log in" ;;
    ssh-rsa)
      if ! rsa_bits "$2"; then
        WEAK="an RSA key that can't be read (copied in part?)"
      elif (( BITS < MIN_RSA_BITS )); then
        WEAK="an RSA key of $BITS bits, which is too short: RSA keys need at least $MIN_RSA_BITS"
      else
        return 1
      fi ;;
    *) return 1 ;;
  esac
}

# installed_key TYPE BASE64 COMMAND: true if a line in use in the installed keys file has that key already, for the same
# command= (so the same role)
installed_key() {
  local now
  now=$(grep -v '^[[:space:]]*#' "$KEYS_DEST" 2>/dev/null | grep -iF -- "command=\"$3\"" | tr -s '[:space:]' ' ') || return 1
  [[ "$now " == *" $1 $2 "* ]]
}

# Every key line: restrict, command="<wrapper> <role>" and from= (unless --allow-any-source); only the options above,
# each once (sshd reads option names in any case, Port-Forwarding is port-forwarding, so they're compared in lower
# case), and no backslash in a value (sshd reads \" in a value as a quote, so it wouldn't use the value checked
# here). Comments and blank lines pass.
check_keys() {
  local file=$1 n=0 line rest raw name val has_val sep seen role keys=0 cmd from has_from frc type b64
  KEY_TYPES=()
  [[ -r $file ]] || die "can't read keys file $file"
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    [[ -z ${line//[[:space:]]/} || $line =~ ^[[:space:]]*# ]] && continue
    [[ ! $line =~ ^(ssh-|ecdsa-|sk-) ]] || die "$file:$n: needs options (restrict,command=...,from=...) before the key"
    rest=$line seen=, cmd="" from="" has_from=0
    while :; do
      [[ $rest =~ $KEY_OPT_RE ]] ||
        die "$file:$n: can't read its options: each is a name or name=\"value\", separated by commas, then a space and the key"
      raw=${BASH_REMATCH[1]} has_val=${BASH_REMATCH[2]} val=${BASH_REMATCH[3]} sep=${BASH_REMATCH[4]}
      rest=${rest:${#BASH_REMATCH[0]}}
      name=$(tr '[:upper:]' '[:lower:]' <<<"$raw")
      [[ $val != *\\* ]] ||
        die "$file:$n: option '$raw' has a backslash: refusing (sshd would read \\\" in it as a quote, not the value checked here)"
      [[ $seen != *,"$name",* ]] || die "$file:$n: option '$raw' appears twice: refusing (give each option once)"
      seen=$seen$name,
      if [[ $KEY_FLAGS == *,"$name",* ]]; then
        [[ -z $has_val ]] || die "$file:$n: option '$raw' takes no value"
      elif [[ $KEY_VALUED == *,"$name",* ]]; then
        [[ -n $has_val ]] || die "$file:$n: option '$raw' needs a quoted value ($name=\"...\")"
      else
        die "$file:$n: option '$raw' isn't allowed: only restrict, command=, from=, pty (admin), expiry-time= and verify-required"
      fi
      case $name in
        command) cmd=$val ;;
        from) from=$val has_from=1 ;;
        expiry-time) [[ $val =~ ^[0-9]{8}([0-9]{4}([0-9]{2})?)?Z?$ ]] ||
                       die "$file:$n: expiry-time=\"$val\" isn't YYYYMMDD[HHMM[SS]][Z]" ;;
      esac
      [[ $sep == , ]] || break
    done
    [[ $rest =~ $KEY_TYPE_RE ]] || die "$file:$n: no public key (a type, then base64) after the options"
    read -r type b64 _ <<<"$rest"
    if weak_key "$type" "$b64"; then
      # Never a lock-out: a key that's in use here for this role stays, and so does the upgrade that brought this check
      (( OLD_KEYS )) || installed_key "$type" "$b64" "$cmd" ||
        die "$file:$n: $WEAK. Make a new key (ssh-keygen -t ecdsa -b 384) and put its .pub line here, or, only to keep a key that's in use for now, pass --allow-old-keys"
      say "warning: $file:$n: $WEAK. Kept for now: make a new key (ssh-keygen -t ecdsa -b 384), then replace this one"
    fi
    KEY_TYPES+=("$type")
    # restrict first: sshd applies the options in order, and restrict turns off what came before it (a pty)
    [[ $seen == *,restrict,* ]] || die "$file:$n: key without 'restrict'"
    [[ $seen == ,restrict,* ]] ||
      die "$file:$n: key without 'restrict' first: sshd applies options in order, and restrict undoes any before it"
    [[ $cmd == "$WRAPPER "* ]] || die "$file:$n: key without command=\"$WRAPPER <role>\""
    role=${cmd#"$WRAPPER "}
    [[ $role =~ $ROLE_RE ]] || die "$file:$n: role '$role' isn't a plain name"
    if [[ $seen == *,pty,* && $role != admin ]]; then
      die "$file:$n: only the admin role gets a pty (setkey and delkey need a terminal)"
    fi
    frc=1
    if (( has_from )); then frc=0; from_limits "$from" || frc=$?; fi
    case $frc in
      2) die "$file:$n: from=\"$from\" has no entry that isn't negated: sshd would never let this key in" ;;
      3) die "$file:$n: from=\"$from\" has an octet with a leading zero: sshd reads 010 in a network as octal 8" ;;
      4) die "$file:$n: from=\"$from\" has an entry that isn't an address or a network: give addresses (192.0.2.10) and networks (192.0.2.0/24, 2001:db8::/48) only, no host names or patterns (* or ?), which sshd can match against the client's reverse DNS name" ;;
      1) (( ANY_SOURCE )) || die "$file:$n: key without from=\"<addresses>\", or whose from= has a network wider than a /8 (IPv4) or /16 (IPv6), or one over an IPv6 prefix that holds IPv4 addresses (6to4, Teredo, NAT64) wider than a /8 of them: give the caller's own address (or, only to try labgate out, pass --allow-any-source)"
         say "warning: $file:$n: key without a from= that limits it (any source address, or a wide one)" ;;
    esac
    keys=$((keys + 1))
  done < "$file"
  (( keys > 0 )) || die "$file has no keys"
  say "$file: $keys key(s) checked"
}

install_keys() {
  [[ -n $KEYS ]] || { [[ -f $KEYS_DEST ]] || say "no --keys and no $KEYS_DEST yet: nobody can log in until you run with --keys"; return 0; }
  check_keys "$KEYS"
  run install -d -m 0755 -o root -g root "$(dirname "$KEYS_DEST")"
  put 0644 root:root "$KEYS_DEST" < "$KEYS" || say "$KEYS_DEST unchanged"
  warn_key_types
}

# warn_key_types: name each type of key in --keys that this machine's OpenSSH doesn't know (one of the post-quantum
# types, say, on a system from before it). Only a warning: the file can hold other keys, and an update may bring the type.
warn_key_types() {
  local known type said=" "
  known=$(ssh -Q key 2>/dev/null) && [[ -n $known ]] || return 0   # no OpenSSH yet (a dry run): nothing to say
  for type in "${KEY_TYPES[@]}"; do
    [[ $type != ssh-dss && $said != *" $type "* ]] || continue   # DSA: weak_key has said it
    said+="$type "
    grep -qxF -- "$type" <<<"$known" ||
      say "warning: this machine's OpenSSH doesn't know $type keys, so one can't log in yet: use an ecdsa -b 384 key until it does (docs/admin-keys.md)"
  done
}

install_packages() {
  local pkgs=(python3 python3-yaml openssh-server jq ca-certificates tzdata)
  (( AUTO_UPDATES )) && pkgs+=(unattended-upgrades)
  local missing=() p
  for p in "${pkgs[@]}"; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || missing+=("$p")
  done
  if (( ${#missing[@]} == 0 )); then say "packages present"; return 0; fi
  run env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 update -q
  run env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -q --no-install-recommends "${missing[@]}"
}

install_user() {
  if id -u "$USER_NAME" >/dev/null 2>&1; then
    say "user $USER_NAME exists"
  else
    # A shell is needed: sshd runs each key's forced command through it. No password, so no password login.
    run useradd --system --user-group --home-dir "$HOME_DIR" --no-create-home --shell /bin/sh \
      --comment "labgate gateway" "$USER_NAME"
  fi
  run passwd -q -l "$USER_NAME"
  # The one thing root makes for the service user: its home, in /var/lib, which is root's (check_paths refused a
  # link there). Everything below it the service user makes itself (own_paths).
  run install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$HOME_DIR"
}

install_code() {
  run install -d -m 0755 -o root -g root "$INSTALL_DIR" "$INSTALL_DIR/lib" "$INSTALL_DIR/lib/plugins"
  if (( SKIP_CODE )); then say "--skip-code: gateway code not installed"; return 0; fi
  # TODO(contract): the release tree's layout: labgate-api, labgate-ssh and lib/labgate/ at its top
  local f
  for f in labgate-api labgate-ssh lib/labgate/__init__.py lib/labgate/cli.py; do
    [[ -f $SRC/$f ]] || die "$SRC/$f missing: run this from an unpacked release (or --skip-code to test the scaffold)"
  done
  # lib/labgate/ is swapped whole, so a call never imports half old and half new modules; lib/plugins/ is the
  # site's and is never touched. No __pycache__ (the entry sets dont_write_bytecode; none is copied).
  local lib=$INSTALL_DIR/lib/labgate new=$INSTALL_DIR/lib/labgate.labgate-new old=$INSTALL_DIR/lib/labgate.labgate-old
  run rm -rf "$new" "$old"
  run cp -R "$SRC/lib/labgate" "$new"
  run find "$new" -name __pycache__ -prune -exec rm -rf {} +
  run chown -R root:root "$new"
  run chmod -R u=rwX,go=rX "$new"
  if [[ ! -e $lib ]]; then
    run mv "$new" "$lib"
  elif (( ! DRY_RUN )) && mv --exchange "$new" "$lib" 2>/dev/null; then   # where mv has it (coreutils 9.5+): atomic
    rm -rf "$new"
  else
    run mv "$lib" "$old"
    run mv "$new" "$lib"
    run rm -rf "$old"
  fi
  # The entry follows the lib (it has no logic)
  for f in labgate-api labgate-ssh; do
    put 0755 root:root "$INSTALL_DIR/$f" < "$SRC/$f" || true
    run ln -sfn "$INSTALL_DIR/$f" "$BIN_DIR/$f"
  done
  if [[ -f $SRC/VERSION ]]; then put 0644 root:root "$INSTALL_DIR/VERSION" < "$SRC/VERSION" || true; fi
  say "code installed to $INSTALL_DIR ($(cat "$SRC/VERSION" 2>/dev/null || echo 'no VERSION'))"
}

# conf_paths FILE: check FILE with the release's own labgate.yaml loader (the CLI's: strict, BaseLoader, every key
# and value checked; a plugins: section is left for the plugins, which check it at each call) and print its
# gateway.secrets_file and gateway.state_dir, one per line, ~/ as the service user's home. Without the release's code
# or python3-yaml (a dry run on a bare machine), it can't read them, and refuses rather than guess.
conf_paths() {
  local file=$1
  [[ -f $SRC/lib/labgate/config.py ]] ||
    die "can't check $file's gateway.secrets_file and gateway.state_dir: no $SRC/lib/labgate/config.py (run this from an unpacked release): nothing changed"
  python3 -c 'import yaml' 2>/dev/null ||
    die "can't check $file's gateway.secrets_file and gateway.state_dir without python3-yaml (apt-get install python3-yaml, or run without --dry-run, which installs it first): nothing changed"
  HOME=$HOME_DIR python3 -I - "$SRC/lib" "$file" <<'PY' || die "$file can't be used (above): nothing installed from it"
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
from labgate import config
path = sys.argv[2]
try:
    with open(path, encoding="utf-8") as f:
        text = f.read(config.MAX_BYTES + 1)
    if len(text.encode()) > config.MAX_BYTES:
        raise config.ConfigError(f"{path}: over {config.MAX_BYTES // 1024} KiB")
    cfg = config.parse(text, path, later=True)
except (OSError, UnicodeDecodeError) as e:
    sys.exit(f"labgate-install: {path}: can't be read ({type(e).__name__})")
except config.ConfigError as e:
    sys.exit(f"labgate-install: {e}")
print(cfg.secrets_file)
print(cfg.state_dir)
PY
}

# install_webhook SRC DEST: one https://hooks.slack.com/services/... line, root's and readable by the service; never
# printed. setkey can't set it (the CLI refuses Slack credentials in secrets.env).
install_webhook() {
  local src=$1 dest=$2
  if [[ ! -r $src || $(grep -c '' "$src") != 1 ]] ||
     ! grep -qxE 'https://hooks\.slack\.com/services/[A-Za-z0-9/]+' "$src"; then
    die "$src must hold one https://hooks.slack.com/services/... line"
  fi
  put 0640 "root:$USER_NAME" "$dest" < "$src" || say "$dest unchanged"
}

# code_version FILE: the X.Y.Z in a lib/labgate/__init__.py, or nothing.
code_version() { sed -n 's/^__version__ = "\([0-9]*\.[0-9]*\.[0-9]*\)".*/\1/p' "$1"; }

# say_lines < text: each line of it, said.
say_lines() { local line; while IFS= read -r line; do say "$line"; done; }

# upgrade_config: replacing another version and keeping its labgate.yaml, take that file through each later version's
# step with tools/upgrade-config.py (docs/upgrading.md): lines that would start to matter are commented out, so the
# gateway goes on allowing what it allowed, and other changes are only told. It only prepares a copy, which becomes this
# run's CONFIG, so check_paths checks it; save_upgraded puts it in place. A file it can't prepare stops the run here,
# before anything of the gateway's changes. With --config, the file given is installed as it is, and only warned about.
# The same version again: nothing to do, nothing said.
UPGRADED="" OLD_KEPT=""
upgrade_config() {
  local conf=$INSTALL_DIR/labgate.yaml was=$INSTALL_DIR/lib/labgate/__init__.py old new said
  [[ $SKIP_CODE == 0 && -f $conf && -f $was ]] || return 0
  old=$(code_version "$was") new=$(code_version "$SRC/lib/labgate/__init__.py")
  if [[ -z $old ]]; then   # not a release's version: no step runs, so an old line could take effect; at least say so
    say "warning: can't tell which version this replaces, so ${CONFIG:-$conf} isn't checked for lines that changed (docs/upgrading.md)"
    return 0
  fi
  [[ -n $new && $old != "$new" ]] || return 0
  python3 -c 'import yaml' 2>/dev/null || return 0   # a dry run on a bare machine: conf_paths says so and stops
  if [[ -n $CONFIG ]]; then
    # a file it can't use is conf_paths's to refuse, with the reason
    if said=$(HOME=$HOME_DIR python3 -I "$SRC/tools/upgrade-config.py" --from "$old" --given "$CONFIG" 2>&1) &&
       [[ -n $said ]]; then
      say_lines <<<"$said"
    fi
    return 0
  fi
  UPGRADED=$(mktemp)
  trap 'rm -f "$UPGRADED"' EXIT
  HOME=$HOME_DIR python3 -I "$SRC/tools/upgrade-config.py" --from "$old" "$conf" 2>&1 > "$UPGRADED" | say_lines ||
    die "$conf needs a change by hand before this upgrade (above): nothing changed"
  if cmp -s "$conf" "$UPGRADED"; then rm -f "$UPGRADED"; UPGRADED=""; return 0; fi
  CONFIG=$UPGRADED OLD_KEPT=$conf.before-$new
}

# save_upgraded: the old labgate.yaml kept beside it, named for the version that changed it, then upgrade_config's in its
# place. Before the new code goes in: the old version reads it too, and a run that stops after this leaves nothing half
# done.
save_upgraded() {
  local conf=$INSTALL_DIR/labgate.yaml
  [[ -n $UPGRADED ]] || return 0
  put 0644 root:root "$OLD_KEPT" < "$conf" || true
  (( DRY_RUN )) || cmp -s "$conf" "$OLD_KEPT" || die "can't keep a copy of $conf: nothing changed"
  put 0644 root:root "$conf" < "$UPGRADED" || true
  if (( DRY_RUN )); then say "$conf: would comment out the lines above (docs/upgrading.md)"; return 0; fi
  cmp -s "$UPGRADED" "$conf" || die "can't change $conf (your old file is $OLD_KEPT): the new version isn't installed"
  say "$conf: the lines above would start to matter in this version, so they're commented out; your old file is $OLD_KEPT (docs/upgrading.md)"
}

# The labgate.yaml this run installs or keeps: --config, else the one in place, else the example.
config_source() {
  if [[ -n $CONFIG ]]; then
    [[ -r $CONFIG ]] || die "can't read config $CONFIG"
    echo "$CONFIG"
  elif [[ -e $INSTALL_DIR/labgate.yaml ]]; then
    echo "$INSTALL_DIR/labgate.yaml"
  else
    echo "$SRC/packaging/config/labgate.yaml.example"
  fi
}

# check_own_path KEY PATH file|dir: refuse PATH (labgate.yaml's KEY) unless it's one the service user may own:
# strictly below its home ($HOME_DIR/..., which the runtime loader requires too, and the only place the timer unit
# may write: ReadWritePaths), with no empty, . or .. component, no symlink from the home down to it, only
# directories on the way, and the secrets file, if it's there, a plain file with one link. This is the early,
# readable refusal, before anything changes. It isn't what keeps root inside the home: the service user could swap
# a directory for a link after it ran. That's own_paths, which makes everything below the home as the service user
# and fixes what's already there only through descriptors opened without following links.
check_own_path() {
  local key=$1 path=$2 kind=$3 rel cur=$HOME_DIR c i
  local -a parts
  [[ $path == "$HOME_DIR"/?* ]] ||
    die "$key: $path isn't under the gateway user's home ($HOME_DIR/...): refusing, nothing changed"
  rel=${path#"$HOME_DIR"/}
  [[ $rel != */ && /$rel/ != */./* && /$rel/ != */../* && /$rel/ != *//* ]] ||
    die "$key: $path has an empty, . or .. component: refusing, nothing changed"
  [[ ! -L $HOME_DIR ]] || die "$HOME_DIR is a symlink: refusing, nothing changed"
  IFS=/ read -ra parts <<<"$rel"
  for i in "${!parts[@]}"; do
    c=${parts[i]} cur=$cur/$c
    [[ ! -L $cur ]] || die "$key: $cur is a symlink: refusing, nothing changed (remove it, or use another path)"
    [[ ! -e $cur ]] && continue
    if (( i < ${#parts[@]} - 1 )) || [[ $kind == dir ]]; then
      [[ -d $cur ]] || die "$key: $cur isn't a directory: refusing, nothing changed"
    else
      [[ -f $cur && -n $(find "$cur" -maxdepth 0 -type f -links 1) ]] ||
        die "$key: $cur isn't a plain file (a directory, a device, or a hard link): refusing, nothing changed"
    fi
  done
}

# check_paths: labgate.yaml's gateway.secrets_file and gateway.state_dir (into SECRETS_PATH and STATE_PATH), checked
# before anything is created or chowned (main runs it before the user and its home, and install_config again right
# before it touches them). The secrets file mustn't be in the state dir: the state dir holds files whose names the
# gateway picks (seq, secrets.lock, certs.json, the Slack spool...), one of which would then be the secrets file,
# and state is what's safe to clear or copy, secrets aren't. The fixed directories own_paths always makes
# (~/.config, ~/.local, ~/.local/state) are checked the same way, and the secrets file can't be one of them or
# above one (a directory, made before the file).
FIXED_DIRS=(.config .local .local/state)
SECRETS_PATH="" STATE_PATH=""
check_paths() {
  local src paths d
  src=$(config_source) || exit 1      # each said why (die, in its subshell)
  paths=$(conf_paths "$src") || exit 1
  SECRETS_PATH=$(sed -n 1p <<<"$paths")
  STATE_PATH=$(sed -n 2p <<<"$paths")
  check_own_path gateway.secrets_file "$SECRETS_PATH" file
  check_own_path gateway.state_dir "$STATE_PATH" dir
  if [[ $SECRETS_PATH == "$STATE_PATH" || $SECRETS_PATH == "$STATE_PATH"/* || $STATE_PATH == "$SECRETS_PATH"/* ]]; then
    die "gateway.secrets_file ($SECRETS_PATH) is in gateway.state_dir ($STATE_PATH): keep them apart, nothing changed"
  fi
  for d in "${FIXED_DIRS[@]}"; do
    if [[ $HOME_DIR/$d == "$SECRETS_PATH" || $HOME_DIR/$d == "$SECRETS_PATH"/* ]]; then
      die "gateway.secrets_file ($SECRETS_PATH) is $HOME_DIR/$d, or above it: that's a directory install.sh makes; name a file, nothing changed"
    fi
  done
  for d in "${FIXED_DIRS[@]}"; do check_own_path "$HOME_DIR/$d" "$HOME_DIR/$d" dir; done
}

# fix_own [dir|file:PATH]...: as root, make each PATH that's already there the service user's (mode 0700 for a
# directory, 0600 for the secrets file), walking from the home down one component at a time through descriptors
# opened with O_NOFOLLOW, each checked to be what it was a moment before (a directory on the way, a plain file
# with one link at the end), and changing it only through that descriptor (fchown, fchmod). A link anywhere is
# refused, so a link the service user planted can't point root at anything outside its home; a PATH not there yet
# is left for the service user to make. Only what's wrong is changed, and said so.
fix_own() {
  python3 -I - "$HOME_DIR" "$USER_NAME" "$@" <<'PY'
import os, pwd, stat, sys

home, user, specs = sys.argv[1], sys.argv[2], sys.argv[3:]
pw = pwd.getpwnam(user)
uid, gid = pw.pw_uid, pw.pw_gid
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC


def fail(msg):
    sys.exit(f"labgate-install: {msg}: refusing, nothing outside {home} changed")


for spec in specs:
    kind, path = spec.split(":", 1)
    if not path.startswith(home + "/"):
        fail(f"{path} isn't under {home}")
    parts = path[len(home) + 1:].split("/")
    fd = os.open(home, DIR)
    cur = home
    try:
        for i, name in enumerate(parts):
            if name in ("", ".", ".."):
                fail(f"{path} has an empty, . or .. component")
            cur += "/" + name
            is_dir = i < len(parts) - 1 or kind == "dir"
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                break  # not there yet: the service user makes it
            if stat.S_ISLNK(st.st_mode):
                fail(f"{cur} is a symlink")
            if is_dir and not stat.S_ISDIR(st.st_mode):
                fail(f"{cur} isn't a directory")
            if not is_dir and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
                fail(f"{cur} isn't a plain file with one link")
            try:
                nfd = os.open(name, DIR if is_dir else FILE, dir_fd=fd)
            except OSError as e:
                fail(f"{cur}: {e.strerror}")
            os.close(fd)
            fd = nfd
            now = os.fstat(fd)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) or (not is_dir and now.st_nlink != 1):
                fail(f"{cur} changed while it was checked")
        else:
            mode = 0o700 if kind == "dir" else 0o600
            changed = []
            if (now.st_uid, now.st_gid) != (uid, gid):
                os.fchown(fd, uid, gid)
                changed.append("owner")
            if stat.S_IMODE(now.st_mode) != mode:
                os.fchmod(fd, mode)
                changed.append("mode")
            if changed:
                print(f"labgate-install: {cur}: set its {' and '.join(changed)} ({mode:o} {user}:{user})")
    finally:
        os.close(fd)
PY
}

# as_user CMD...: run CMD as the service user, from / (the release tree may be somewhere it can't read).
# It runs in a session of its own (setsid), so it has no controlling terminal: runuser alone would leave it in
# root's session, holding the admin's terminal, where a gateway-user process could ptrace it and push keystrokes
# into root's shell (TIOCSTI) or read them. No terminal on any descriptor either (stdin /dev/null, its output a
# pipe), an environment of PATH alone (nothing of root's), and of what it prints only printable ASCII, tab and
# newline kept (every other byte dropped: 7-bit controls, DEL, and every byte from 128 up, so no C1 control such as
# UTF-8's C2 9B either), so its output can't drive the admin's terminal. pipefail (set above) carries its exit
# status. A gateway-user process
# that ptraces or stops the command could stall it, or keep the pipe open after it: both sides give up after 15
# minutes (timeout, root's, kills its side 10 s after asking; status 124 or 137, and the caller refuses), rather
# than hang an upgrade for good. The reader's timeout runs --foreground: tr writes to the admin's terminal, and in
# a process group of its own (timeout's default) a terminal with `stty tostop` would stop it at its first line.
as_user() {
  (cd / && timeout -k 10 900 setsid -w runuser -u "$USER_NAME" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin "$@" \
     </dev/null 2>&1) |
    LC_ALL=C timeout --foreground -k 10 900 tr -cd '\11\12\40-\176'
}

# own_paths: the service user's secrets and state, below its home (check_paths). Root fixes the owner and mode of
# what's already there (fix_own: descriptors, never a path that could follow a link); everything missing is made
# by the service user itself, so a link it planted can only lead where it could write anyway: install -d as that
# user can't create, chmod or chown anything of root's. setkey replaces the secrets file by a rename in its
# directory, so that directory is the service user's too. The secrets file is created empty once (O_EXCL), never
# overwritten.
own_paths() {
  local secrets=$SECRETS_PATH state=$STATE_PATH d
  local -a dirs=()
  for d in "${FIXED_DIRS[@]}"; do dirs+=("$HOME_DIR/$d"); done
  # The secrets file's directory, unless that's the home itself (root made it, install_user): a secrets file
  # directly in the home is fine
  d=$(dirname "$secrets")
  [[ $d == "$HOME_DIR" ]] || dirs+=("$d")
  dirs+=("$state")
  if (( DRY_RUN )); then
    say "would make, as $USER_NAME: ${dirs[*]} (0700) and $secrets (0600), each if missing; and fix the owner and mode of those already there"
    return 0
  fi
  local -a specs=()
  for d in "${dirs[@]}"; do specs+=("dir:$d"); done
  fix_own "${specs[@]}" "file:$secrets" || die "couldn't check what's under $HOME_DIR (above)"
  as_user install -d -m 0700 "${dirs[@]}" ||
    die "$USER_NAME couldn't make ${dirs[*]} (above): refusing, nothing outside $HOME_DIR changed"
  as_user python3 -I -c '
import os, stat, sys
path, text = sys.argv[1], sys.argv[2]
try:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
except FileExistsError:
    # Kept only if it is what fix_own left: a plain file, one link, 0600 (not a link or anything swapped in since)
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
        sys.exit(f"labgate-install: {path} is there but not a plain 0600 file with one link: refusing")
    print(f"labgate-install: {path} kept (mode 0600)")
    sys.exit(0)
os.write(fd, text.encode())
os.close(fd)
print(f"labgate-install: wrote {path}")
' "$secrets" "# labgate secrets: KEY=value, set with setkey (ssh -t); never commit or paste this file
" || die "$USER_NAME couldn't create $secrets (above): refusing, nothing outside $HOME_DIR changed"
}

install_config() {
  local conf=$INSTALL_DIR/labgate.yaml src
  src=$(config_source)
  check_paths   # again, for a readable refusal of a link planted since; own_paths is what holds if one comes later
  if [[ -n $CONFIG ]]; then
    put 0644 root:root "$conf" < "$CONFIG" || say "$conf unchanged"
  elif [[ $src != "$conf" ]]; then
    put 0644 root:root "$conf" < "$src" || true
  else
    run chown root:root "$conf"
    run chmod 0644 "$conf"
    say "$conf kept"
  fi
  if [[ -n $UPGRADED ]]; then rm -f "$UPGRADED"; UPGRADED="" CONFIG=""; fi
  if [[ -e $INSTALL_DIR/labgate.env ]]; then
    say "warning: $INSTALL_DIR/labgate.env is from an older release and isn't read: labgate.yaml replaced it"
  fi
  # The Slack webhooks: the alerts channel's, and the routine channel's (optional). labgate.yaml's notify: says
  # whether and where they're used.
  if [[ -n $WEBHOOK ]]; then
    install_webhook "$WEBHOOK" "$INSTALL_DIR/slack-webhook"
  elif [[ ! -e $INSTALL_DIR/slack-webhook ]]; then
    say "no Slack webhook: fine with notify: none, which posts nothing (docs/slack.md to set one up)"
  fi
  if [[ -n $ROUTINE_WEBHOOK ]]; then
    install_webhook "$ROUTINE_WEBHOOK" "$INSTALL_DIR/slack-webhook-routine"
  fi
  # Secrets and state: the service user's own, under its home, made by it (own_paths)
  own_paths
}

# was_shared: true if the drop-in there is one an earlier --shared-host run wrote: it has both of that file's own
# lines, each at the start of a line (the dedicated one names --shared-host too, inside another comment). No file, or
# any other file: false, so the dedicated settings. One that can't be read stops the run rather than lock people out
# on a guess; a dry run, which needs no root, says so instead.
was_shared() {
  local text
  [[ -f $SSHD_DROPIN ]] || return 1
  if ! text=$(cat "$SSHD_DROPIN"); then
    (( DRY_RUN )) || die "can't read $SSHD_DROPIN (above), so can't tell whether --shared-host was used: not changed"
    say "can't read $SSHD_DROPIN (above). If --shared-host was used, a real run keeps that:" \
      "do the dry run as root to see"
    return 1
  fi
  text=$'\n'$text
  [[ $text == *$'\n'"$SSHD_MANAGED"* && $text == *$'\n'"$SSHD_SHARED"* ]]
}

# install_sshd: write the drop-in, then sshd -t. With neither --shared-host nor --dedicated-host, a machine installed
# with --shared-host stays that way (was_shared), and this says so.
# If sshd -t refuses, only what this run did is undone: a drop-in it
# replaced is put back, a new one removed, and one it found already right is left (what's wrong is then elsewhere, or
# an interrupted run wrote it). The copy to put back is beside the drop-in, so putting it back is a rename, which a
# full disk can't stop; sshd doesn't read it (sshd_config includes *.conf), and an interrupted run's is removed.
install_sshd() {
  local tmp limits global="" match_limit="" wrote=0 old=$SSHD_DROPIN.labgate-old shared=$SHARED_HOST
  if (( ! SHARED_HOST )) && was_shared; then
    if (( DEDICATED_HOST )); then
      say "this machine was installed with --shared-host. --dedicated-host changes that:" \
        "only $USER_NAME may log in over SSH"
    else
      shared=1
      say "this machine was installed with --shared-host: keeping that," \
        "so SSH stays as it is for its other users (--dedicated-host changes it)"
    fi
  fi
  if (( shared )); then
    # Other people log in here too: nothing global that would reach them. The gateway user's own cap is in its
    # Match block (sshd applies Match User once the client names the user, with its first authentication attempt,
    # so before any key is tried); LoginGraceTime and MaxStartups can't go in a Match block and keep sshd's
    # defaults (120 s is kinder to a person typing a passphrase and a one-time code).
    limits="$SSHD_SHARED sshd's own LoginGraceTime and MaxStartups; the gateway user's MaxAuthTries in its Match block"
    match_limit="    MaxAuthTries 3"
  else
    # Before authentication: a key's from= applies only once it matches, so cap what an unauthenticated client can
    # hold (20 s to log in, 3 keys per connection, past 5 half-open connections new ones dropped at random, all past
    # 20). Global settings, so they come before any Match; on a dedicated gateway they only ever limit strangers.
    limits="LoginGraceTime 20
MaxAuthTries 3
MaxStartups 5:50:20"
    global="# A dedicated gateway: only the gateway user logs in, by key (--shared-host leaves these out)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers $USER_NAME
"
  fi
  tmp=$(mktemp)
  # The forced command is per key (command="$WRAPPER <role>" in $KEYS_DEST, checked by install.sh), not
  # ForceCommand: sshd's ForceCommand would override the key's, and with it the role.
  {
    echo "$SSHD_MANAGED rewritten at each run."
    echo "$limits"
    printf '%s' "$global"
    echo
    echo "Match User $USER_NAME"
    [[ -n $match_limit ]] && echo "$match_limit"
    cat <<EOF
    AuthenticationMethods publickey
    AuthorizedKeysFile $KEYS_DEST
    DisableForwarding yes
    PermitTunnel no
    PermitUserRC no
# Close the Match block: sshd_config includes this file near its top, so its own settings follow.
Match all
EOF
  } > "$tmp"
  if (( ! DRY_RUN )) && root_only_dir "$(dirname "$SSHD_DROPIN")"; then   # put refuses any other directory
    rm -f "$old"
    if [[ -e $SSHD_DROPIN || -L $SSHD_DROPIN ]]; then
      cp -dp "$SSHD_DROPIN" "$old" || { rm -f "$tmp" "$old"; die "can't keep a copy of $SSHD_DROPIN (above): not changed"; }
    fi
  fi
  if put 0644 root:root "$SSHD_DROPIN" < "$tmp"; then wrote=1; else say "$SSHD_DROPIN unchanged"; fi
  rm -f "$tmp"
  (( DRY_RUN )) && return 0
  install -d -m 0755 /run/sshd
  if ! sshd -t; then
    if (( ! wrote )); then
      rm -f "$old"
      die "sshd -t refused sshd's config (above). This run didn't change $SSHD_DROPIN, so it's left as it was, and sshd isn't restarted: fix what sshd -t says, then run this again"
    elif [[ -e $old || -L $old ]]; then
      mv -fT "$old" "$SSHD_DROPIN" ||
        die "sshd -t refused sshd's config with the new $SSHD_DROPIN (above), and the previous one couldn't be put back: it's $old"
      die "sshd -t refused sshd's config with the new $SSHD_DROPIN (above): put the previous one back, sshd's config is as before"
    fi
    rm -f "$SSHD_DROPIN" ||
      die "sshd -t refused sshd's config with $SSHD_DROPIN (above), and it couldn't be removed: remove it by hand"
    die "sshd -t refused sshd's config with $SSHD_DROPIN (above): removed it, sshd's config is as before"
  fi
  rm -f "$old"
  (( shared )) || warn_passwords
}

# warn_passwords: sshd keeps the first value it reads, so a file that sorts before the drop-in can leave password logins
# on (cloud-init writes such a 50-cloud-init.conf on some servers). Nobody gets in by one: AllowUsers lets in only the
# gateway user, whose Match block takes keys only. But strangers are still asked for a password, so say so.
warn_passwords() {
  local effective f files="" LC_ALL=C   # C: the files in sshd's order
  effective=$(sshd -T -C user=root,host=client,addr=192.0.2.1 2>/dev/null) || return 0
  [[ $'\n'$effective$'\n' == *$'\npasswordauthentication yes\n'* ]] || return 0
  for f in "$(dirname "$SSHD_DROPIN")"/*.conf; do
    [[ $f != "$SSHD_DROPIN" ]] || break   # one after it changes nothing
    # Only a line for everyone: one in a Match block (the file's first Match on) isn't the cause
    if awk 'tolower($1) == "match" { exit } tolower($0) ~ /^[ \t]*passwordauthentication[ \t=]+"?yes/ { on = 1; exit }
            END { exit !on }' "$f" 2>/dev/null; then files+="$f "; fi
  done
  say "warning: sshd still asks for passwords: ${files:-another of its files }has PasswordAuthentication yes, read before" \
    "$SSHD_DROPIN. No password gets anyone in (only $USER_NAME may log in, by key), but to stop the asking, set it to" \
    "no there and run this again"
}

install_units() {
  # labgate-api --slack-flush every minute: summaries of grouped events, and posts held back by an outage
  put 0644 root:root "$UNIT_DIR/labgate-slack.service" < "$SRC/packaging/systemd/labgate-slack.service" || true
  put 0644 root:root "$UNIT_DIR/labgate-slack.timer" < "$SRC/packaging/systemd/labgate-slack.timer" || true
  run install -d -m 0755 "$(dirname "$JOURNAL_DROPIN")"
  put 0644 root:root "$JOURNAL_DROPIN" <<'EOF' || true
# Managed by labgate install.sh: the audit lines survive a reboot, in bounded space.
[Journal]
Storage=persistent
SystemMaxUse=100M
RuntimeMaxUse=16M
EOF
}

# reload_services: journald and sshd are restarted at every run, whether or not this run changed their drop-ins: an
# earlier run may have written one and stopped before its restart, and nothing here could tell.
reload_services() {
  if [[ ! -d ${SYSTEMD_RUN:-/run/systemd/system} ]]; then
    say "no systemd running (a Docker container?): sshd and the timer aren't started here"
    return 0
  fi
  run systemctl daemon-reload
  if (( SKIP_CODE )); then
    say "--skip-code: labgate-slack.timer not enabled"
  else
    run systemctl enable --now labgate-slack.timer
  fi
  run systemctl restart systemd-journald
  # The drop-in has already passed sshd -t (install_sshd). Debian 13's template and Ubuntu socket-activate sshd (ssh.socket
  # holds port 22): a reload's SIGHUP makes sshd re-exec and bind the port itself, which fails ("Cannot bind any
  # address"), so ssh.service is restarted instead, and ssh.socket, when that is how it runs, keeps holding the port.
  # Sessions already open stay up either way (the unit's KillMode=process).
  if systemctl -q is-active ssh.socket 2>/dev/null; then
    run systemctl try-restart ssh.service
    run systemctl enable ssh.socket
  else
    run systemctl try-restart ssh
    run systemctl enable --now ssh
  fi
}

main() {
  if (( CHECK_KEYS )); then
    [[ -n $KEYS ]] || die "--check-keys needs --keys"
    check_keys "$KEYS"
    return 0
  fi
  check_os
  check_root
  (( DRY_RUN )) && say "dry run: nothing will change"
  if (( KEYS_ONLY )); then
    [[ -n $KEYS ]] || die "--keys-only needs --keys"
    install_keys
    return 0
  fi
  install_packages
  upgrade_config
  check_paths   # before the user's home or anything under it is made or chowned
  save_upgraded
  install_user
  install_code
  install_config
  install_keys
  install_sshd
  install_units
  reload_services
  say "done. Next: run labgate-api init here as root, or edit $INSTALL_DIR/labgate.yaml (its targets: and their url:), then from your admin key: ssh -t $USER_NAME@<this host> setkey UNIFI_NETWORK_API_KEY (docs/admin-keys.md)"
}

# Run when executed (BASH_SOURCE[0] is $0) or fed on stdin (bash -s, bash < install.sh: BASH_SOURCE[0] unset or
# empty); skip only when truly sourced, where BASH_SOURCE[0] is this file and $0 something else (the tests source
# it to check its functions one by one)
if [[ -z ${BASH_SOURCE[0]:-} || ${BASH_SOURCE[0]} == "$0" ]]; then
  parse_args "$@"
  main
fi
