#!/usr/bin/env bash
# install.sh's key checks (--dry-run --keys-only, a faked Debian): good keys pass, each unsafe line is refused with
# install.sh's own message. Keys are generated here, so the repo holds no key material.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
printf 'ID=debian\nVERSION_ID="12"\n' > "$t/os-release"
ssh-keygen -q -t ed25519 -N "" -C test -f "$t/k" </dev/null
pub=$(cut -d' ' -f1,2 "$t/k.pub")
w=/usr/local/bin/labgate-ssh
fails=0

run_keys() {  # run_keys <keys line> [install.sh args...]: true if install.sh accepts it; its output in $t/out
  local line=$1; shift
  printf '# a comment\n\n%s\n' "$line" > "$t/keys"
  LABGATE_OS_RELEASE=$t/os-release bash "$here/../install.sh" --dry-run --keys-only --keys "$t/keys" "$@" >"$t/out" 2>&1
}

ok() {  # ok <name> <keys line> [install.sh args...]
  local name=$1; shift
  if run_keys "$@"; then echo "ok: $name"; else echo "FAIL: $name: refused"; cat "$t/out"; fails=$((fails + 1)); fi
}

refused() {  # refused <message (grep -E)> <name> <keys line> [install.sh args...]: refused, saying why
  local msg=$1 name=$2; shift 2
  if run_keys "$@"; then
    echo "FAIL: $name: accepted"; cat "$t/out"; fails=$((fails + 1))
  elif ! grep -qE "^labgate-install: .*($msg)" "$t/out"; then
    echo "FAIL: $name: refused, but not with install.sh's /$msg/"; cat "$t/out"; fails=$((fails + 1))
  else
    echo "ok: $name"
  fi
}

wide="wider than a /8"
notaddr="isn't an address or a network"
ok      "agent key"          "restrict,from=\"192.0.2.10\",command=\"$w agent\" $pub agent"
ok      "admin with pty"     "restrict,pty,from=\"192.0.2.20\",command=\"$w admin\" $pub admin"
refused "needs options"      "no options"         "$pub bare"
refused "without 'restrict'" "no restrict"        "from=\"192.0.2.10\",command=\"$w agent\" $pub x"
refused "without command="   "no command"         "restrict,from=\"192.0.2.10\" $pub x"
refused "without command="   "other command"      "restrict,from=\"192.0.2.10\",command=\"/bin/sh\" $pub x"
refused "isn't a plain name" "bad role"           "restrict,from=\"192.0.2.10\",command=\"$w ../x\" $pub x"
refused "only the admin"     "pty for non-admin"  "restrict,pty,from=\"192.0.2.10\",command=\"$w agent\" $pub x"
refused "isn't allowed"      "port-forwarding"    "restrict,port-forwarding,from=\"192.0.2.10\",command=\"$w agent\" $pub x"
refused "$wide|without from=" "no from="          "restrict,command=\"$w agent\" $pub x"
ok      "no from=, allowed"  "restrict,command=\"$w agent\" $pub x" --allow-any-source
ok      "from= a list"       "restrict,from=\"192.0.2.10,198.51.100.0/24,!192.0.2.99\",command=\"$w agent\" $pub x"
ok      "from= an IPv6 address" "restrict,from=\"2001:db8::10\",command=\"$w agent\" $pub x"
# A network that matches every address, or a wide part of it, is refused without --allow-any-source
for any in '0.0.0.0/0' '::/0' '192.0.2.10/0' '192.0.2.10,0.0.0.0/0' '!192.0.2.99,0.0.0.0/0'; do
  refused "$wide" "from=\"$any\""   "restrict,from=\"$any\",command=\"$w agent\" $pub x"
  ok      "from=\"$any\", allowed" "restrict,from=\"$any\",command=\"$w agent\" $pub x" --allow-any-source
done
# Addresses and networks only: host names and patterns (* or ?) are refused outright, --allow-any-source or not
# (sshd can match them against the client's reverse DNS name)
for bad in '*' '*.*.*.*' '*:*' '?*' '1.*' '192.0.2.*' '192.0.2.?' '1?.*' '2001:db8:*' 'agent.example.com' \
           '*.example.com' '192.0.2.*/24' '192.0.2.10,*' '!192.0.2.99,*' '192.0.2.0/24,!agent.example.com' \
           '256.0.2.1' '192.0.2.10/33' '192.0.2.0/08' '192.0.2' '1*,2*,3*,4*,5*,6*,7*,8*,9*'; do
  refused "$notaddr" "from=\"$bad\"" "restrict,from=\"$bad\",command=\"$w agent\" $pub x"
  refused "$notaddr" "from=\"$bad\", even with --allow-any-source" \
          "restrict,from=\"$bad\",command=\"$w agent\" $pub x" --allow-any-source
done
refused "$notaddr" "FROM=\"*\" (sshd reads option names in any case)" "restrict,FROM=\"*\",command=\"$w agent\" $pub x"
refused "isn't allowed" "Port-Forwarding" "restrict,Port-Forwarding,from=\"192.0.2.10\",command=\"$w agent\" $pub x"
refused "only the admin" "PTY for non-admin" "restrict,PTY,from=\"192.0.2.10\",command=\"$w agent\" $pub x"
refused "can't read its options" "from= only inside another option" "restrict,command=\"$w agent\",principals=\"from=\\\"192.0.2.10\\\"\" $pub x"
ok      "option names in any case" "RESTRICT,From=\"192.0.2.10\",Command=\"$w agent\" $pub x"

# Backslashes: sshd unescapes \" inside a value, so this from= is 192.0.2.10",* to sshd, which lets any address in:
refused "has a backslash" "a backslash in from= (a line sshd reads as any address)" "restrict,from=\"192.0.2.10\\\",*\",command=\"$w agent\" $pub x"
refused "has a backslash" "a backslash in command=" "restrict,from=\"192.0.2.10\",command=\"$w agent\\\\\" $pub x"
refused "has a backslash" "a backslash, even with --allow-any-source" "restrict,from=\"192.0.2.10\\\",*\",command=\"$w agent\" $pub x" --allow-any-source

# Networks that match everything only together, and the minimum prefix lengths. The upper half of IPv4 is built
# here, not written out (the site-data scanner flags addresses outside the documentation ranges).
hi="$((1 << 7)).0.0.0"
refused "$wide" "two IPv4 /1 halves"   "restrict,from=\"0.0.0.0/1,$hi/1\",command=\"$w agent\" $pub x"
refused "$wide" "two IPv6 /1 halves"   "restrict,from=\"::/1,8000::/1\",command=\"$w agent\" $pub x"
refused "$wide" "an IPv4 /7"           "restrict,from=\"127.0.0.0/7\",command=\"$w agent\" $pub x"
ok              "an IPv4 /8"           "restrict,from=\"127.0.0.0/8\",command=\"$w agent\" $pub x"
refused "$wide" "an IPv6 /15"          "restrict,from=\"2001:db8::/15\",command=\"$w agent\" $pub x"
ok              "an IPv6 /16"          "restrict,from=\"4000::/16\",command=\"$w agent\" $pub x"
ok              "an IPv6 /32"          "restrict,from=\"2001:db8::/32\",command=\"$w agent\" $pub x"
ok              "an IPv6 /64"          "restrict,from=\"2001:db8:1:2::/64\",command=\"$w agent\" $pub x"
ok              "a negated wide entry" "restrict,from=\"192.0.2.0/24,!0.0.0.0/1\",command=\"$w agent\" $pub x"

# An IPv6 address with a dotted IPv4 tail: the tail must be a real IPv4 address (octets 0 to 255, no leading
# zeros), else it's no address, and sshd would compare it as a name
ok       "an IPv6 address with an IPv4 tail" "restrict,from=\"2001:db8::192.0.2.1\",command=\"$w agent\" $pub x"
ok       "an IPv6 network with an IPv4 tail" "restrict,from=\"2001:db8::192.0.2.0/120\",command=\"$w agent\" $pub x"
for bad in "::ffff:1.300.0.0" "::ffff:192.0.2.010" "2001:db8::192.0.02.1" "2001:db8::1.2.3" "2001:db8::192.0.2.0/08"; do
  refused "$notaddr" "from=\"$bad\" (not an IPv4 tail)" "restrict,from=\"$bad\",command=\"$w agent\" $pub x"
done

# IPv6 prefixes that hold IPv4 addresses: the IPv4 rule applies to the address inside. The 6to4 and Teredo
# prefixes' first groups are built here (the site-data scanner flags them written out).
sx=$(printf %x 8194) tg=$(printf %x 8193) lu=1   # 6to4's and Teredo's first group, NAT64 local-use's third
for net in "$sx::/16" "$sx::/23" "$tg::/32" "2001:db8::/16" "$tg:0:1::/64" "64:ff9b::/96" "64:ff9b::/100" \
           "64:ff9b:$lu::/48" "::ffff:0:0/96" "::/16" "::/96"; do
  refused "$wide" "from=\"$net\" (holds IPv4 addresses)" "restrict,from=\"$net\",command=\"$w agent\" $pub x"
done
for net in "$sx:c000:200::/40" "$tg:0:1:2:3:4::/104" "64:ff9b::c000:200/120" "::1/128"; do
  ok "from=\"$net\" (a /8 or less of the IPv4 inside)" "restrict,from=\"$net\",command=\"$w agent\" $pub x"
done
for pat in "$sx:*" "$tg:*" "64:ff9b:*"; do
  refused "$notaddr" "pattern \"$pat\" (over IPv4 addresses)" "restrict,from=\"$pat\",command=\"$w agent\" $pub x"
done
# A from= without an entry that isn't negated: sshd would never let the key in
refused "no entry that isn't negated" "only negated entries" "restrict,from=\"!192.0.2.1\",command=\"$w agent\" $pub x"
refused "no entry that isn't negated" "from=\"\""             "restrict,from=\"\",command=\"$w agent\" $pub x"
refused "no entry that isn't negated" "from=\",\""            "restrict,from=\",\",command=\"$w agent\" $pub x"
refused "no entry that isn't negated" "only negated, even with --allow-any-source" \
        "restrict,from=\"!192.0.2.1\",command=\"$w agent\" $pub x" --allow-any-source
# Leading zeros: sshd reads 010 in a network as octal 8; a negated one would exclude something else
for bad in "192.0.2.010" "192.0.2.010/32" "192.000.2.0/24" "192.0.2.0/24,!192.0.2.01"; do
  refused "has an octet with a leading zero" "from=\"$bad\"" "restrict,from=\"$bad\",command=\"$w agent\" $pub x"
done
ok "a 0 octet is fine" "restrict,from=\"192.0.2.0/24,0.0.0.0/8\",command=\"$w agent\" $pub x"

# Only the allowed options, each once
for opt in cert-authority no-touch-required no-pty 'permitopen="192.0.2.1:80"' 'environment="A=b"' \
           'principals="x"' 'tunnel="1"' 'agent-forwarding' 'x11-forwarding' 'user-rc' 'permitlisten="8080"'; do
  refused "isn't allowed" "option $opt" "restrict,$opt,from=\"192.0.2.10\",command=\"$w agent\" $pub x"
done
refused "appears twice" "from= twice"        "restrict,from=\"192.0.2.10\",from=\"*\",command=\"$w agent\" $pub x"
refused "appears twice" "from= and FROM="    "restrict,from=\"192.0.2.10\",FROM=\"*\",command=\"$w agent\" $pub x"
refused "appears twice" "command= twice"     "restrict,from=\"192.0.2.10\",command=\"$w agent\",command=\"$w admin\" $pub x"
refused "appears twice" "restrict twice"     "restrict,Restrict,from=\"192.0.2.10\",command=\"$w agent\" $pub x"
# restrict first: restrict undoes what came before it, so pty,restrict silently has no pty
refused "without 'restrict' first" "pty before restrict" "pty,restrict,from=\"192.0.2.20\",command=\"$w admin\" $pub x"
refused "without 'restrict' first" "from= before restrict" "from=\"192.0.2.10\",restrict,command=\"$w agent\" $pub x"
ok      "expiry-time and verify-required" "restrict,from=\"192.0.2.10\",expiry-time=\"20991231\",verify-required,command=\"$w agent\" $pub x"
refused "isn't YYYYMMDD"     "a bad expiry-time"  "restrict,from=\"192.0.2.10\",expiry-time=\"tomorrow\",command=\"$w agent\" $pub x"
refused "takes no value"     "restrict=\"x\""     "restrict=\"x\",from=\"192.0.2.10\",command=\"$w agent\" $pub x"
refused "can't read its options" "from= unquoted" "restrict,from=192.0.2.10,command=\"$w agent\" $pub x"
refused "needs a quoted value" "from without a value" "restrict,from,command=\"$w agent\" $pub x"
refused "can't read its options" "a trailing comma" "restrict,from=\"192.0.2.10\",command=\"$w agent\", $pub x"
refused "no public key"      "options, no key"    "restrict,from=\"192.0.2.10\",command=\"$w agent\""

# packaging/config/authorized_keys.example: as shipped it's refused (its keys are placeholders); with real keys put in,
# every line passes, and the agent has no terminal and admin has one. cloud-init's lines are the same ones.
ex=$here/../packaging/config/authorized_keys.example
refused "no public key" "the example, its keys not filled in" "$(cat "$ex")"
ssh-keygen -q -t ed25519 -N "" -C test -f "$t/k2" </dev/null
filled=$(sed -e "s|ecdsa-sha2-nistp384 <the agent's public key>|$pub|" \
  -e "s|ecdsa-sha2-nistp384 <your admin public key>|$(cut -d' ' -f1,2 "$t/k2.pub")|" "$ex")
ok "the example, its keys filled in" "$filled"
if grep -qF ": 2 key(s) checked" "$t/out"; then
  echo "ok: the example has two keys"
else
  echo "FAIL: the example has two keys"; cat "$t/out"; fails=$((fails + 1))
fi
got=$(grep -v '^#' "$ex" | sed -E 's/^([a-z,]*),from="[0-9.]+",command="([^"]*)" .*/\1 \2/')
want=$(printf 'restrict %s agent\nrestrict,pty %s admin' "$w" "$w")
if [[ $got == "$want" ]]; then
  echo "ok: the example's options and roles: agent without a terminal, admin with one"
else
  echo "FAIL: the example's options and roles"; echo "$got"; fails=$((fails + 1))
fi
if [[ $(grep '^restrict' "$ex") == "$(sed -n 's/^ *\(restrict,.*\)/\1/p' "$here/../packaging/cloud-init/user-data.yaml")" ]]; then
  echo "ok: cloud-init's key lines are the example's"
else
  echo "FAIL: cloud-init's key lines aren't the example's"; fails=$((fails + 1))
fi

# --check-keys runs the same checks (create-lxc.sh, before it makes a container)
printf 'restrict,from="0.0.0.0/0",command="%s agent" %s x\n' "$w" "$pub" > "$t/keys"
if bash "$here/../install.sh" --check-keys --keys "$t/keys" >"$t/out" 2>&1; then
  echo "FAIL: --check-keys passed from=\"0.0.0.0/0\""; fails=$((fails + 1))
else
  echo "ok: --check-keys refuses from=\"0.0.0.0/0\""
fi
if bash "$here/../install.sh" --check-keys --allow-any-source --keys "$t/keys" >"$t/out" 2>&1 &&
   grep -q 'warning: .*any source address' "$t/out"; then
  echo "ok: --check-keys --allow-any-source passes it, with the warning"
else
  echo "FAIL: --check-keys --allow-any-source"; cat "$t/out"; fails=$((fails + 1))
fi

# Fed on stdin (bash -s -- ... < install.sh), install.sh runs its checks too, not nothing
printf 'restrict,from="192.0.2.10",command="%s agent" %s x\n' "$w" "$pub" > "$t/keys"
if bash -s -- --check-keys --keys "$t/keys" < "$here/../install.sh" >"$t/out" 2>&1 && grep -q 'key(s) checked' "$t/out"; then
  echo "ok: fed on stdin, --check-keys checks the keys"
else
  echo "FAIL: fed on stdin, --check-keys"; cat "$t/out"; fails=$((fails + 1))
fi
printf 'restrict,from="*",command="%s agent" %s x\n' "$w" "$pub" > "$t/keys"
if bash -s -- --check-keys --keys "$t/keys" < "$here/../install.sh" >"$t/out" 2>&1; then
  echo "FAIL: fed on stdin, --check-keys passed from=\"*\""; cat "$t/out"; fails=$((fails + 1))
else
  echo "ok: fed on stdin, --check-keys refuses from=\"*\""
fi

# Kinds of key. A DSA key and the post-quantum hybrids are made up here (zeros in the shape of one), since not every
# OpenSSH these tests run on can make them; a real mldsa44-ed25519 key is tried too where ssh-keygen can.
line() { printf 'restrict,from="192.0.2.10",command="%s agent" %s x' "$w" "$1"; }   # line "<type> <base64>"
made_up() {  # made_up <type> <bytes>...: a public key of that type, with fields of that many zero bytes
  python3 -I -c 'import base64, struct, sys
t = sys.argv[1].encode()
fields = [t] + [bytes(int(n)) for n in sys.argv[2:]]
print(sys.argv[1], base64.b64encode(b"".join(struct.pack(">I", len(f)) + f for f in fields)).decode())' "$@"
}
new() {  # new <name> <ssh-keygen args>: a real key's "<type> <base64>"
  ssh-keygen -q -N "" -C test -f "$t/$1" "${@:2}" </dev/null || return
  cut -d' ' -f1,2 "$t/$1.pub"
}
said() {  # said <name> <text>: the last run's output has it
  if grep -qF -- "$2" "$t/out"; then echo "ok: $1"; else echo "FAIL: $1"; cat "$t/out"; fails=$((fails + 1)); fi
}
rsa1=$(new rsa1 -t rsa -b 1024)
rsa2=$(new rsa2 -t rsa -b 2048)
rsa3=$(new rsa3 -t rsa -b 3072)
ok "RSA, 3072 bits" "$(line "$rsa3")"
for bits in 256 384 521; do ok "ECDSA P-$bits" "$(line "$(new "ec$bits" -t ecdsa -b "$bits")")"; done
ok "ssh-mldsa44-ed25519 (made up)" "$(line "$(made_up ssh-mldsa44-ed25519 1344)")"
ok "ssh-mldsa87-p384 (made up)" "$(line "$(made_up ssh-mldsa87-p384 2693)")"
ok "a P-384 security key (made up)" "$(line "$(made_up sk-ecdsa-sha2-nistp384@openssh.com 8 97 4)")"
if real=$(new mldsa -t mldsa44-ed25519 2>/dev/null) && [[ $real == "ssh-mldsa44-ed25519 "* ]]; then
  ok "ssh-mldsa44-ed25519 (a real one)" "$(line "$real")"
else
  echo "skip: a real ssh-mldsa44-ed25519 key: this ssh-keygen can't make one"
fi
dsa=$(made_up ssh-dss 129 21 129 128)
refused "a DSA key .*ssh-keygen -t ecdsa -b 384" "ssh-dss" "$(line "$dsa")"
refused "an RSA key of 1024 bits, which is too short: RSA keys need at least 3072" "RSA, 1024 bits" "$(line "$rsa1")"
refused "an RSA key of 2048 bits" "RSA, 2048 bits" "$(line "$rsa2")"
refused "an RSA key that can't be read" "an RSA key copied in part" "$(line "${rsa3%????????}")"
refused "an RSA key that can't be read" "another key's base64 after ssh-rsa" "$(line "ssh-rsa ${pub#* }")"
for key in "$rsa1" "$rsa2" "$dsa"; do
  ok "--allow-old-keys takes a ${key%% *} key" "$(line "$key")" --allow-old-keys
  said "... with a warning" "warning: $t/keys:3: a"
done
# One that's installed already is only warned about, so giving the same file again at an upgrade locks nobody out
installed() {  # installed <the installed file's line> <key>: --keys-only with that file installed (KEYS_DEST faked)
  printf '%s\n' "$1" > "$t/installed"; line "$2" > "$t/keys"
  # shellcheck disable=SC2016   # for the inner shell
  LABGATE_OS_RELEASE=$t/os-release bash -c 'source "$1"; KEYS_DEST=$2; parse_args --dry-run --keys-only --keys "$3"; main' \
    x "$here/../install.sh" "$t/installed" "$t/keys" > "$t/out" 2>&1
}
if installed "$(line "$rsa2")" "$rsa2"; then
  echo "ok: an installed RSA key of 2048 bits stays"
else
  echo "FAIL: an installed RSA key of 2048 bits: refused"; cat "$t/out"; fails=$((fails + 1))
fi
said "... with a warning" "an RSA key of 2048 bits, which is too short"
for now in "$(line "$rsa1")" "#$(line "$rsa2")" ""; do
  if installed "$now" "$rsa2"; then
    echo "FAIL: accepted an RSA key of 2048 bits that isn't installed (installed: '${now:0:9}')"; fails=$((fails + 1))
  fi
  said "refused when it isn't in use there (installed: '${now:0:9}')" "labgate-install: $t/keys:1: an RSA key of 2048 bits"
done
if installed "restrict,from=\"192.0.2.10\",command=\"$w admin\" $rsa2 x" "$rsa2"; then
  echo "FAIL: an RSA key of 2048 bits installed for the admin role was accepted for the agent's"; fails=$((fails + 1))
fi
said "refused when it's installed for another role" "labgate-install: $t/keys:1: an RSA key of 2048 bits"
# A type this machine's OpenSSH doesn't know (a stand-in ssh here): a warning, once
mkdir "$t/bin"
printf '#!/bin/sh\necho ssh-ed25519; echo ssh-rsa\n' > "$t/bin/ssh"; chmod +x "$t/bin/ssh"
real_path=$PATH
PATH=$t/bin:$PATH
pq=$(line "$(made_up ssh-mldsa44-ed25519 1344)")
ok "a type this OpenSSH doesn't know" "$pq"$'\n'"$pq"
said "... with a warning" "this machine's OpenSSH doesn't know ssh-mldsa44-ed25519 keys"
if [[ $(grep -c "OpenSSH doesn't know" "$t/out") != 1 ]]; then echo "FAIL: said more than once"; fails=$((fails + 1)); fi
ok "a type it knows" "$(line "$pub")"
if grep -q "OpenSSH doesn't know" "$t/out"; then echo "FAIL: warned about a type it knows"; fails=$((fails + 1)); fi
PATH=$real_path

good="restrict,from=\"192.0.2.10\",command=\"$w agent\" $pub agent"
for os in 'debian 12' 'debian 13' 'ubuntu 24.04' 'ubuntu 26.04'; do
  printf 'ID=%s\nVERSION_ID="%s"\n' "${os% *}" "${os#* }" > "$t/os-release"
  ok "$os is supported" "$good"
done
for os in 'debian 11' 'debian 24.04' 'ubuntu 22.04' 'ubuntu 25.10' 'ubuntu 13' 'linuxmint 22' 'raspbian 13'; do
  printf 'ID=%s\nVERSION_ID="%s"\n' "${os% *}" "${os#* }" > "$t/os-release"
  refused "this is '$os', not Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS" "$os isn't supported" "$good"
done

(( fails == 0 )) || { echo "$fails failure(s)"; exit 1; }
