#!/usr/bin/env bash
# install.sh's checks of labgate.yaml's gateway.secrets_file and gateway.state_dir, end to end (--dry-run --config,
# a faked Debian): anything but a path strictly below the gateway user's home (/var/lib/labgate) is refused before
# anything would be made or chowned, with the message that says why; the defaults and paths below the home pass.
# Most bad paths are refused first by the release's labgate.yaml loader, which install.sh runs; install.sh's own
# checks behind it are tested one by one in test-install-units.sh, and the symlink and race cases, which need a real
# gateway user's home, as root, in CI's install job.
# Needs python3-yaml (install.sh reads the file with the release's own loader, and refuses when it can't). Without
# it, this skips, except under CI, where a skip would hide every case: there it fails.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if ! python3 -c 'import yaml' 2>/dev/null; then
  if [[ -n ${CI:-} ]]; then echo "FAIL: no python3-yaml under CI: these cases wouldn't run"; exit 1; fi
  echo "skipped: no python3-yaml"; exit 0
fi
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
printf 'ID=debian\nVERSION_ID="12"\n' > "$t/os-release"
fails=0

try() {  # try <ok | message (grep -E)> <name> <labgate.yaml text>
  local want=$1 name=$2
  printf '%s\n' "$3" > "$t/labgate.yaml"
  if LABGATE_OS_RELEASE=$t/os-release bash "$here/../install.sh" --dry-run --config "$t/labgate.yaml" >"$t/out" 2>&1; then
    if [[ $want == ok ]]; then echo "ok: $name"; else echo "FAIL: $name: passed"; cat "$t/out"; fails=$((fails + 1)); fi
    return
  fi
  # Refused before the user, its home or anything else would be made, chowned or written
  if grep -qE '^\+ (useradd|passwd|install|chown|chmod|mv|cp)|would (write|make)' "$t/out"; then
    echo "FAIL: $name: refused, but only after changing something"; cat "$t/out"; fails=$((fails + 1))
  elif [[ $want == ok ]]; then
    echo "FAIL: $name: refused"; cat "$t/out"; fails=$((fails + 1))
  elif ! grep -qE "^labgate-install: .*($want)" "$t/out"; then
    echo "FAIL: $name: refused, but not with /$want/"; cat "$t/out"; fails=$((fails + 1))
  else
    echo "ok: $name"
  fi
}

under="a path under the gateway user's home"
try ok      "the defaults"                      "# nothing"
try ok      "paths written ~/..."               "gateway: {secrets_file: ~/keys/secrets.env, state_dir: ~/state}"
try ok      "secrets_file directly in the home" "gateway: {secrets_file: ~/secrets.env}"
try ok      "the home spelled out"              "gateway: {secrets_file: /var/lib/labgate/s/secrets.env, state_dir: /var/lib/labgate/st}"
try "$under" "state_dir /etc"                   "gateway: {state_dir: /etc}"
try "$under" "state_dir /"                      "gateway: {state_dir: /}"
try "$under" "secrets_file in /"                "gateway: {secrets_file: /secrets.env}"
try "$under" "secrets_file in /etc/ssh"         "gateway: {secrets_file: /etc/ssh/secrets.env}"
try "$under" "state_dir the home itself"        "gateway: {state_dir: /var/lib/labgate}"
try "$under" "state_dir beside the home"        "gateway: {state_dir: /var/lib/labgate-x/state}"
try "an absolute path" "state_dir via .."       "gateway: {state_dir: ~/../../../etc}"
try "an absolute path" "secrets_file via .."    "gateway: {secrets_file: /var/lib/labgate/../../../etc/secrets.env}"
try "$under" "state_dir with a . component"     "gateway: {state_dir: ~/./state}"
try "overlap" "secrets_file in state_dir"       "gateway: {secrets_file: ~/state/secrets.env, state_dir: ~/state}"
# The loader takes these; install.sh's own check refuses them: the secrets file on, or above, a
# directory install.sh makes
try "is /var/lib/labgate/.config, or above it" "secrets_file ~/.config"      "gateway: {secrets_file: ~/.config}"
try "is /var/lib/labgate/.local, or above it" "secrets_file ~/.local"  "gateway: {secrets_file: ~/.local, state_dir: ~/st}"
try "is /var/lib/labgate/.local/state, or above it" "secrets_file ~/.local/state" "gateway: {secrets_file: ~/.local/state, state_dir: ~/st}"

# A bad file already in place is checked the same way (no --config: the kept one), but that needs /etc/labgate:
# the install job covers it.
(( fails == 0 )) || { echo "$fails failure(s)"; exit 1; }
