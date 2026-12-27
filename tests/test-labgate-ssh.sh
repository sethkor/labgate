#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2016,SC2086  # A && pass || fail is meant; the words are split on purpose
# labgate-ssh, the forced command: it runs labgate-api with the client's words and nothing else. A copy of it runs a
# stand-in entry (which prints what it was given) in place of /usr/local/bin/labgate-api, so each check sees exactly
# what the real entry would get: its words, the role under both names, restricted set, and no client audit file.
# Then the refusals it makes itself (setkey and delkey from a non-admin key anywhere in the words, a command it
# can't parse), each through the real entry's audit logger, from an install of its own. No network.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; echo "     got: ${2:0:300}"; fails=$((fails + 1)); }

# A stand-in entry: prints its argv (one per line), then the variables labgate-ssh sets or must drop
cat > "$T/fake-entry" <<'PY'
#!/usr/bin/env python3
import os, sys
print("argv=" + "|".join(sys.argv[1:]))
for k in ("HL_RESTRICTED", "LABGATE_RESTRICTED", "HL_ROLE", "LABGATE_ROLE", "HL_AUDIT_FILE", "LABGATE_AUDIT_FILE",
          "HL_TEST_NOW"):
    print(f"{k}={os.environ.get(k, '<unset>')}")
PY
chmod 755 "$T/fake-entry"
sed -e "s|\"/usr/local/bin/labgate-api\"|\"$T/fake-entry\"|" labgate-ssh > "$T/labgate-ssh"
grep -q "$T/fake-entry" "$T/labgate-ssh" || { echo "FAIL the wrapper's entry path wasn't found to replace"; exit 1; }

run() {  # run <role> <SSH_ORIGINAL_COMMAND>: the copy's output (stdout and stderr) and its exit code in $rc
  out=$(env -i PATH="$PATH" HL_AUDIT_FILE=/tmp/client-chose LABGATE_AUDIT_FILE=/tmp/client-chose HL_TEST_NOW=1 \
        LABGATE_ROLE=admin HL_ROLE=admin SSH_ORIGINAL_COMMAND="$2" python3 -I "$T/labgate-ssh" $1 2>&1)
  rc=$?
}

run agent "unifi-network GET '/proxy/network/integration/v1/sites' --jq '.data[].name'"
[[ $rc == 0 && $out == *"argv=unifi-network|GET|/proxy/network/integration/v1/sites|--jq|.data[].name"* ]] \
  && pass "words split shell-style, passed as they are" || fail "words" "$out"
[[ $out == *"HL_ROLE=agent"* && $out == *"LABGATE_ROLE=agent"* ]] \
  && pass "the key's role under both names, whatever the client set" || fail "role" "$out"
[[ $out == *"HL_RESTRICTED=1"* && $out == *"LABGATE_RESTRICTED=1"* ]] && pass "restricted under both names" \
  || fail "restricted" "$out"
[[ $out == *"HL_AUDIT_FILE=<unset>"* && $out == *"LABGATE_AUDIT_FILE=<unset>"* ]] \
  && pass "a client's audit file is dropped, under both names" || fail "audit file" "$out"
[[ $out == *"HL_TEST_NOW=<unset>"* ]] && pass "so is the tests' clock" || fail "test clock" "$out"
run agent "labgate-api help --json"
[[ $out == *"argv=help|--json"* ]] && pass "a leading labgate-api is dropped" || fail "leading name" "$out"
run agent "hl help"
[[ $out == *"argv=hl|help"* ]] && pass "hl is just a word (a target name), not dropped" || fail "hl word" "$out"
run agent ""
[[ $out == *"argv=--help"* ]] && pass "no command: --help" || fail "no command" "$out"
run agent '$(id) `id` ; id && id | id > /tmp/x'
[[ $out == *'argv=$(id)|`id`|;|id|&&|id|||id|>|/tmp/x'* ]] && pass "shell syntax is plain words: no shell runs" \
  || fail "no shell" "$out"
run "" "help"
[[ $out == *"HL_ROLE="$'\n'* || $out == *"HL_ROLE=" ]] && pass "no role on the key's line: an empty role (the entry refuses it)" \
  || fail "empty role" "$out"

# The refusals labgate-ssh makes itself, before the entry runs (these through the real entry's audit logger)
GW=$(python3 -I tests/stubhttp.py install "$T/gw") || exit 1
sed -e "s|\"/usr/local/bin/labgate-api\"|\"$GW\"|" -e '/os.environ.pop("[A-Z]*_AUDIT_FILE"/d' labgate-ssh > "$T/labgate-ssh-real"
refused() {  # refused <role> <command> <exit> <text> <audit reason>
  local audit=$T/audit.log
  rm -f "$audit"
  out=$(env -i PATH="$PATH" HOME="$T/home" HL_AUDIT_FILE="$audit" SSH_CONNECTION="192.0.2.10 5 192.0.2.2 22" \
        SSH_ORIGINAL_COMMAND="$2" python3 -I "$T/labgate-ssh-real" "$1" 2>&1)
  local got=$?
  if [[ $got == "$3" && $out == *"$4"* ]] && grep -q "event=refused .*role=$1 reason=$5" "$audit" 2>/dev/null; then
    pass "[$1] $2: exit $3, $5"
  else
    fail "[$1] $2" "exit $got: $out / $(cat "$audit" 2>/dev/null)"
  fi
}
mkdir -p "$T/home"
refused agent "setkey UNIFI_NETWORK_API_KEY"              3 "only allowed from the admin key" setkey-not-admin
refused agent "--raw --jq . setkey X"                     3 "only allowed from the admin key" setkey-not-admin
refused agent "unifi-network GET /x -- delkey"            3 "only allowed from the admin key" delkey-not-admin
refused agent "labgate-api delkey X"                      3 "only allowed from the admin key" delkey-not-admin
refused agent "unifi-network GET 'unclosed"               2 "can't parse command"             unparsable

[[ $fails == 0 ]] && echo "labgate-ssh: all passed" || echo "labgate-ssh: $fails failed"
exit $(( fails > 0 ))
