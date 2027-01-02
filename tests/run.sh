#!/usr/bin/env bash
# Every test: Python unittest files (test_*.py) and shell tests (test-*.sh, each exits non-zero on failure).
# The gateway's own tests land here with its code. CI (ci.yml) runs this; so can you, from anywhere:
#
#   tests/run.sh                 every test
#   tests/run.sh PART/PARTS      one part of them, e.g. 2/4: CI runs all the parts side by side
#   tests/run.sh --list [P/N]    the files that would run, without running them
#
# The files are found, never listed by hand, and each is in exactly one part: the slowest first, each to the part with
# the least to do so far. A new file needs nothing here; one that takes over 10 seconds gets a line in seconds().
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() { echo "usage: tests/run.sh [--list] [PART/PARTS]" >&2; exit 2; }

# About how long a file takes in CI (Debian 13, 2026-12-26). It only evens out the parts: a wrong or missing number
# never leaves a test out
seconds() {
  case $1 in
    test-labgate-targets-frigate.sh) echo 87 ;;
    test-labgate-targets.sh) echo 100 ;;
    test-labgate-targets-unifi.sh) echo 32 ;;
    test-labgate-writes.sh) echo 28 ;;
    test_aws.py) echo 26 ;;
    test_node.py) echo 25 ;;
    test-labgate-listen.sh) echo 24 ;;
    test-labgate-jq.sh) echo 22 ;;
    test_gh.py | test_try_prompts.py) echo 21 ;;
    test_fuzz.py) echo 20 ;;
    test-labgate-downloads.sh | test-labgate-uploads.sh) echo 18 ;;
    test-labgate-setup.sh) echo 15 ;;
    *) echo 3 ;;
  esac
}

list=
if [[ ${1-} == --list ]]; then list=1; shift; fi
(($# <= 1)) || usage
part=1 parts=1
if (($#)); then
  [[ $1 =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || usage
  part=${BASH_REMATCH[1]} parts=${BASH_REMATCH[2]}
  ((part <= parts)) || usage
fi

shopt -s nullglob
files=()
for f in "$here"/test_*.py "$here"/test-*.sh; do files+=("${f##*/}"); done
((${#files[@]})) || { echo "no tests in $here" >&2; exit 1; }
# Slowest first, then by name in one fixed order, so every part works out the same split
sorted=$(for f in "${files[@]}"; do echo "$(seconds "$f") $f"; done | LC_ALL=C sort -k1,1nr -k2,2)

load=() mine=()
for ((p = 1; p <= parts; p++)); do load[p]=0; done
while read -r secs f; do
  least=1
  for ((p = 2; p <= parts; p++)); do
    if ((load[p] < load[least])); then least=$p; fi
  done
  load[least]=$((load[least] + secs))
  if ((least == part)); then mine+=("$f"); fi
done <<<"$sorted"
((${#mine[@]})) || { echo "part $part/$parts has no tests: use fewer parts" >&2; exit 1; }

if [[ $list ]]; then printf '%s\n' "${mine[@]}"; exit; fi
for f in "${mine[@]}"; do
  echo "== $f"
  case $f in
    *.py) python3 -I -m unittest discover -s "$here" -p "$f" -v ;;
    *) bash "$here/$f" ;;
  esac
done
