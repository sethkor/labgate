#!/usr/bin/env bash
# Every test: Python unittest files (test_*.py) and shell tests (test-*.sh, each exits non-zero on failure).
# The gateway's own tests land here with its code. CI (ci.yml) runs this; so can you, from anywhere.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
python3 -I -m unittest discover -s "$here" -p 'test_*.py' -v
shopt -s nullglob
for t in "$here"/test-*.sh; do
  echo "== $(basename "$t")"
  bash "$t"
done
