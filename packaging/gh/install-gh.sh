#!/usr/bin/env bash
# Turns a labgate gateway into a GitHub writes gateway for an agent's bot account (docs/github.md): installs the gh
# plugin (packaging/gh/gh.py) at /etc/labgate/lib/plugins/gh.py and labgate's site-data scanner
# (tools/scan_site_data.py), which the plugin runs on text for public repositories, at /etc/labgate/lib/. Run as
# root, from the unpacked release, after install.sh, on a gateway of its own (never the one with your device keys).
# Run it again after every labgate upgrade: install.sh leaves these alone, so this is what updates them.
#
#   sudo packaging/gh/install-gh.sh
set -euo pipefail

LABGATE_DIR=${LABGATE_DIR:-/etc/labgate}   # tests set it

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
top=$(cd "$here/../.." && pwd)
die() { echo "install-gh.sh: $*" >&2; exit 1; }

[[ $# == 0 ]] || die "takes no arguments (docs/github.md)"
[[ $(id -u) == 0 ]] || die "run it as root"
[[ -x $LABGATE_DIR/labgate-api && -d $LABGATE_DIR/lib/plugins ]] \
  || die "no labgate in $LABGATE_DIR: run install.sh first"
[[ -f $here/gh.py && -f $top/tools/scan_site_data.py ]] \
  || die "no gh.py or tools/scan_site_data.py: run it from the unpacked release"

# A GitHub gateway has no device targets (docs/github.md). Refused here rather than writing a targets file naming only
# gh, which would quietly turn this gateway's device targets off.
if [[ -f $LABGATE_DIR/labgate.yaml ]]; then
  devices=$(python3 -I - "$LABGATE_DIR/lib" "$LABGATE_DIR/labgate.yaml" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
from labgate import config
with open(sys.argv[2], encoding="utf-8") as f:
    cfg = config.parse(f.read(config.MAX_BYTES + 1), sys.argv[2], later=True)
print(" ".join(n for n, t in cfg.targets.items() if t.urls))
PY
) || die "$LABGATE_DIR/labgate.yaml can't be read (above): nothing installed"
  [[ -z $devices ]] || die "$LABGATE_DIR/labgate.yaml has device targets ($devices): a GitHub gateway is a" \
    "labgate of its own, with no device targets (docs/github.md): nothing installed"
fi

install -m 0644 -o root -g root "$top/tools/scan_site_data.py" "$LABGATE_DIR/lib/scan_site_data.py"
install -m 0644 -o root -g root "$here/gh.py" "$LABGATE_DIR/lib/plugins/gh.py"
# gh is opt-in: the instance's targets file names it (install.sh writes none)
if [[ ! -e $LABGATE_DIR/targets ]]; then
  echo gh > "$LABGATE_DIR/targets"
  chmod 0644 "$LABGATE_DIR/targets"
elif ! grep -qE '(^|[ ,])gh([ ,]|$)' "$LABGATE_DIR/targets"; then
  echo "install-gh.sh: WARNING: $LABGATE_DIR/targets doesn't name gh: gh calls are refused until it does" >&2
fi
echo "install-gh.sh: the gh plugin installed at $LABGATE_DIR/lib/plugins/gh.py; next: docs/github.md"
