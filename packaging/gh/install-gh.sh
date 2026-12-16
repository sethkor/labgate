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

# A GitHub gateway has no devices: refuse a labgate.yaml with targets: (gh would be refused there anyway, and naming
# gh alone in a new targets file would turn every device target off)
if grep -q '^targets:' "$LABGATE_DIR/labgate.yaml" 2>/dev/null; then
  die "$LABGATE_DIR/labgate.yaml has targets: this is a device gateway; use a gateway of its own (docs/github.md)"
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
