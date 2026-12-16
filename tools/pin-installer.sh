#!/usr/bin/env bash
# The release's labgate-install.sh: packaging/proxmox/labgate-install.sh with the release's version and its tarball's
# sha256 built in (PINNED_VERSION, PINNED_SHA256), so the one file a person checks against SHA256SUMS also pins the
# tarball it downloads. release.yml runs it; tests/test-guided-install.sh checks it.
#
#   tools/pin-installer.sh vX.Y.Z <tarball sha256> <installer in> <installer out>
set -euo pipefail
[[ $# == 4 ]] || { echo "usage: $0 vX.Y.Z SHA256 IN OUT" >&2; exit 2; }
tag=$1 sha=$2 in=$3 out=$4
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "$0: '$tag' isn't vX.Y.Z" >&2; exit 1; }
[[ $sha =~ ^[0-9a-f]{64}$ ]] || { echo "$0: '$sha' isn't a sha256" >&2; exit 1; }
# Exactly one of each empty line, so a changed installer can't leave either unpinned
for v in PINNED_VERSION PINNED_SHA256; do
  [[ $(grep -cx "$v=\"\"" "$in") == 1 ]] || { echo "$0: $in hasn't exactly one empty $v=\"\" line" >&2; exit 1; }
done
sed -e "s/^PINNED_VERSION=\"\"\$/PINNED_VERSION=\"$tag\"/" -e "s/^PINNED_SHA256=\"\"\$/PINNED_SHA256=\"$sha\"/" \
  "$in" > "$out"
if ! grep -qx "PINNED_VERSION=\"$tag\"" "$out" || ! grep -qx "PINNED_SHA256=\"$sha\"" "$out"; then
  echo "$0: $out isn't pinned" >&2; exit 1
fi
chmod 0755 "$out"
echo "$out: pinned to $tag, tarball sha256 $sha"
