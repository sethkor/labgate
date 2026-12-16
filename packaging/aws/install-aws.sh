#!/usr/bin/env bash
# Turns a labgate gateway into an AWS gateway (docs/aws.md): installs the AWS CLI v2 and IAM Roles Anywhere's
# aws_signing_helper, each pinned by version and SHA-256, and the aws plugin (packaging/aws/aws.py) at
# /etc/labgate/lib/plugins/aws.py. Run as root, from the unpacked release, after install.sh, on a gateway of its own
# (never the one with your device keys). Run it again after every labgate upgrade: install.sh leaves lib/plugins/
# alone, so this is what updates the plugin. Downloads only what isn't installed at the pinned version already.
#
#   sudo packaging/aws/install-aws.sh
#
# x86-64 Linux only for now. The guest needs 512 MB of memory: two AWS CLI processes (the plugin runs at most two
# calls at once) don't fit in 256 MB.
set -euo pipefail

# Pinned. A new version is a change here, with its SHA-256 from the vendor's page:
# - the CLI: github.com/aws/aws-cli/blob/v2/CHANGELOG.rst; the zip's SHA-256 as downloaded from awscli.amazonaws.com,
#   whose .sig verifies against AWS's CLI key (docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)
# - the helper: the SHA-256 the Roles Anywhere credential helper page lists for Linux x86-64 (Amzn2023 build: glibc
#   2.34 or later, Debian 12 and 13 have it)
AWS_CLI_VERSION=2.42.7
AWS_CLI_SHA256=cee18910517b04198a454cc23c52c17181974f90f22a04b02b7d01d7935227ec
HELPER_VERSION=1.8.6
HELPER_SHA256=3553fdc515e5682541a9ebdd37031ec7f461169aa13ccbb6fbd5b7259644113d

# Where things go: the defaults are the gateway's (tests set these)
LABGATE_DIR=${LABGATE_DIR:-/etc/labgate}
BIN_DIR=${BIN_DIR:-/usr/local/bin}
CLI_DIR=${CLI_DIR:-/usr/local/aws-cli}
MIN_MEMORY_MB=512

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
die() { echo "install-aws.sh: $*" >&2; exit 1; }

[[ $# == 0 ]] || die "takes no arguments (docs/aws.md)"
[[ $(id -u) == 0 ]] || die "run it as root"
[[ $(uname -m) == x86_64 ]] || die "x86-64 only for now (this is $(uname -m))"
[[ -x $LABGATE_DIR/labgate-api && -d $LABGATE_DIR/lib/plugins ]] \
  || die "no labgate in $LABGATE_DIR: run install.sh first"
[[ -f $here/aws.py ]] || die "no aws.py beside this script: run it from the unpacked release"

mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
if [[ -r /sys/fs/cgroup/memory.max && $(cat /sys/fs/cgroup/memory.max) =~ ^[0-9]+$ ]]; then
  cg_kb=$(( $(cat /sys/fs/cgroup/memory.max) / 1024 ))
  (( cg_kb < mem_kb )) && mem_kb=$cg_kb
fi
if (( mem_kb > 0 && mem_kb < MIN_MEMORY_MB * 1024 - 32 * 1024 )); then
  echo "install-aws.sh: WARNING: $(( mem_kb / 1024 )) MB of memory; the AWS CLI needs about $MIN_MEMORY_MB MB" >&2
fi

missing=()
for tool in curl unzip openssl; do command -v "$tool" >/dev/null || missing+=("$tool"); done
if (( ${#missing[@]} )); then
  echo "install-aws.sh: installing ${missing[*]}"
  apt-get update -q
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends ca-certificates "${missing[@]}"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() {  # fetch <url> <sha256> <file>: downloaded over https, then refused unless its SHA-256 is the pinned one
  curl -fsSL --proto '=https' --tlsv1.2 -o "$3" "$1" || die "couldn't download $1"
  echo "$2  $3" | sha256sum -c --quiet - >/dev/null 2>&1 \
    || die "$1: its SHA-256 isn't the pinned one ($2): nothing installed"
}

if [[ $("$BIN_DIR/aws" --version 2>/dev/null) == "aws-cli/$AWS_CLI_VERSION "* ]]; then
  echo "install-aws.sh: AWS CLI $AWS_CLI_VERSION already installed"
else
  fetch "https://awscli.amazonaws.com/awscli-exe-linux-x86_64-$AWS_CLI_VERSION.zip" "$AWS_CLI_SHA256" "$work/awscli.zip"
  unzip -q "$work/awscli.zip" -d "$work"
  "$work/aws/install" --update --install-dir "$CLI_DIR" --bin-dir "$BIN_DIR" >/dev/null
  echo "install-aws.sh: AWS CLI $AWS_CLI_VERSION installed"
fi

if [[ $("$BIN_DIR/aws_signing_helper" version 2>/dev/null) == "$HELPER_VERSION" ]]; then
  echo "install-aws.sh: aws_signing_helper $HELPER_VERSION already installed"
else
  fetch "https://rolesanywhere.amazonaws.com/releases/$HELPER_VERSION/X86_64/Linux/Amzn2023/aws_signing_helper" \
    "$HELPER_SHA256" "$work/aws_signing_helper"
  install -m 0755 -o root -g root "$work/aws_signing_helper" "$BIN_DIR/aws_signing_helper"
  echo "install-aws.sh: aws_signing_helper $HELPER_VERSION installed"
fi

install -m 0644 -o root -g root "$here/aws.py" "$LABGATE_DIR/lib/plugins/aws.py"
# aws is opt-in: the instance's targets file names it (install.sh writes none)
if [[ ! -e $LABGATE_DIR/targets ]]; then
  echo aws > "$LABGATE_DIR/targets"
  chmod 0644 "$LABGATE_DIR/targets"
elif ! grep -qw aws "$LABGATE_DIR/targets"; then
  echo "install-aws.sh: WARNING: $LABGATE_DIR/targets doesn't name aws: aws calls are refused until it does" >&2
fi
echo "install-aws.sh: the aws plugin installed at $LABGATE_DIR/lib/plugins/aws.py; next: docs/aws.md"
