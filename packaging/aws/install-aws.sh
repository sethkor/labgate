#!/usr/bin/env bash
# Turns a labgate gateway into an AWS gateway (docs/aws.md): installs the AWS CLI v2 and IAM Roles Anywhere's
# aws_signing_helper, each pinned by version and SHA-256, the aws plugin (packaging/aws/aws.py) at
# /etc/labgate/lib/plugins/aws.py, and labgate-actions.timer (the certificate check that posts a warning). Run as
# root, from the unpacked release, after install.sh, on a gateway of its own (never the one with your device keys).
# Run it again after every labgate upgrade: install.sh leaves lib/plugins/ alone, so this is what updates the plugin.
# Downloads only what isn't installed at the pinned version already.
#
#   sudo packaging/aws/install-aws.sh
#
# x86-64 or arm64 (aarch64) Linux. The guest needs 512 MB of memory: two AWS CLI processes (the plugin runs at most two
# calls at once) don't fit in 256 MB.
set -euo pipefail

# Pinned. A new version is a change here, with each SHA-256 from the vendor:
# - the CLI: github.com/aws/aws-cli/blob/v2/CHANGELOG.rst; each zip's SHA-256 as downloaded from awscli.amazonaws.com,
#   whose .sig verifies against AWS's CLI key (docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)
# - the helper: the SHA-256s the Roles Anywhere credential helper page lists for Linux x86-64 and Aarch64
#   (docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html; Amzn2023 builds: glibc 2.34 or
#   later, Debian 12 and 13 have it)
AWS_CLI_VERSION=2.42.7
AWS_CLI_SHA256_X86_64=cee18910517b04198a454cc23c52c17181974f90f22a04b02b7d01d7935227ec
AWS_CLI_SHA256_AARCH64=6258377c4517a9c8faee3df3402f3b7573288576be32676cebf84faa6720dc73
HELPER_VERSION=1.8.7
HELPER_SHA256_X86_64=f11193c03ec71aec6f0f7523b734ba8d439f7c85dc09fa77011ea5e67ae33061
HELPER_SHA256_AARCH64=d2af61935d63be1b3d1d5cb17421b5d7e8ae4d40de01a257620846272cfb6bad

# Where things go: the defaults are the gateway's (tests set these)
LABGATE_DIR=${LABGATE_DIR:-/etc/labgate}
BIN_DIR=${BIN_DIR:-/usr/local/bin}
CLI_DIR=${CLI_DIR:-/usr/local/aws-cli}
UNIT_DIR=${UNIT_DIR:-/etc/systemd/system}
SYSTEMD_RUN=${SYSTEMD_RUN:-/run/systemd/system}
MIN_MEMORY_MB=512

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
die() { echo "install-aws.sh: $*" >&2; exit 1; }

[[ $# == 0 ]] || die "takes no arguments (docs/aws.md)"
[[ $(id -u) == 0 ]] || die "run it as root"
case $(uname -m) in
  x86_64) cli_arch=x86_64 helper_arch=X86_64 cli_sha=$AWS_CLI_SHA256_X86_64 helper_sha=$HELPER_SHA256_X86_64 ;;
  aarch64) cli_arch=aarch64 helper_arch=Aarch64 cli_sha=$AWS_CLI_SHA256_AARCH64 helper_sha=$HELPER_SHA256_AARCH64 ;;
  *) die "x86-64 or arm64 (aarch64) only (this is $(uname -m))" ;;
esac
[[ -x $LABGATE_DIR/labgate-api && -d $LABGATE_DIR/lib/plugins ]] \
  || die "no labgate in $LABGATE_DIR: run install.sh first"
[[ -f $here/aws.py ]] || die "no aws.py beside this script: run it from the unpacked release"

# An AWS gateway has no device targets (docs/aws.md). Refused here rather than writing a targets file naming only
# aws, which would quietly turn this gateway's device targets off.
if [[ -f $LABGATE_DIR/labgate.yaml ]]; then
  devices=$(python3 -I - "$LABGATE_DIR/lib" "$LABGATE_DIR/labgate.yaml" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
from labgate import config
path = sys.argv[2]
try:   # a bad file says why in one line, as install.sh's conf_paths does, not with a traceback
    with open(path, encoding="utf-8") as f:
        text = f.read(config.MAX_BYTES + 1)
    if len(text.encode()) > config.MAX_BYTES:
        raise config.ConfigError(f"{path}: over {config.MAX_BYTES // 1024} KiB")
    cfg = config.parse(text, path, later=True)
except (OSError, UnicodeDecodeError) as e:
    sys.exit(f"install-aws.sh: {path}: can't be read ({type(e).__name__})")
except config.ConfigError as e:
    sys.exit(f"install-aws.sh: {e}")
print(" ".join(n for n, t in cfg.targets.items() if t.urls))
PY
) || die "$LABGATE_DIR/labgate.yaml can't be read (above): nothing installed"
  [[ -z $devices ]] || die "$LABGATE_DIR/labgate.yaml has device targets ($devices): an AWS gateway is a" \
    "labgate of its own, with no device targets (docs/aws.md): nothing installed"
fi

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
  fetch "https://awscli.amazonaws.com/awscli-exe-linux-$cli_arch-$AWS_CLI_VERSION.zip" "$cli_sha" "$work/awscli.zip"
  unzip -q "$work/awscli.zip" -d "$work"
  "$work/aws/install" --update --install-dir "$CLI_DIR" --bin-dir "$BIN_DIR" >/dev/null
  echo "install-aws.sh: AWS CLI $AWS_CLI_VERSION installed"
fi

if [[ $("$BIN_DIR/aws_signing_helper" version 2>/dev/null) == "$HELPER_VERSION" ]]; then
  echo "install-aws.sh: aws_signing_helper $HELPER_VERSION already installed"
else
  fetch "https://rolesanywhere.amazonaws.com/releases/$HELPER_VERSION/$helper_arch/Linux/Amzn2023/aws_signing_helper" \
    "$helper_sha" "$work/aws_signing_helper"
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

# The actions timer: the certificate check, which posts a warning while the certificate is close to expiring
for unit in labgate-actions.service labgate-actions.timer; do
  install -m 0644 -o root -g root "$here/$unit" "$UNIT_DIR/$unit"
done
if [[ -d $SYSTEMD_RUN ]]; then
  systemctl daemon-reload
  systemctl enable --now labgate-actions.timer
else
  echo "install-aws.sh: WARNING: no systemd running: run labgate-api --actions as labgate every 15 minutes yourself" >&2
fi
echo "install-aws.sh: the aws plugin installed at $LABGATE_DIR/lib/plugins/aws.py; next: docs/aws.md"
