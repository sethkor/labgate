#!/usr/bin/env bash
# The try-only container's entrypoint: a warning, fresh host keys, the mounted keys checked and installed, a mounted
# labgate.yaml (if any) put in place as root's, then sshd in the foreground. TRY-ONLY: see the Dockerfile's header.
set -euo pipefail
cat >&2 <<'WARN'
************************************************************************************************
* labgate TRY-ONLY container. Anyone who can run `docker` on this machine can read its device  *
* keys. For real use install it on a dedicated guest: README.md, "Install".                    *
************************************************************************************************
WARN
# LABGATE_KEYS and LABGATE_CONFIG (docker run -e): where the two files are mounted, if not at these paths
keys=${LABGATE_KEYS:-/run/labgate/authorized_keys}
[[ -r $keys ]] || { echo "labgate: mount your authorized_keys at $keys (see README.md, Try it)" >&2; exit 1; }
ssh-keygen -A >/dev/null
/usr/src/labgate/install.sh --keys-only --allow-any-source --keys "$keys"
# A bind-mounted file keeps the host's owner, which labgate.yaml mustn't have: copied in as root 0644 instead. The
# CLI checks it at every call (a bad one refuses every call, naming the line).
config=${LABGATE_CONFIG:-/run/labgate/labgate.yaml}
if [[ -r $config ]]; then
  install -m 0644 -o root -g root "$config" /etc/labgate/labgate.yaml
  echo "labgate: $config installed as /etc/labgate/labgate.yaml" >&2
fi
install -d -m 0755 /run/sshd
exec /usr/sbin/sshd -D -e
