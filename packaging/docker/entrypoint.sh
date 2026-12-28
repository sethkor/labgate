#!/usr/bin/env bash
# The labgate container's entrypoint, run as root at every start: the release's own install.sh, as on any other machine,
# then labgate-container, which runs sshd and the scheduled jobs. So a new image upgrades the gateway exactly as a new
# release's install.sh does: labgate.yaml is checked, and its lines that would start to matter are commented out.
#
# What must outlive the container is on two volumes: /etc/labgate (labgate.yaml, plugins, Slack webhooks, and here the
# SSH host key) and /var/lib/labgate (the device keys and the gateway's state). Your files come from /files,
# mounted read-only: authorized_keys, and labgate.yaml, slack-webhook and slack-webhook-routine if you keep them there.
#
# LABGATE_TRY=1 is for trying it out: no volumes needed, and keys without from= are taken.
set -euo pipefail

die() { echo "labgate: $*" >&2; exit 1; }

IN=/files
keys=${LABGATE_KEYS:-$IN/authorized_keys} config=${LABGATE_CONFIG:-$IN/labgate.yaml}   # docker run -e, if elsewhere
args=(--no-auto-updates --keys "$keys")

case ${LABGATE_TRY:-0} in
  1)
    cat >&2 <<'WARN'
************************************************************************************************
* labgate TRY-ONLY: LABGATE_TRY=1. SSH keys work from any address, and nothing is kept without *
* volumes. Use test credentials, and see docs/docker.md to run it for real.                    *
************************************************************************************************
WARN
    args+=(--allow-any-source) ;;
  0)
    for d in /etc/labgate /var/lib/labgate; do
      mountpoint -q "$d" || die "$d isn't on a volume, so your settings and device keys would go with this container:" \
        "mount one there (docs/docker.md)"
    done ;;
  *) die "LABGATE_TRY is 1 (trying it out) or 0" ;;
esac

[[ -r $keys ]] || die "mount your authorized_keys at $keys (docs/docker.md)"
[[ ! -e $config ]] || args+=(--config "$config")
[[ ! -e $IN/slack-webhook ]] || args+=(--slack-webhook "$IN/slack-webhook")
[[ ! -e $IN/slack-webhook-routine ]] || args+=(--slack-routine-webhook "$IN/slack-webhook-routine")

# One SSH host key, made at the first start and kept on the volume, so clients still know the gateway after an upgrade
# (never in the image: everyone who has the image would have it)
install -d -m 0755 -o root -g root /etc/labgate
install -d -m 0700 -o root -g root /etc/labgate/ssh
host_key=/etc/labgate/ssh/ssh_host_ed25519_key
[[ -s $host_key ]] || { rm -f "$host_key" "$host_key.pub"; ssh-keygen -q -t ed25519 -N '' -C labgate -f "$host_key"; }

/usr/src/labgate/install.sh "${args[@]}"
[[ ${LABGATE_TRY:-0} == 1 ]] || /usr/local/sbin/labgate-container --check-from "$keys"
echo "labgate: this gateway's SSH host key is $(ssh-keygen -lf "$host_key")"
exec /usr/local/sbin/labgate-container
