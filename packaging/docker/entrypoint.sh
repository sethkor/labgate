#!/usr/bin/env bash
# The labgate container's entrypoint, run as root at every start: the release's own install.sh, as on any other machine,
# then labgate-container, which runs sshd and the scheduled jobs. So a new image upgrades the gateway exactly as a new
# release's install.sh does: labgate.yaml is checked, and its lines that would start to matter are commented out.
#
# What must outlive the container is on two volumes: /etc/labgate (labgate.yaml, plugins, Slack webhooks, and here the
# SSH host key) and /var/lib/labgate (the device keys and the gateway's state). Your files come from /files,
# mounted read-only: authorized_keys, and labgate.yaml, slack-webhook and slack-webhook-routine if you keep them there.
#
# LABGATE_TRY=1 is for trying it out: no volumes needed, keys without from= are taken, and DSA and short
# RSA keys only get a warning.
set -euo pipefail

die() { echo "labgate: $*" >&2; exit 1; }

IN=/files
keys=${LABGATE_KEYS:-$IN/authorized_keys} config=${LABGATE_CONFIG:-$IN/labgate.yaml}   # docker run -e, if elsewhere
args=(--no-auto-updates --keys "$keys") any=()

case ${LABGATE_TRY:-0} in
  1)
    cat >&2 <<'WARN'
************************************************************************************************
* labgate TRY-ONLY: LABGATE_TRY=1. SSH keys work from any address, and nothing is kept without *
* volumes. Use test credentials, and see docs/docker.md to run it for real.                    *
************************************************************************************************
WARN
    any=(--allow-any-source) ;;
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

# The SSH host key, made at the first start and kept on the volume, so clients still know the gateway after an upgrade
# (never in the image: everyone who has the image would have it). A new gateway gets a P-384 one. Every key that's there
# is used and none is replaced: gateways made by 0.15.2 and earlier have an Ed25519 one, which their clients know
ssh_dir=/etc/labgate/ssh
install -d -m 0755 -o root -g root /etc/labgate
install -d -m 0700 -o root -g root "$ssh_dir"
host_keys=()
for f in "$ssh_dir"/ssh_host_*_key; do [[ ! -s $f ]] || host_keys+=("$f"); done
# DSA and short RSA keys are refused, as install.sh does anywhere, but for one that's in use already: the keys file of the
# last start that worked is kept on the volume, and put back where install.sh looks. A gateway from 0.15.2 or earlier has
# no such copy at its first start with a newer image, so that start only warns, about any key in the file: it can't tell which
# ones worked before, and an upgrade must shut out none of those. A new gateway given host keys before its first start looks
# the same, and gets the same: refusing there could lock out an older gateway (docs/docker.md).
# The mark tells a new gateway from one of those: it's there from the first start until one works. Trying it out
# (LABGATE_TRY=1) only warns, too, but leaves the mark: a key it took isn't in use on a real gateway
accepted=$ssh_dir/accepted-keys unfinished=$ssh_dir/first-start-unfinished old=()
# The copy is taken before the checks. The file must still be the same after them, so only keys that were checked are kept
install -m 0600 -o root -g root "$keys" "$accepted.new"
if [[ ! -e $accepted ]] && (( ! ${#host_keys[@]} )); then : > "$unfinished"; fi
if [[ ${LABGATE_TRY:-0} == 1 ]]; then
  old=(--allow-old-keys)
elif [[ -e $accepted ]]; then
  install -d -m 0755 -o root -g root /etc/ssh/authorized_keys
  install -m 0644 -o root -g root "$accepted" /etc/ssh/authorized_keys/labgate
elif [[ ! -e $unfinished ]]; then
  old=(--allow-old-keys)
fi
/usr/src/labgate/install.sh --check-keys --keys "$keys" ${any[@]+"${any[@]}"} ${old[@]+"${old[@]}"} >&2 ||
  die "your keys file was refused: the reason is above. If it's a DSA or short RSA key, make a new key:" \
    "--allow-old-keys isn't an option in Docker (docs/docker.md)"
if (( ! ${#host_keys[@]} )); then
  host_keys=("$ssh_dir/ssh_host_ecdsa_key")
  rm -f "${host_keys[0]}" "${host_keys[0]}.pub"
  ssh-keygen -q -t ecdsa -b 384 -N '' -C labgate -f "${host_keys[0]}"
fi
printf 'HostKey %s\n' "${host_keys[@]}" > /etc/ssh/sshd_config.d/10-labgate-host-key.conf

/usr/src/labgate/install.sh "${args[@]}" ${any[@]+"${any[@]}"} ${old[@]+"${old[@]}"}
if [[ ${LABGATE_TRY:-0} != 1 ]]; then
  /usr/local/sbin/labgate-container --check-from "$keys"
  cmp -s "$keys" "$accepted.new" ||
    die "your keys file changed while labgate was starting, so not all of it was checked: start it again"
  mv -f "$accepted.new" "$accepted"
  rm -f "$unfinished"
fi
for f in "${host_keys[@]}"; do echo "labgate: this gateway's SSH host key is $(ssh-keygen -lf "$f")"; done
exec /usr/local/sbin/labgate-container
