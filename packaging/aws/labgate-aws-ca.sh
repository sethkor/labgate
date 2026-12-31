#!/usr/bin/env bash
# The AWS gateway's CA and its certificate renewal (docs/aws.md). Run it where you keep the CA's key, somewhere you
# trust more than the gateway: your own machine, or a cron job on a Proxmox node. Needs OpenSSL 3 and ssh.
#
#   labgate-aws-ca.sh init <dir>                     make the CA once: <dir>/ca.key (0600) and <dir>/ca.crt, the
#                                                    certificate IAM Roles Anywhere's trust anchor takes
#   labgate-aws-ca.sh renew <dir> <ssh destination>  a fresh key pair on the gateway, its certificate signed here
#                                                    for 24 hours and installed there
#
# renew logs in with the gateway's aws-renew key (role aws-renew: it can only ask for a CSR and install a
# certificate). The gateway makes a new private key each time and sends only its CSR; the key never leaves the gateway.
# Only the CSR's public key is used: the certificate's subject, lifetime and extensions are set here, never read from
# the CSR. The CA and the gateway's keys are ECDSA P-384, signed with SHA-384. A CA that an older labgate made (up to
# 0.15.2: P-256, SHA-256) works as it did, with P-256 keys on the gateway (docs/aws.md says how to replace it).
# Run renew at least twice a day (every 6 hours is a good choice), so a missed run or two never lets the certificate
# expire:
#   0 */6 * * *  /usr/local/sbin/labgate-aws-ca.sh renew /root/labgate-aws-ca labgate-aws-renew
set -euo pipefail

CA_CN=labgate-aws-ca
CERT_CN=labgate-aws
CA_DAYS=3650
CERT_DAYS=1
MAX_CSR=8192
SSH=${LABGATE_AWS_SSH:-ssh}   # tests put a stand-in here

die() { echo "labgate-aws-ca.sh: $*" >&2; exit 1; }
usage() { sed -n '5,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# curve_of FILE: the curve of the public key (PEM) in FILE, as openssl names it: prime256v1 (P-256), secp384r1
# (P-384); nothing for another kind of key
curve_of() { openssl pkey -pubin -in "$1" -noout -text | sed -n 's/^ASN1 OID: //p'; }

init() {
  local dir=$1
  [[ ! -e $dir/ca.key && ! -e $dir/ca.crt ]] || die "$dir already has a CA: never replaced (delete both files for a new one)"
  mkdir -p "$dir"
  chmod 0700 "$dir"
  (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve \
     -out "$dir/ca.key")
  local cfg
  cfg=$(mktemp)
  # Only what's here goes in: no system openssl.cnf default adds a field
  printf '%s\n' '[req]' 'distinguished_name = dn' 'x509_extensions = ext' 'prompt = no' '[dn]' "CN = $CA_CN" \
    '[ext]' 'basicConstraints = critical,CA:true,pathlen:0' 'keyUsage = critical,keyCertSign,cRLSign' \
    'subjectKeyIdentifier = hash' > "$cfg"
  openssl req -new -x509 -config "$cfg" -key "$dir/ca.key" -sha384 -days "$CA_DAYS" -out "$dir/ca.crt"
  rm -f "$cfg"
  chmod 0644 "$dir/ca.crt"
  echo "labgate-aws-ca.sh: made $dir/ca.key and $dir/ca.crt; the trust anchor takes ca.crt (docs/aws.md)"
}

renew() {
  local dir=$1 dest=$2 serial curve=prime256v1 digest=sha256 older=""
  local -a ask=(csr)
  [[ -f $dir/ca.key && -f $dir/ca.crt ]] || die "no CA in $dir: labgate-aws-ca.sh init $dir first"
  work=$(mktemp -d)   # global: the EXIT trap runs after renew has returned
  trap 'rm -rf "$work"' EXIT
  # The gateway's key is the CA's kind: P-384 for a P-384 CA. With an older CA nothing changes, the words sent included
  openssl x509 -in "$dir/ca.crt" -noout -pubkey > "$work/ca.pub" || die "$dir/ca.crt isn't a certificate"
  if [[ $(curve_of "$work/ca.pub") == secp384r1 ]]; then
    curve=secp384r1 digest=sha384 ask=(csr p384)
    older=" (labgate 0.15.2 and older can't make a P-384 key: upgrade the gateway, then run its install-aws.sh again)"
  fi
  # One CSR, from a fresh key the gateway just made
  "$SSH" -o BatchMode=yes "$dest" "${ask[@]}" | head -c $((MAX_CSR + 1)) > "$work/csr" || die "$dest: csr failed$older"
  (( $(wc -c < "$work/csr") <= MAX_CSR )) || die "the CSR is over $MAX_CSR bytes"
  [[ $(grep -c -- '-----BEGIN' "$work/csr") == 1 ]] || die "$dest didn't send one CSR"   # and openssl req reads it
  openssl req -in "$work/csr" -noout -verify >/dev/null 2>&1 || die "the CSR's self-signature doesn't verify"
  openssl req -in "$work/csr" -noout -pubkey > "$work/pub.pem" || die "no public key in the CSR"
  [[ $(curve_of "$work/pub.pem") == "$curve" ]] || die "the CSR's key isn't ECDSA on $curve, as asked"
  # Every field from here on is set here: the CSR's subject, extensions and attributes are never read
  printf '%s\n' 'basicConstraints = critical,CA:FALSE' 'keyUsage = critical,digitalSignature' \
    'extendedKeyUsage = clientAuth' 'subjectKeyIdentifier = hash' 'authorityKeyIdentifier = keyid:always' > "$work/ext"
  serial=$(openssl rand -hex 16)
  serial=$(printf '%x' $(( 0x${serial:0:1} & 7 )))${serial:1}   # positive
  openssl x509 -new -force_pubkey "$work/pub.pem" -subj "/CN=$CERT_CN" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
    -set_serial "0x$serial" -days "$CERT_DAYS" -extfile "$work/ext" "-$digest" -out "$work/cert.pem" 2>"$work/err" \
    || die "signing failed: $(head -c 300 "$work/err")"
  openssl verify -no-CApath -no-CAstore -CAfile "$dir/ca.crt" -purpose sslclient "$work/cert.pem" >/dev/null \
    || die "the new certificate doesn't verify against the CA"
  # quiet when it works, so cron mails only a failure
  "$SSH" -o BatchMode=yes "$dest" install < "$work/cert.pem" > /dev/null || die "$dest: install failed"
}

case ${1:-} in
  init)  [[ $# == 2 ]] || usage; init "$2" ;;
  renew) [[ $# == 3 ]] || usage; renew "$2" "$3" ;;
  *)     usage ;;
esac
