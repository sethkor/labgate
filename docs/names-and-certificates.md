# Names and certificates

labgate verifies every device it calls: the certificate's chain against the system's CA store, and its name against
the URL in `labgate.yaml`. That works without exceptions only when each device has a name and a certificate for that
name that a CA in that store signed: a public CA, or a private CA you add to it. This page covers the choices for
internal names, and one way to get publicly-trusted certificates without publishing addresses or making devices
reachable from the internet.

The examples in this repository use `home.arpa` names (`unifi.home.arpa`, `gw.home.arpa`). Replace them with yours.

## Options for internal names

| Option | Cost | Publicly-trusted certificates |
|---|---|---|
| **`home.arpa`** ([RFC 8375](https://www.rfc-editor.org/rfc/rfc8375), reserved for home networks) | Free; nothing to register | **No.** No public CA issues certificates for it, so each device needs a certificate from a [private CA](#a-private-ca) the gateway trusts |
| **`.internal`** (reserved by ICANN in 2024 for private use) | Free; nothing to register | **No**, as for `home.arpa` |
| **A domain you've registered**, with a subdomain (`lab.example.com`) or the apex for internal hosts | A registration fee | **Yes**, through the DNS-01 challenge below |

A made-up suffix (`.lan`, `.home`) gets neither: it isn't reserved, it can collide with a real top-level domain, and
no public CA will issue for it. `.local` is reserved, but for multicast DNS
([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762)), not for names in your DNS server.

## A private CA

With `home.arpa` or `.internal` names, or for a device that can't take an ACME certificate, sign the device's
certificate with a CA of your own and add that CA to the gateway's system trust store. On Debian or Ubuntu, copy its
certificate (PEM, with a `.crt` suffix) to `/usr/local/share/ca-certificates/` and run `update-ca-certificates`.
labgate has no CA setting of its own: it uses the system store.

A CA in the system store is trusted for every name, by everything on the gateway that uses that store. Prefer a
name-constrained CA: one whose certificate carries a Name Constraints extension that permits only your internal
domain and excludes every IP address. A constraint on DNS names alone leaves IP addresses unconstrained
(RFC 5280's [name constraints](https://www.rfc-editor.org/rfc/rfc5280) apply only to the name types they list), and
labgate accepts IP-address URLs, so exclude all of IPv4 and IPv6 too. With OpenSSL, in the CA certificate's
extensions:

```
nameConstraints = critical, permitted;DNS:home.arpa, excluded;IP:0.0.0.0/0.0.0.0, excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0
```

A client that checks the constraint then refuses anything the CA signs for another name or for any address. The
constraint is part of the CA's own certificate, set when the CA is made: a CA you already have gets it only by being
reissued (and the new CA certificate installed where the old one was trusted). How to set the extension in other
tools is in their documentation. Keep the CA's key off the gateway.

UniFi Access is the one exception: its developer API port serves a certificate of its own, so its target takes a pin
(`cert_sha256`) instead (see [below](#why-it-matters-for-labgate)). A Frigate target can take one too, for the certificate Frigate makes
itself. No other target has a pin setting.

## The registered-domain approach

- **Internal names resolve only inside the LAN (split horizon).** The router's local DNS records answer for internal
  hosts. The public zone carries no A or AAAA records for them, so public DNS doesn't publish their addresses. The
  names themselves can still become public: through Certificate Transparency (below), through `_acme-challenge`
  records (while a challenge is live, or for good if they're CNAMEs into a challenge zone), and, if the zone is signed
  with DNSSEC, through zone walking: NSEC records list every name in the zone, and NSEC3's hashed names can be
  cracked offline for names that are easy to guess.
- **Devices get publicly-trusted certificates through ACME's DNS-01 challenge** (Let's Encrypt, or any ACME CA). The
  client proves control of the name by writing a `_acme-challenge` TXT record to the public zone. No inbound port is
  opened, and the device never has to be reachable from the internet.
  - Many devices and apps have an ACME client built in. For example, Proxmox VE's ACME support takes a DNS plugin for
    your provider, and Home Assistant has a Let's Encrypt add-on. Others can use a general client such as `acme.sh`
    or `certbot` with a DNS plugin, then install the certificate on the device.
  - These are examples only. Check your device's own documentation for how it takes a certificate and whether it
    renews it itself.
- **The DNS-01 credential can edit your zone.** A credential that isn't scoped can change any record, not only the
  challenge's: your MX records, or an A record that sends a public name elsewhere. Scope it as tightly as your DNS
  provider allows, for example to TXT records under `_acme-challenge.` only. **Never put it on the gateway**: the
  gateway holds device credentials, and a zone credential there would let anyone who takes it issue certificates for
  your names.
  - A built-in client (Proxmox VE's, the Home Assistant add-on) keeps the credential on each device, so taking any
    one device gets it. Prefer a credential per host that can answer only that host's challenge, for example a CNAME
    from each `_acme-challenge` name into a delegated challenge zone (acme-dns is one tool built for this), or one
    machine that renews every certificate and installs them on the devices.
  - Check your DNS provider's and your ACME client's documentation for the scoping and delegation they support.
- **Limit who may issue with CAA.** A CAA record ([RFC 8659](https://www.rfc-editor.org/rfc/rfc8659)) on your
  domain names the CAs allowed to issue for it. The `accounturi` and `validationmethods` parameters
  ([RFC 8657](https://www.rfc-editor.org/rfc/rfc8657)) can narrow that to given ACME accounts and to `dns-01`, for
  example `0 issue "<your CA's domain>; accounturi=<an account URL>; validationmethods=dns-01"`.
  - Each device whose built-in client has its own ACME account needs an `issue` record of its own naming that
    account; a CA issues if any record allows it. With one machine renewing every certificate, one record does.
  - `0 issuewild ";"` forbids wildcard certificates for the domain, if you use none.
  - CAA only helps against someone who can't edit it: a DNS-01 credential that can also change CAA records can
    change them first. Scope the credential so it can't.
  - Not every CA honours `accounturi` and `validationmethods`: check your CA's documentation.
- **Certificate Transparency logs every name.** Every publicly-trusted certificate is published in public CT logs, so
  each host name you put in one becomes public (its address doesn't). Pick names that say little.
- **Prefer a certificate per host for the devices the gateway calls, not a wildcard.** A wildcard certificate
  (`*.lab.example.com`) keeps the individual names out of CT logs, but every device that holds it holds the same key.
  Anyone who takes that key from one device, and can redirect traffic on your network, can pose as any other device
  to the gateway and collect the credential the gateway sends it.

## Why it matters for labgate

With a publicly-trusted certificate whose name matches its URL, the gateway verifies a device the normal way, by
chain and name. Nothing has to be pinned, and no `<NAME>_TLS_INSECURE` override is needed.

Pinning is for a device that can't present such a certificate. UniFi Access's developer API port (12445), for
example, serves a certificate of its own rather than the console's, so labgate pins its SHA-256 instead: your
console's own, in its target's `cert_sha256:` (no default; see the
[threat model](threat-model.md#trust-boundaries)). Read it from a machine you trust on the LAN, sending the name as
SNI (`-servername`) so the console shows the certificate it serves under that name:

```sh
openssl s_client -connect unifi.home.arpa:12445 -servername unifi.home.arpa </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

and paste the part after `=`. An IP address in a URL has the same problem: a public CA won't put a private address in
a certificate, so use a name.
