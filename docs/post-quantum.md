# Post-quantum status

A large enough quantum computer could break most of the public-key cryptography in use today. Nobody is known to have
one. But the US standards body, NIST, [now asks everyone to move](https://csrc.nist.gov/projects/crypto-transitions) to
new, "post-quantum" algorithms, and to drop the shorter elliptic-curve keys first, which include Ed25519 and P-256.
This page says where labgate stands, as of 31 December 2026.

**In short:** nothing is urgent. Keep your computers and the gateway up to date, make any new SSH key with
`ssh-keygen -t ecdsa -b 384`, and replace Ed25519 keys when you next change them.

There are two different dangers:

- **Someone records your traffic now and reads it years later.** This is about how a connection agrees on its secret key
  (the *key exchange*), and it's why that part comes first.
- **Someone pretends to be you, your gateway or labgate's maintainer.** This is about keys and signatures. It needs a
  quantum computer at the time of the attack, so an old recording is no use.

## What's covered

| Part | Post-quantum? | What decides it |
|---|---|---|
| SSH to the gateway: key exchange | **Yes,** between OpenSSH 9.0 or later at both ends | Your OpenSSH and the gateway's. labgate leaves OpenSSH's defaults alone |
| SSH keys: the agent's, yours, the gateway's own | **Not with the usual kinds of key** | The kind of key ([below](#ssh-keys)) |
| The gateway to your devices (HTTPS): key exchange | **Depends on the device** | The device, and the gateway's OpenSSL: 3.5 or later can do it (Debian 13), earlier can't (Debian 12, Ubuntu 24.04) |
| Your devices' certificates | **No,** as a rule | The device's maker, or your own certificate authority |
| The [AWS plugin](aws.md)'s certificates | **No** | labgate |
| Release tags | **No:** signed with an Ed25519 key up to 0.16.0, and an RSA-4096 key after it ([the change](verify-release.md#the-release-key-changes-after-0160)) | labgate |
| Release files | **No** | [Sigstore](https://www.sigstore.dev/), which signs their build record ([how to check it](verify-release.md)) |

So a recording of your SSH connections to the gateway stays unreadable. A recording of the gateway's HTTPS connections
to a device that isn't post-quantum doesn't: whoever made it on your home network could one day read the device's API
key from it. If that worries you, replace those API keys now and then: one you've replaced is worthless.
[Which of your devices are post-quantum](#check-your-devices) is below.

## Check your own connection

On the agent's computer, or yours (`labgate` is the name in your `~/.ssh/config`; `labgate@` and the gateway's DNS name
or IP address works too):

```sh
ssh -v labgate help 2>&1 | grep 'kex: algorithm'
```

| It says | Meaning |
|---|---|
| `mlkem768x25519-sha256` | Post-quantum, with the algorithm NIST standardised (ML-KEM). OpenSSH's first choice since 10.0 |
| `sntrup761x25519-sha512`, with or without `@openssh.com` | Post-quantum too, with an algorithm that isn't a NIST standard. OpenSSH's first choice from 9.0 to 9.9, such as Debian 12's and Ubuntu 24.04's |
| Anything else, such as `curve25519-sha256` | Not post-quantum: one end is too old. Update it |

## Check your devices

`ssh labgate check` ends each device's certificate line with the TLS version the gateway and the device agreed on:

```
cert  unifi.home.arpa:443: ok, expires Tue 02 Mar 2027 (60 days); TLS 1.3
```

| It says | Meaning |
|---|---|
| `TLS 1.2`, whatever comes after it | Not post-quantum: only TLS 1.3 can be. Look for an update for the device |
| `TLS 1.3` | It may be. The key exchange decides, and most gateways can't show it here: that needs Python 3.15, which is newer than Debian 13's and Ubuntu 26.04's |
| `TLS 1.3, key exchange X25519MLKEM768`, or another name with `MLKEM` in it | Post-quantum |
| `TLS 1.3, key exchange` and any other name, such as `x25519` | Not post-quantum: the device or the gateway's OpenSSL is too old |

When it doesn't show the key exchange, ask OpenSSL. Run this on the gateway, since the answer depends on its OpenSSL too,
with your device's name and port:

```sh
openssl version
openssl s_client -connect unifi.home.arpa:443 -servername unifi.home.arpa </dev/null 2>/dev/null \
  | grep -E 'Negotiated TLS1.3 group|(Peer|Server) Temp Key'
```

A name with `MLKEM` in it means post-quantum. If OpenSSL is older than 3.5, no connection from that gateway is, whatever
the device can do.

### Require TLS 1.3

The gateway accepts TLS 1.2 or later, because some devices have nothing newer. For a device that `check` shows with TLS
1.3, you can refuse anything older. Add `min_tls: 1.3` to its target in `/etc/labgate/labgate.yaml`:

```yaml
targets:
  proxmox-ve:
    url: https://pve.home.arpa:8006
    min_tls: 1.3
```

Then run `ssh labgate check` again. If the device can't do TLS 1.3, every call to it fails before the gateway sends it
anything: take the line out again. With several Proxmox VE nodes, a call skips a node that can't. The `cert` lines and the
daily certificate check look only at the certificate, so they don't warn you about this.

This doesn't make a connection post-quantum by itself: TLS 1.3 has older key exchanges too. The line works on the devices
labgate supports itself, not on the GitHub or AWS plugin.

## SSH keys

How long you can rely on each kind, from
[NIST's page](https://csrc.nist.gov/projects/crypto-transitions), read on 31 December 2026
([its words](admin-keys.md#nists-dates), and why older papers say otherwise). The dates are made for US government
systems, not your home, but they're a good guide:

| Kind of key | Now | Later |
|---|---|---|
| Ed25519, P-256 | Deprecated: move off them | Not allowed after 2027 |
| P-384, and RSA with 3072 bits or more | Fine | Deprecated after 2028. NIST plans to stop allowing them after 2032 |

So, for a new key:

- **P-384 (`ssh-keygen -t ecdsa -b 384`) is what these pages recommend.** It works with every OpenSSH that labgate runs
  on.
- **RSA with 4096 bits (`ssh-keygen -t rsa -b 4096`),** if the program that holds the key can't do P-384. Some
  [password managers](admin-keys.md#keep-it-in-a-password-manager) hold only Ed25519 and RSA keys.
- **A security key (such as a YubiKey) is still a good place for your admin key,** though most make only Ed25519 or P-256
  keys: nobody can copy a key off it. [Where to keep the admin key](admin-keys.md#one-dedicated-key-per-gateway) compares
  the choices.
- **OpenSSH's post-quantum hybrids** join a post-quantum key to an ordinary one. They're the strongest choice, but
  **both** ends need a new enough OpenSSH (`ssh -V` says which you have). Debian 13 came with 10.0, so most gateways
  can't use one yet:

  | Make it with | Needs |
  |---|---|
  | `ssh-keygen -t mldsa87-p384` | OpenSSH 10.7 or later |
  | `ssh-keygen -t mldsa44-ed25519` | OpenSSH 10.6 or later |

  Keep a P-384 key on the gateway as well until you've seen the new one work.

**Already have Ed25519 keys?** They keep working, and labgate has no plan to refuse them. Replace them when it suits
you, [one at a time](admin-keys.md#rotation). `ssh labgate check` says which ones to replace, by their line in the
gateway's `authorized_keys` and their role:

```
ssh keys to replace by the end of 2027: line 2 (agent) Ed25519. They still work; NIST disallows these kinds after that (docs/post-quantum.md)
```

It lists Ed25519 and P-256 keys there, and warns about a DSA key, an RSA key under 3072 bits or an RSA key it can't read.
It leaves out security keys (`sk-…`), and doesn't look at the gateway's own host keys. It says nothing when there's
nothing to replace, and also when that file, `/etc/ssh/authorized_keys/labgate`, isn't there because you keep the keys
somewhere else.

**The gateway's own key** changes in steps, so no computer gets a changed-key warning: [how](host-keys.md). That page
also has the setting that allows only post-quantum connections.

**P-384 and RSA are stopgaps.** A quantum computer would break them too.
