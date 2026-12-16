# labgate

[![CI](https://github.com/sethkor/labgate/actions/workflows/ci.yml/badge.svg)](https://github.com/sethkor/labgate/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sethkor/labgate/badge)](https://scorecard.dev/viewer/?uri=github.com/sethkor/labgate)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18202/badge)](https://www.bestpractices.dev/projects/18202)
[![Release](https://img.shields.io/github/v/release/sethkor/labgate)](https://github.com/sethkor/labgate/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A small, auditable gateway that lets an AI agent work on your homelab's devices without ever holding their
credentials.

The agent runs `ssh gw <target> <METHOD> <path>`. The gateway (`labgate-api`) checks the call against the caller's
role, announces writes in Slack (the first of each 5-minute window before it's made, the rest in a summary when
the window ends), makes the call with a key only it holds, and returns the answer (narrowed with `--jq`, so the agent's
context stays small). No shell, no forwarding, no free-form access: every SSH key has a forced command and a role.

## Supported devices

| Device | Target type | Agent writes | Docs |
|---|---|---|---|
| UniFi Network (UDM, UDR, Cloud Gateway) | `unifi-network` | Only those `writes:` allows | Documented end to end (the [try](#try-it-in-10-minutes-docker-try-only) uses it) |
| UniFi Protect | `unifi-protect` | Only those `writes:` allows | In the core, tested against stubs (see [Tested with](#tested-with)); setup guide to come |
| UniFi Access | `unifi-access` | None (read-only) | In the core, tested against stubs (see [Tested with](#tested-with)); setup guide to come |
| Home Assistant | `home-assistant` | Only those `writes:` allows | In the core, tested against stubs (see [Tested with](#tested-with)); setup guide to come |
| Proxmox VE | `proxmox-ve` | Only those `writes:` allows | In the core, tested against stubs (see [Tested with](#tested-with)); setup guide to come |
| Proxmox Backup Server | `proxmox-backup` | Only those `writes:` allows | In the core, tested against stubs (see [Tested with](#tested-with)); setup guide to come |
| AWS, read-only (a gateway of its own) | the `aws` plugin | None (read-only) | [docs/aws.md](docs/aws.md); tested against a stand-in AWS CLI |
| GitHub, as a bot account (a gateway of its own) | the `gh` plugin | A few fixed writes: issues, comments, labels, its own pull requests | [docs/github.md](docs/github.md); tested against a stand-in GitHub API |

Every target but UniFi Access is read-only for the agent until its `writes:` in `labgate.yaml` lists the writes it
may make (or `open`). Each one's settings are in [the example config](packaging/config/labgate.yaml.example).
A second device of a type above, or a device labgate doesn't know yet (a plugin, with a worked TrueNAS example):
[docs/extending.md](docs/extending.md).

## Why

An agent machine runs code and text it didn't write: tool output, web pages, DHCP host names, device names. If
it holds your router's admin key, anything that gets the agent's user gets the key. labgate moves the keys to a
separate, tiny machine that only answers a fixed set of calls:

```mermaid
flowchart LR
  A[Agent machine<br/>holds an SSH key, no device keys] -- "ssh: forced command, role, from=" --> G[API gateway<br/>holds the device keys]
  G -- "HTTPS, allowed calls only" --> D[Router, NVR, home automation, ...]
  G -- "every write announced" --> S[Slack]
```

A compromised agent can still make the calls its role allows (that's the point), but can't take the keys away,
can't make calls outside its role, and can't write without you seeing it. The details, and what labgate does
*not* protect against: [docs/threat-model.md](docs/threat-model.md).

## Install

On Proxmox VE, the guided installer does it all. As root on a node:

```sh
v=X.Y.Z   # the latest release, from the releases page
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-install.sh
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && bash labgate-install.sh
```

The check must say `labgate-install.sh: OK`; if it doesn't, the script doesn't run. Then answer its questions. It asks
for the computer your AI agent runs on (its DNS name, like `agent.example.com`; an IP address works too: a name is
looked up once, now, so if that machine's address changes, update the key) and that machine's SSH public key, or makes
the key pair for you and shows the private key once. It offers to add an admin key for changing device keys later, and
asks your computer's address for it: make that key on your own computer, never on the agent's
([docs/admin-keys.md](docs/admin-keys.md)). It shows the container's settings so you can change them, asks for your
first device's type, address and API key (typed hidden), and offers Slack alerts.

Nothing changes until you say yes. At the end it checks the device answers, then prints a `Host gw` block for the
agent machine's `~/.ssh/config` and a first call to try, so `ssh gw …` works as this README shows it. To script it,
`bash labgate-install.sh --help` lists a flag for every answer.

### Install by hand

Every path runs the same [`install.sh`](install.sh) on a dedicated Debian 12 or 13 machine, from a pinned release (a
version tag and the tarball's sha256, from the [releases page](https://github.com/sethkor/labgate/releases)):

| Path | For | How |
|---|---|---|
| **Proxmox LXC** | Proxmox VE users who'd rather do each step themselves | On a node, as root: `packaging/proxmox/create-lxc.sh --keys ./authorized_keys --version vX.Y.Z --sha256 <sha256>`: an unprivileged Debian container, 1 core, 256 MB, then `install.sh` inside it |
| **Proxmox LXC image built by pvebakery** | Proxmox VE users who rebuild guests rather than patch them | pvebakery's [labgate example](https://github.com/sethkor/pvebakery/tree/main/examples/labgate): a container image built from a pinned release with `install.sh`, your keys supplied at launch, the device keys kept on a data volume across refreshes. An example to adapt; it hasn't been run on a real node yet |
| **VM through cloud-init** | Any hypervisor or cloud with Debian cloud images | [`packaging/cloud-init/user-data.yaml`](packaging/cloud-init/user-data.yaml): fill in the version, sha256 and keys |
| **install.sh** | A Debian 12/13 machine you've set aside for it | `sudo ./install.sh --keys ./authorized_keys` from the unpacked release (`--dry-run` first shows what it changes; it needs python3-yaml to read `labgate.yaml`, so `apt-get install python3-yaml` first on a fresh machine) |
| Docker | Trying it only | [Below](#try-it-in-10-minutes-docker-try-only) |

Then, whichever path you took (pvebakery's example says where its keys and secrets go):

- **Keys:** one per caller, each with a role and `from=` its address
  ([example](packaging/config/authorized_keys.example)); keep your admin key off the agent machine
  ([docs/admin-keys.md](docs/admin-keys.md): what `from=` accepts, and why).
- **Config:** `/etc/labgate/labgate.yaml` ([example](packaging/config/labgate.yaml.example)), or run `labgate-api
  init` on the gateway to write one from questions.
- **Device keys:** `ssh -t labgate@<gateway> setkey UNIFI_NETWORK_API_KEY` from your admin key, or from a secrets
  manager ([docs/design.md](docs/design.md#plug-in-any-secret-manager)).
- **Slack** (optional): [docs/slack.md](docs/slack.md).

What's installed where: [docs/design.md](docs/design.md#whats-installed-where). Where to run it and why:
[docs/placement.md](docs/placement.md).

### Upgrading and checking a release

**Upgrading:** run the new release's `install.sh` where labgate runs (on Proxmox VE, inside its container, however
you made it). It keeps your config, keys and secrets.

**Checking a release** (optional): its tarball's provenance attestation, pinned to the release workflow on `main`
(why the pins matter, and checking the signed tag: [docs/verify-release.md](docs/verify-release.md)). For the guided
installer, put `labgate-install.sh` in place of the tarball's name as the file to check; the bundle is the same.

```sh
v=X.Y.Z
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz.sigstore.json
gh attestation verify labgate-v$v.tar.gz --bundle labgate-v$v.tar.gz.sigstore.json -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

## Try it in 10 minutes (Docker: try-only)

> **Try-only.** Whoever can run `docker` on a machine can read the keys inside its containers, and a container
> usually runs next to the agent: the very thing labgate exists to avoid. Use this to see how it behaves; for real
> use, [install it](#install) as above.

```sh
git clone https://github.com/sethkor/labgate && cd labgate
docker build -f packaging/docker/Dockerfile -t labgate-try .

# Two throwaway keys for the try (from= is optional in the try container only): an agent key for calls, as a
# real agent's, and an admin key for setkey
ssh-keygen -t ed25519 -N '' -f ./try-agent
ssh-keygen -t ed25519 -N '' -f ./try-admin
{ printf 'restrict,command="/usr/local/bin/labgate-ssh agent" %s\n' "$(cut -d' ' -f1,2 try-agent.pub)"
  printf 'restrict,pty,command="/usr/local/bin/labgate-ssh admin" %s\n' "$(cut -d' ' -f1,2 try-admin.pub)"; } > try-keys

# Your console's address: the example config's unifi-network target, read-only
sed 's|https://unifi.home.arpa|https://<your console>|' packaging/config/labgate.yaml.example > try.yaml

docker run --rm -d --name labgate-try -p 127.0.0.1:2222:22 \
  -v "$PWD/try-keys:/run/labgate/authorized_keys:ro" -v "$PWD/try.yaml:/run/labgate/labgate.yaml:ro" labgate-try

ssh -i try-agent -p 2222 labgate@127.0.0.1 help           # what this role may run here (help --json: machine-readable)
ssh -t -i try-admin -p 2222 labgate@127.0.0.1 setkey UNIFI_NETWORK_API_KEY   # paste a UniFi API key when it asks
ssh -i try-agent -p 2222 labgate@127.0.0.1 unifi-network GET /proxy/network/integration/v1/sites --jq '.data[].name'

docker rm -f labgate-try && rm -f try-agent* try-admin* try-keys try.yaml   # the key went with the container
```

Things to know while trying it:

- **Use the `agent` key for calls**, as a real agent would. The example config gives it no `writes:`, so any write
  it tries is refused.
- **The `admin` key (with `pty`) is for `setkey`.** `writes:` doesn't limit admin keys, so a write made with it is
  sent.
- **The console's address** can be a DNS name or an IP address (`https://192.0.2.1`). With an IP address its
  certificate won't match, so calls are refused. For the try only, `setkey UNIFI_NETWORK_TLS_INSECURE` with the
  value `1` skips the check (still encrypted; `check` warns). The proper fix:
  [docs/names-and-certificates.md](docs/names-and-certificates.md).
- **The try container is cut down:** it posts nothing (`notify: none`), runs no timers and accepts keys from any
  address.

## Related gateways

labgate is one of several small gateways, each holding one kind of power, so taking over one gives an attacker only
what that one holds ([design](docs/design.md#one-gateway-per-trust-domain)):

```mermaid
flowchart LR
  A[Agent machine<br/>SSH keys only, no device<br/>or bot tokens] -- "ssh: device API calls" --> L[labgate<br/>holds device API keys]
  L --> D[Router, NVR, Home Assistant,<br/>Proxmox VE, Backup Server]
  P[You, with your<br/>authenticator app] -- "6-digit code" --> B[pvebreakglass<br/>on the Proxmox nodes]
  B -- "root SSH certificate,<br/>one hour, one address" --> N[Proxmox VE nodes]
  A -- "ssh: issues, comments,<br/>labels, its own PRs" --> GG[labgate with the gh plugin<br/>holds the bot's GitHub token]
  GG --> GH[GitHub]
  A -. "ssh: fixed verbs" .-> G[A gateway of your own<br/>holds another account's token]
  G -.-> H[Mail, reviews, ...]
```

- **labgate** (this repository) holds your devices' API keys. The agent can call them only as its role allows, and
  with Slack set up, every write is announced: the first of each 5-minute window before it's made, the rest in a
  summary when the window ends ([threat model](docs/threat-model.md)).
- **[pvebreakglass](https://github.com/sethkor/pvebreakglass)** is the path to root on your Proxmox VE nodes, for when
  a person needs it: a 6-digit code gets a root SSH certificate that works for one hour, only from the address that
  asked, and every use is announced. No standing root key sits on any machine. It is the short-lived root part of
  labgate's planned ops gateway, published on its own.
- **An AWS gateway** is labgate again, on a guest of its own with the `aws` plugin: read-only AWS for the agent,
  with a short-lived certificate in place of a stored key ([docs/aws.md](docs/aws.md)).
- **A GitHub gateway** is labgate again, on a guest of its own with the `gh` plugin: the agent's own GitHub account
  makes a few fixed writes (issues, comments, labels, its own pull requests), and never merges or approves; the token
  stays on the gateway ([docs/github.md](docs/github.md)).
- **A gateway per bot account** (dotted above) is otherwise a pattern you apply yourself, not code in this
  repository. If your agent sends mail or posts reviews through an account of its own, put that account's token on a
  separate small gateway with a forced command and a few fixed verbs, just as labgate does for device keys. The agent
  then never holds the token, and a compromise of one gateway doesn't reach the other's keys. What such a gateway
  holds and refuses, and a PR gate for AI reviews: [docs/bot-gateways.md](docs/bot-gateways.md).

You reach each gateway by its DNS name (`ssh labgate@gw.example.com …`); an IP address works too.

## Related projects

- [pvebakery](https://github.com/sethkor/pvebakery): an image pipeline for Proxmox VE, to build and refresh the
  gateway's guest from a recipe instead of patching it in place. Its
  [labgate example](https://github.com/sethkor/pvebakery/tree/main/examples/labgate) is a starting point.

## Docs

- [Threat model](docs/threat-model.md): what labgate protects, from whom, and what it doesn't
- [Design](docs/design.md): roles, the forced command, audit and Slack, secrets backends, plugins
- [Placement](docs/placement.md): where the gateway should live, and where it shouldn't
- [Names and certificates](docs/names-and-certificates.md): internal names, a private CA, and publicly-trusted device
  certificates from a registered domain without publishing addresses or making devices reachable
- [Verifying a release](docs/verify-release.md): the tarball's provenance and the signed tag
- [Extending labgate](docs/extending.md): more devices of a known type, plugins for new ones, and getting one built in
- [Admin keys](docs/admin-keys.md): a dedicated admin key per gateway, kept away from the agent
- [Slack alerts](docs/slack.md): the app and webhook for the audit posts, and `notify: none`
- [AWS, read-only](docs/aws.md): a gateway of its own for your AWS accounts, with no AWS key on the agent machine
  and a short-lived certificate in place of a stored key
- [GitHub, through a bot account](docs/github.md): a gateway of its own for the agent's GitHub account, with the
  token on the gateway and a few fixed writes
- [Bot-account and cloud gateways](docs/bot-gateways.md): the pattern behind these: a gateway for an agent's own
  GitHub account (shipped: [docs/github.md](docs/github.md)), a PR gate for AI reviews, and read-only cloud access
  (shipped for AWS: [docs/aws.md](docs/aws.md))

## Support

Bugs and integration requests: the [issue forms](https://github.com/sethkor/labgate/issues/new/choose).
Questions: [Discussions](https://github.com/sethkor/labgate/discussions). Vulnerabilities: privately, see
[SECURITY.md](SECURITY.md). Only the latest release is supported, on a best-effort basis with no SLA.
Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## Tested with

Debian 12 and 13 as the gateway (CI installs it on both, as root, twice), with Debian's own python3 and
python3-yaml. The test suite runs the device modules against local HTTPS stubs, never a real device, and fuzzes the
`labgate.yaml` loader and the `writes:` rule matching with generated input (Debian's python3-hypothesis). If you run it
against a device or setup the docs don't name yet, an issue or a discussion saying whether it worked helps others.

## AI assistance

AI tools have helped write this repository, the code and its tests included. Every change is reviewed and tested
before it's merged.

## Sponsoring

If labgate is useful to you, you can [sponsor its development](https://github.com/sponsors/sethkor). It's a
thank-you: sponsorship buys no priority or support.

## Licence

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
