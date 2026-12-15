# labgate

[![CI](https://github.com/sethkor/labgate/actions/workflows/ci.yml/badge.svg)](https://github.com/sethkor/labgate/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sethkor/labgate/badge)](https://scorecard.dev/viewer/?uri=github.com/sethkor/labgate)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18202/badge)](https://www.bestpractices.dev/projects/18202)
[![Release](https://img.shields.io/github/v/release/sethkor/labgate)](https://github.com/sethkor/labgate/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A small, auditable gateway that lets an AI agent work on your homelab's devices without ever holding their
credentials.

The first gateway, an API gateway (`labgate-api`), fronts device APIs (UniFi Network first; more integrations land
one at a time). The agent runs `ssh gw <target> <METHOD> <path>`; the gateway checks the call against the caller's
role, posts writes to Slack before it makes them, makes the call with a key only it holds, and returns the answer
(narrowed with `--jq`, so the agent's context stays small). No shell, no forwarding, no free-form access: every SSH
key has a forced command and a role.

> Status: early, before the first release. Every device module is in the core (UniFi Network, Protect and Access,
> Home Assistant, Proxmox VE, Proxmox Backup Server); UniFi Network is the first to be documented and supported
> end to end, the others follow one at a time.

## Why

An agent machine runs code and text it didn't write: tool output, web pages, DHCP host names, device names. If
it holds your router's admin key, anything that gets the agent's user gets the key. labgate moves the keys to a
separate, tiny machine that only answers a fixed set of calls:

```mermaid
flowchart LR
  A[Agent machine<br/>holds an SSH key, no device keys] -- "ssh: forced command, role, from=" --> G[API gateway<br/>holds the device keys]
  G -- "HTTPS, allowed calls only" --> D[Router, NVR, home automation, ...]
  G -- "every write, before it runs" --> S[Slack]
```

A compromised agent can still make the calls its role allows (that's the point), but can't take the keys away,
can't make calls outside its role, and can't write without you seeing it. The details, and what labgate does
*not* protect against: [docs/threat-model.md](docs/threat-model.md).

## Try it in 10 minutes (Docker: try-only)

> **Try-only.** Whoever can run `docker` on a machine can read the keys inside its containers, and a container
> usually runs next to the agent: the very thing labgate exists to avoid. Use this to see how it behaves, then
> [install it properly](#install).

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

Make the calls with the `agent` key, as a real agent would: the example's targets are read-only for it (no
`writes:`), so a write is refused. The `admin` key (with `pty`, for `setkey`) isn't limited by `writes:`, as no
admin key is: a write it makes is sent. The console's address is a DNS name or an IP address (`https://192.0.2.1`).
With an IP address the console's certificate won't name it and the call is refused until you trust it or, for the
try only, `setkey UNIFI_NETWORK_TLS_INSECURE` with the value `1` (encrypted, not verified; `check` warns). The try
container posts nothing (`notify: none`), it has no timers (no systemd) and accepts keys from any address. For
devices with names and certificates that verify the normal way, see
[docs/names-and-certificates.md](docs/names-and-certificates.md).

## Install

All paths run the same [`install.sh`](install.sh) on a dedicated Debian 12 or 13 machine, from a **pinned
release**: a version tag and the tarball's sha256 from the [releases page](https://github.com/sethkor/labgate/releases)
(each release's notes and its `SHA256SUMS`).

| Path | For | How |
|---|---|---|
| **Proxmox LXC** (recommended) | Proxmox VE users | On a node, as root: `packaging/proxmox/create-lxc.sh --keys ./authorized_keys --version vX.Y.Z --sha256 <sha256>`: an unprivileged Debian container, 1 core, 256 MB, then `install.sh` inside it |
| **VM through cloud-init** | Any hypervisor or cloud with Debian cloud images | [`packaging/cloud-init/user-data.yaml`](packaging/cloud-init/user-data.yaml): fill in the version, sha256 and keys |
| **install.sh** | A Debian 12/13 machine you've set aside for it | `sudo ./install.sh --keys ./authorized_keys` from the unpacked release (`--dry-run` first shows what it changes; it needs python3-yaml to read `labgate.yaml`, so `apt-get install python3-yaml` first on a fresh machine) |
| Docker | Trying it only | [Above](#try-it-in-10-minutes-docker-try-only) |

Then:

1. **Keys:** one per caller, each with a role and `from=` its own address (`install.sh` takes addresses and
   networks only, no host names or patterns like `*`, and refuses a key without `from=`, or with a network like
   `0.0.0.0/0` or anything wider than a /8 or /16: a check for mistakes, not a guarantee that yours is narrow).
   The format and the checks `install.sh` makes:
   [packaging/config/authorized_keys.example](packaging/config/authorized_keys.example). Keep
   your admin key off the agent machine: [docs/admin-keys.md](docs/admin-keys.md).
2. **Config:** `/etc/labgate/labgate.yaml` (root-owned 0644; every setting with its default:
   [packaging/config/labgate.yaml.example](packaging/config/labgate.yaml.example), or `labgate-api init` on the
   gateway writes one from questions). Each target under `targets:` is on when it has a `url:`, read-only unless
   its `writes:` says otherwise. An unknown key or a bad value makes every call fail closed, naming the file and
   line.
3. **Slack (optional):** the alerts webhook, and optionally a routine one for writes and admin calls,
   `install.sh --slack-webhook FILE [--slack-routine-webhook FILE]` (they land in `/etc/labgate/`), then
   `notify: slack:` in `labgate.yaml`: [docs/slack.md](docs/slack.md). Without it, `notify: none` posts nothing.
4. **Device keys:** `ssh -t labgate@<gateway> setkey UNIFI_NETWORK_API_KEY` from your admin key (a target's key
   names start with its name), or fetched at boot from your secrets manager: any one with a command-line tool plugs
   in as a secret source, listed in a `secret-refs` file ([docs/design.md](docs/design.md#plug-in-any-secret-manager);
   1Password is the one we test and run). They're kept in the gateway user's `~/.config/labgate/secrets.env` (mode 0600,
   `gateway.secrets_file`) and never leave the gateway.

What's installed where: the entry `labgate-api`, the forced-command wrapper `labgate-ssh`, the code
`lib/labgate/` and your own plugins `lib/plugins/` all live in `/etc/labgate`, root-owned (linked from
`/usr/local/bin`); the gateway user (`labgate`, home `/var/lib/labgate`) owns only its secrets and its state
(`~/.local/state/labgate`, `gateway.state_dir`). `gateway.secrets_file` and `gateway.state_dir` must be below that
home (`~/...`), apart from each other: `install.sh` refuses anything else, a `..` or a symlink on the way before
it changes anything, then has the gateway user make them itself (root makes only the home), and the gateway refuses
a path outside its home at every call. Roles: `agent` (the caller, `gateway.caller_role`) and `admin`;
plugins can add more. `help --json` lists exactly what a role may run, for tools like an MCP adapter.

Where to run it (its own guest, not the agent's machine, not the hypervisor) and why:
[docs/placement.md](docs/placement.md). How it works inside: [docs/design.md](docs/design.md).

**Upgrading:** run the new release's `install.sh` the same way; it's idempotent and keeps your config, keys and
secrets.

**Checking a release's provenance** (optional, anywhere with the [GitHub CLI](https://cli.github.com/)): each release
has a build provenance attestation of its tarball, attached as `labgate-vX.Y.Z.tar.gz.sigstore.json`. Check it pinned
to the release workflow on `main`: without `--signer-workflow` and `--source-ref`, `gh` accepts provenance any
workflow in the repository made, a branch's too.

```sh
v=X.Y.Z
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz.sigstore.json
gh attestation verify labgate-v$v.tar.gz --bundle labgate-v$v.tar.gz.sigstore.json -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

The release's tag is signed with the maintainer's SSH key too (`git verify-tag` in a clone, against a copy of the
key you keep yourself; CONTRIBUTING.md, "Releasing").

## Docs

- [Threat model](docs/threat-model.md): what labgate protects, from whom, and what it doesn't
- [Design](docs/design.md): roles, the forced command, audit and Slack, secrets backends, plugins
- [Placement](docs/placement.md): where the gateway should live, and where it shouldn't
- [Names and certificates](docs/names-and-certificates.md): internal names, a private CA, and publicly-trusted device
  certificates from a registered domain without publishing addresses or making devices reachable
- [Admin keys](docs/admin-keys.md): a dedicated admin key per gateway, kept away from the agent
- [Slack alerts](docs/slack.md): the app and webhook for the audit posts, and `notify: none`

## Support

Bugs and integration requests: the [issue forms](https://github.com/sethkor/labgate/issues/new/choose).
Questions: [Discussions](https://github.com/sethkor/labgate/discussions). Vulnerabilities: privately, see
[SECURITY.md](SECURITY.md). Only the latest release is supported, on a best-effort basis with no SLA.
Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## Tested with

Debian 12 and 13 as the gateway (CI installs it on both, as root, twice), with Debian's own python3 and
python3-yaml. The test suite runs the device modules against local HTTPS stubs, never a real device. If you run it
against a device or setup the docs don't name yet, an issue or a discussion saying whether it worked helps others.

## AI assistance

AI tools have helped write this repository, the code and its tests included. Every change is reviewed and tested
before it's merged.

## Sponsoring

If labgate is useful to you, you can [sponsor its development](https://github.com/sponsors/sethkor). It's a
thank-you: sponsorship buys no priority or support.

## Licence

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
