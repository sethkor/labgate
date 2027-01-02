# Placement

The gateway only helps if it sits **outside the agent's trust domain**: anything that compromises the agent must
not also be able to read the gateway's files or memory.

## Where to run it

| Option | Verdict |
|---|---|
| **Its own unprivileged LXC container** on a hypervisor (for example Proxmox VE) | Recommended. Small, quick to rebuild, isolated from the agent by the host |
| **Its own VM** | Also good: its own kernel, so a container-escape bug in the host kernel doesn't reach it. Costs more memory and a slower boot |
| A separate small machine | Fine: a spare PC, say. The [guided installer](../README.md#install) sets it up |
| **Docker on a machine of its own**, such as a NAS the agent can't log in to | Works, with less between the keys and the machine's other users. [See below](#docker-on-a-machine-of-its-own) |
| **Docker on the agent's host** | For trying only. [See below](#why-not-docker-beside-the-agent) |
| On the agent's host directly | Defeats the design |

### Why not Docker beside the agent

- Membership of the `docker` group is root on that host in all but name: anything that runs as a docker-group user
  can mount the container's volumes and read the secrets file.
- The agent, its tools and its plugins usually run as that user. A compromised agent then reads every device
  credential, which is the one thing labgate exists to prevent.
- A container on the agent's host shares that host's kernel and its administrator with the agent.

There, use the Docker image only to see how labgate behaves, with test credentials.

### Docker on a machine of its own

On a Docker host the agent can't log in to, none of that applies, and the image keeps the keys away from the agent as a
container or VM does. [docker.md](docker.md) sets it up. Before you choose it:

- **Check that the agent really can't get in:** no login on that machine, no `docker` over SSH or the network
  (`DOCKER_HOST`), and no container manager (Portainer, say) it can sign in to. labgate can't check this for you.
- **Whoever administers that machine can read the device keys,** and so can everyone in its `docker` group and every
  container that has the Docker socket. On a NAS or a home server that may be more people and programs than you think.
- **It shares the machine's kernel** with its other containers. A VM keeps them further apart.

### Trust the host as much as the devices

The gateway's hypervisor or host can read everything in the gateway ([threat model](threat-model.md#a5-out-of-scope)).
Run it on a host whose administrators you'd trust with the device credentials directly, and don't run the agent on
that host.

### A second gateway for your Proxmox nodes

Logs and checks from the nodes themselves need another kind of power: root on the machines that everything runs on.
Keep it off the gateway that holds your device keys. It belongs on a second one, an ops gateway
([why they're apart](design.md#components)).

**There's no ops gateway to install yet.** What exists is a program for the node, [`labgate-node`](proxmox-node.md), which
you reach with an SSH key of its own. That page says [who should hold the key](proxmox-node.md#who-holds-the-key) for
now. If you use it, let only the computer with that key reach SSH (TCP 22) on the nodes, besides your own and the nodes
themselves.

## Sizing (unprivileged LXC)

| | |
|---|---|
| OS | Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS |
| CPU | 1 core |
| Memory | 256 MB |
| Root disk | 2 GB |
| Data volume (optional) | 1 GB for the secrets file, mounted at the gateway user's config directory, so rebuilding the root filesystem keeps the credentials |
| Features | Unprivileged, no nesting, no device passthrough |

Treat the root filesystem as replaceable: rebuild from the installer rather than patch by hand. Keep the journal
persistent and capped.

Backups: the secrets file is the only copy of the credentials unless you use a secret source. Decide whether you
back it up (another copy to protect) or re-create keys at the devices after a loss (labgate's default assumption).

## Network

```mermaid
flowchart LR
  A["Agent host<br/>192.0.2.20"] -- "TCP 22 only" --> G["gw.home.arpa<br/>192.0.2.10"]
  M["Admin host<br/>192.0.2.30"] -- "TCP 22 only" --> G
  G -- "HTTPS (device ports)" --> D["Devices"]
  G -- "HTTPS 443" --> S["Slack webhook endpoint"]
  G -. "HTTPS 443, if used" .-> P["Secrets manager"]
  A -. "blocked" .-x D
```

| Flow | Allow |
|---|---|
| Agent host → gateway | TCP 22 (SSH) only |
| Admin host → gateway | TCP 22 (SSH) only |
| Gateway → each device | Its API port over HTTPS (for example 443, 8006 for Proxmox VE, 8007 for PBS, 8123 for Home Assistant) |
| Gateway → Slack | HTTPS 443 to Slack's webhook endpoint, plus DNS |
| Gateway → secrets manager | Its API (HTTPS 443 for 1Password), only with a secret source that calls one |
| Gateway → package mirrors | For updates |
| Anything else → gateway | Nothing |
| **Agent host → devices' management interfaces** | **Block it.** The agent has no credentials, but nothing it can reach should offer it a login page or an unauthenticated API either |

Give the gateway a fixed address: `from=` on the keys, your firewall rules and your devices' allow-lists (Home
Assistant's trusted networks, if you use them) depend on it, as on the agent's and admin's addresses. Keep `from=` as
narrow as your network allows: one address per host rather than a whole subnet, and a VPN range only for keys that
need it. Check the list again whenever you change addressing, VLANs or the VPN.

Name the gateway in your DNS (`gw.home.arpa`) and pin its SSH host key on each client at first login. For names
and certificates for the devices themselves, see [names-and-certificates.md](names-and-certificates.md).
