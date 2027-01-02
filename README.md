# labgate

<img src="plugin/icon.svg" alt="labgate icon: a smiling robot house built from server racks, waving and holding a key" width="128" height="128">

[![CI](https://github.com/sethkor/labgate/actions/workflows/ci.yml/badge.svg)](https://github.com/sethkor/labgate/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sethkor/labgate/badge)](https://scorecard.dev/viewer/?uri=github.com/sethkor/labgate)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18202/badge)](https://www.bestpractices.dev/projects/18202)
[![Release](https://img.shields.io/github/v/release/sethkor/labgate)](https://github.com/sethkor/labgate/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A small, auditable gateway that lets an AI agent work on your homelab's devices without ever holding their
credentials, over plain SSH or through the included [MCP
server](#use-it-from-claude-desktop-claude-code-or-another-mcp-client) for Claude Desktop, Claude Code and other
MCP clients.

The agent runs `ssh labgate <target> <METHOD> <path>`. The gateway (`labgate-api`) checks the call against the caller's
role, announces writes in Slack (the first of each 5-minute window before it's made, the rest in a summary when
the window ends), makes the call with a key only it holds, and returns the answer (narrowed with `--jq`, so the agent's
context stays small). No shell, no forwarding, no free-form access: every SSH key has a forced command and a role.

**Nothing to open to the internet.** Your AI app reaches labgate from your own computer over SSH, so your home needs no
way in from outside. (Away from home, use your VPN.) [How that compares with Home Assistant's own MCP
server](#labgate-or-home-assistants-mcp-server).

## Supported devices

| Device | Target type | Agent writes | Docs |
|---|---|---|---|
| UniFi Network (UDM, UDR, Cloud Gateway) | `unifi-network` | Only those `writes:` allows | Device code [in daily use](#in-daily-use) with a Dream Machine; UDR and Cloud Gateway not tried yet; [setup guide](docs/devices.md#unifi-network) |
| UniFi Protect | `unifi-protect` | Only those `writes:` allows | Device code [in daily use](#in-daily-use); [setup guide](docs/devices.md#unifi-protect) |
| UniFi Access | `unifi-access` | Only those `writes:` allows | Device code [in daily use](#in-daily-use); [setup guide](docs/devices.md#unifi-access) |
| Home Assistant | `home-assistant` | Only those `writes:` allows | Device code [in daily use](#in-daily-use); [setup guide](docs/devices.md#home-assistant) |
| Proxmox VE | `proxmox-ve` | Only those `writes:` allows | Device code [in daily use](#in-daily-use); [setup guide](docs/devices.md#proxmox-ve) |
| Proxmox Backup Server | `proxmox-backup` | Only those `writes:` allows | Device code [in daily use](#in-daily-use); [setup guide](docs/devices.md#proxmox-backup-server) |
| Frigate | `frigate` | Only those `writes:` allows | New: tested on Frigate 0.18.4, not in daily use; [setup guide](docs/devices.md#frigate) |
| AWS, read-only (a gateway of its own) | the `aws` plugin | None (read-only) | [docs/aws.md](docs/aws.md); tested against a stand-in AWS CLI (see [In daily use](#in-daily-use)) |
| GitHub, as a bot account (a gateway of its own) | the `gh` plugin | A few fixed writes: issues, comments, labels, its own pull requests | [docs/github.md](docs/github.md); tested against a stand-in GitHub API (see [In daily use](#in-daily-use)) |

Every device target is read-only for the agent until its `writes:` in `labgate.yaml` lists the writes it may make (or
`open`). Each one's settings are in [the example config](packaging/config/labgate.yaml.example).
A second device of a type above, or a device labgate doesn't know yet (a plugin, with a worked TrueNAS example):
[docs/extending.md](docs/extending.md).

### In daily use

labgate grew out of the gateway in its maintainer's own homelab, which works every day with real equipment: a UniFi
Dream Machine Pro, UniFi Protect and UniFi Access on a UniFi NVR, Home Assistant, a Proxmox VE cluster and Proxmox
Backup Server. The agent is Claude Code on a Mac, over plain SSH and, since labgate 0.5.0, through labgate's own
[plugin and MCP server](#use-it-from-claude-desktop-claude-code-or-another-mcp-client). The gateway shares labgate's
design and its device code, but it's a private build, not a labgate release. The maintainer's AWS and GitHub gateways
are in daily use too, with code that differs more from the plugins here.

labgate's own automated tests use stand-ins for the devices (see [Tested with](#tested-with)), so reports from other
setups are welcome, a UDR or Cloud Gateway most of all.

## What it can and can't do

You ask your agent in plain words. The agent works out which calls to make, and labgate decides whether each one may go
and makes it. labgate has no list of supported API calls: it can pass on almost any call the device's API has (Frigate's
reads are the exception). These
things decide what works for you:

- **Your `writes:` lines** in `labgate.yaml`: which changes the agent may make. Without them it can only look.
- **`files:` in those lines:** which files it may send, such as an ISO image for Proxmox VE
  ([how](docs/design.md#uploads-sending-a-file)). A rule without it never allows one.
- **Your `downloads:` lines** there: which pictures and other files the agent may fetch. Without them, any the device's
  key can read. `downloads: none` turns that off.
- **The key you gave labgate:** a device refuses what its key has no permission for.
- **The kind of call:** a few kinds aren't built yet ([below](#what-it-cant-do-yet)).

### What it can do

| Device | It can look at | With `writes:` and a key that allows it, it can also |
|---|---|---|
| UniFi Network | Connected devices, access points and switches, networks, Wi-Fi, port forwards, firewall rules, logs, the list of backups | Change those settings, restart equipment, take a backup |
| UniFi Protect | Cameras, sensors and lights: names, settings, whether they're connected | Change their settings, move cameras that can turn, arm and disarm the alarm |
| UniFi Access | Doors, readers, who opened which door and when; users and visitors if the token allows | Unlock doors, manage users, visitors and who may open what. [Read this first](docs/devices.md#6-writes-unlocking-a-door) |
| Home Assistant | Every entity's state, areas, devices, automations | Turn things on and off, run scripts, create and edit automations |
| Proxmox VE | Nodes, virtual machines, containers, storage, tasks, backup jobs. A node's log too, [if its key may](docs/devices.md#9-the-nodes-log) | Start, stop, move and change guests |
| Proxmox Backup Server | Datastores, backups, how full they are, whether jobs worked | Start verify, prune and other jobs |
| Frigate | Events, reviews, recordings and camera health ([a fixed list](docs/devices.md#4-first-reads-6)) | Mark items as reviewed; more with an administrator's account |

The AWS and GitHub gateways have fixed lists of their own: [docs/aws.md](docs/aws.md), [docs/github.md](docs/github.md).

### Prompts to try

**These only look,** so they need no `writes:`. Change the names to yours:

- UniFi Network: *"What's using the most bandwidth right now?"*
- UniFi Network: *"List my port forwards and tell me which ones look risky."*
- UniFi Network: *"Does any of my UniFi equipment need a firmware update?"*
- UniFi Network: *"When did the internet last fail over to the backup?"* (for a console with two internet connections)
- UniFi Protect: *"Are all my cameras connected?"*
- UniFi Access: *"Who opened the front door today?"* (the token needs `view:system_log`)
- Home Assistant: *"Which batteries are below 20%?"*
- Home Assistant: *"Which devices are unavailable, and what do they have in common?"*
- Home Assistant: *"What time did the garage door last open?"*
- Home Assistant: *"Was the alarm on when the garage door opened today?"* (the alarm must be in Home Assistant too)
- Proxmox VE: *"Which virtual machines and containers aren't in any backup job?"*
- Proxmox VE: *"Which guests use the most memory, and is any node close to full?"*
- Proxmox Backup Server: *"Did last night's backups work, and how full is the datastore?"*
- Frigate: *"Did anyone come up the driveway last night?"*
- Several at once: *"The TV keeps dropping off the Wi-Fi. Check UniFi and Home Assistant and tell me when it happens."*

**These change something,** so each needs a `writes:` line that allows it ([how to write
one](docs/design.md#writes-the-write-allowlist), [use a ready-made one](#example-let-your-agent-control-the-lights), or
[have labgate draft it](#example-draft-the-rules-from-what-your-agent-did)) and a key with the permission:

- UniFi Network: *"Restart the downstairs Wi-Fi access point."* ([how](#example-restart-one-access-point))
- UniFi Network: *"Draft a firewall rule that stops the cameras reaching the internet."*
  ([how](#example-draft-a-firewall-rule-that-you-switch-on))
- UniFi Network: *"Give the printer a fixed IP address."*
- UniFi Protect: *"Rename the camera called G5 Bullet to Driveway."*
- UniFi Access: *"Unlock the front door."* ([how, and what to think about first](docs/devices.md#6-writes-unlocking-a-door))
- Home Assistant: *"Turn off all the lights downstairs."* ([how](#example-let-your-agent-control-the-lights))
- Home Assistant: *"Create an automation that turns off the garage light if it's been on for 30 minutes."* ([how](#example-create-an-automation))
- Proxmox VE: *"Restart the test container."*
- Proxmox Backup Server: *"Start a verify job on the main datastore."*

**These fetch a picture or a file,** and need only a key with the permission ([how to limit it or turn it
off](docs/design.md#downloads-which-files-may-be-returned), and [what to think about
first](docs/threat-model.md#residual-risks)):

- UniFi Protect: *"Show me the driveway camera."* ([how](docs/devices.md#8-pictures-from-a-camera))
- Home Assistant: *"Is there a parcel at the front door? Look at the camera."*
  ([how](docs/devices.md#8-pictures-from-a-camera-1))
- Proxmox VE: *"Get this file out of last night's backup of the web server."*
  ([how](docs/devices.md#8-files-from-a-backup))

**Live video** opens in a window on your computer, not in the chat. It needs `ffplay`, which comes with FFmpeg, and the
Claude Code plugin or the Claude Desktop extension. If the camera has no stream yet, the agent can set one up for as long
as the window is open, if `writes:` allows it:

- UniFi Protect: *"Show me a live stream of the front door."* ([how](docs/devices.md#9-live-video))

**These wait for something to happen,** for up to 5 minutes unless you change `max_listen_seconds`, and need no
`writes:` ([how listening works](docs/design.md#listen-a-devices-events-for-a-while)):

- Home Assistant: *"I'm about to open the garage door. Tell me if its sensor notices."*
- UniFi Protect: *"Watch the doorbell for the next two minutes and tell me if someone rings."*

If something is refused, ask the agent why: labgate's answer says whether it was the gateway or the device.

### Example: let your agent control the lights

Some sets of rules come ready-made, by name. This lets the agent turn any light on or off and change its brightness,
colour or effect, and nothing else:

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes: [lights]
```

Then ask: *"Turn off all the lights downstairs."*

These are the names, and you can list several: `writes: [lights, media-players]`.

| Device | Name | What it allows |
|---|---|---|
| Home Assistant | `lights` | Any light: on, off, brightness, colour, effects |
| Home Assistant | `media-players` | Any speaker or TV: power, volume, playback controls (play, pause, stop, skip, seek, shuffle, repeat), sound mode, and its source, which on some (Sonos) can be a saved favourite. Not playing anything else you name |
| Home Assistant | `switches` | Any switch, on or off. **A switch can be wired to anything**, such as a garage door, a siren or a server's plug |
| Home Assistant | `scenes` | Any scene. **A scene can unlock a lock or turn an alarm off**, if one of yours is set up to |
| UniFi Network | `restart-devices` | Restart any UniFi device, the router included. For just one, see the next example |

- They can't tell your devices apart. For one light, or only some of your switches, [write
  rules](#example-draft-the-rules-from-what-your-agent-did) that name them.
- Your own automations still run. If one unlocks the door when the hall light comes on, the agent can set it off with
  `lights`. The same goes for a light or switch you've built in Home Assistant from a template or script.
- An upgrade never adds anything to a name you already use.
- To add rules of your own as well, use `presets:` and `rules:` together
  ([how](docs/design.md#writes-the-write-allowlist)).

### Example: restart one access point

A `writes:` rule can be as narrow as you like. This one lets the agent restart a single access point and change nothing
else on your network:

```yaml
targets:
  unifi-network:
    url: https://unifi.home.arpa
    writes:
      rules:
        - method: POST
          path: /proxy/network/integration/v1/sites/{site}/devices/{device}/actions
          match: {device: 11111111-2222-3333-4444-555555555555}
          body: [action]
          values: {action: RESTART}
```

Replace the `device` ID with your access point's: ask your agent *"What's the ID of the downstairs access point?"*, which
only looks. Leave the `match:` line out to allow restarting any UniFi device, the router included. Then ask: *"Restart the
downstairs Wi-Fi access point, and tell me when it's back online."*

Wi-Fi from that access point drops while it restarts. If your agent's own computer is connected through it, the agent may
lose the gateway for a few minutes too.

### Example: draft a firewall rule that you switch on

A wrong firewall rule can cut you off or let something in. With this rule the agent can create firewall rules only
switched off. You read each one in UniFi and turn it on yourself:

```yaml
targets:
  unifi-network:
    url: https://unifi.home.arpa
    writes:
      rules:
        - method: POST
          path: /proxy/network/integration/v1/sites/{site}/firewall/policies
          body: [name, description, enabled, action, source, destination, ipProtocolScope, connectionStateFilter,
                 ipsecFilter, loggingEnabled, reportFlowEnabled, schedule]
          values: {enabled: "false"}
```

Then ask: *"Draft a firewall rule that stops the cameras reaching the internet. Check my existing rules first, and tell me
in plain words what it would block."*

To let the agent create rules that work straight away, leave the `values:` line out. Take a UniFi backup first, and make
sure a mistake can't lock you out of the console.

### Example: create an automation

Your agent can write a Home Assistant automation for you, not only flip switches. It looks up your entities, writes the
automation and saves it, and it then shows up in Home Assistant like one you made yourself. There's nothing to reload:
Home Assistant loads it as it's saved. It needs a token made by a
Home Assistant administrator, and this in `labgate.yaml`:

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes:
      rules:
        - method: POST
          path: /config/automation/config/{id}
          body: [alias, description, triggers, conditions, actions, mode]
```

Then ask: *"Create an automation that turns off the garage light if it's been on for 30 minutes. Show it to me before
you save it."*

- **This is a powerful permission.** An automation can do anything Home Assistant can, and keeps running on its own.
  labgate sees it being saved, not what it does later. Saving with the ID of an existing automation replaces that one.
- Home Assistant's own automation editor uses this call, but its public API reference doesn't list it, so an update
  could change it.

### Example: draft the rules from what your agent did

`writes: open` allows everything. When you'd rather allow only what your agent needs, labgate can draft the rules from
its log.

**1. Run with `writes: open` for a few days** and use your agent as you normally would. While it's open, the agent
can do anything its key allows. **Don't do this where that includes locks, an alarm or a garage door:** UniFi Access,
UniFi Protect (its webhooks set off your alarm rules), or a Home Assistant that controls any. Write the rules by hand
there, from [the device's examples](docs/devices.md).

**2. Print the draft,** as root on the gateway, with your target's name:

```sh
labgate-api allow suggest home-assistant --since "7 days ago"
```

It only prints: your `labgate.yaml` stays as it is. The lines starting with `#` are notes (shortened here). If the agent
turned on a light and deleted an old sensor, the parts that matter look like this:

```text
# Presets that cover writes seen. Each allows MORE than those: […] To allow less, […] finish the rules under it […]:
#   lights: any light: on, off, brightness, colour and effects
#       - {method: POST, path: "/services/light/turn_on", body: [<key>, …]}   # a _ may be […]: check the path
writes:
  presets: [lights]
  rules:
    - "DELETE /states/sensor.old"
```

[The ready-made set](#example-let-your-agent-control-the-lights) `lights` covers what the agent did, so the draft uses
it. If any light is fine, go to step 4.

**3. Finish the ones you want behind a `#`:** a write no ready-made set covers, or one you'd rather keep narrower, such as
one light instead of all of them. The log never holds what was sent, so labgate can't fill that part in. Ask your
agent: *"What JSON do you send to turn on a light?"* Here it's `{"entity_id": "light.porch"}`, so the key is
`entity_id`. Add `values:` to say what it may be:

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes:
      rules:
        - "DELETE /states/sensor.old"
        - method: POST
          path: /services/light/turn_on
          body: [entity_id]
          values: {entity_id: 'light\.porch'}
```

That allows the one light, without `presets:`, and the deletion from the draft.
`'light\.[a-z0-9_]+'` would allow any light.

**4. Put them in `/etc/labgate/labgate.yaml`** in place of `writes: open`, leaving out any you don't want. There's
nothing to restart. Then run `ssh labgate check` from your computer: a mistake in the file stops every call, and the
message names the line.

- **Read each rule before you use it.** The draft allows what the agent did, whether or not you wanted it to.
- Anything you didn't list is refused from then on. If the agent needs it later, add a rule.
- `values:` takes one value, not a list: an agent that sends several lights in one call is refused, and can send them one
  at a time.
- More about rules: [`writes:`](docs/design.md#writes-the-write-allowlist), and an example for each device in
  [Setting up each device](docs/devices.md).

### What it can't do yet

No setting turns these on today. Those with a link are planned: the aim is for labgate to carry any call, with your
`labgate.yaml` deciding which ones your agent may make.

| You might ask | What happens today | Plan |
|---|---|---|
| *"Message me whenever the washing machine stops, from now on"* | Not possible: labgate makes one call and returns one answer, and nothing runs between calls. The agent can [listen for a few minutes](docs/design.md#listen-a-devices-events-for-a-while), and Home Assistant can send such alerts itself | None yet |
| *"Open a console on this virtual machine"* (Proxmox VE or Backup Server) | Not possible: a console is a live connection | None yet |
| *"Show me the nginx log in container 104"* (Proxmox VE) | Not through labgate: Proxmox VE's API has no logs from inside guests. A separate program for the node, [`labgate-node`](docs/proxmox-node.md), shows them over SSH with a key of its own | [A second gateway](docs/design.md#components) that holds that key |

Four limits that are easy to trip over:

- **Slow calls:** labgate stops waiting for a device after 30 seconds (a UniFi Network backup, or sending or fetching a
  file, gets longer; a Home Assistant WebSocket message has 60 seconds in all, and one that asks for a template up to
  90). A change may still have been made, so have the agent check before it tries again.
- **A `%` in a path:** even a call that only looks counts as a write if its path has a `%` in it, such as a Home
  Assistant history call with an encoded time (`T00%3A00`). Plain characters work (`T00:00`), and a `%` after the `?`
  is fine. Otherwise a target without `writes:` refuses it, and only `writes: open` allows it; UniFi Access always
  refuses it. [Why, and the one exception](docs/design.md#the-read-allowlist).
- **What the device's API leaves out:** UniFi Protect's has no list of past events or recordings, so *"What did the
  cameras see last night?"* has no call behind it, with labgate or without.
- **Some questions count as changes:** Home Assistant answers a few questions through a service call. Asking for the
  weather forecast, a calendar's events or a to-do list counts as looking. Every other service call counts as a change,
  and so does checking Home Assistant's configuration, which can install software. Without a `writes:` line that allows
  it, it's refused.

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

## labgate or Home Assistant's MCP server?

Home Assistant has an official way to let an AI app in: its [Model Context Protocol (MCP)
Server](https://www.home-assistant.io/integrations/mcp_server/). Both are good at different things:

| | Home Assistant's MCP Server | labgate |
|---|---|---|
| Covers | Home Assistant, and what you've connected to it | Home Assistant, UniFi, Proxmox [and more](#supported-devices), each directly |
| Changes | [Allowed by default](https://www.home-assistant.io/integrations/mcp_server/#configuration-options). You can make its main address read-only, or limit it to sets of tools you choose; its other addresses ignore those settings | Refused on every device until you [allow them](docs/design.md#writes-the-write-allowlist), down to single calls |
| Claude Desktop | Home Assistant [must be reachable from the internet](https://www.home-assistant.io/integrations/mcp_server/#example-claude) | Works from your computer over your home network when you're at home, or your VPN when you're away. **No need to expose your Home Assistant to the internet** |
| AI apps that run only in the cloud, such as a chat website | [Work, if Home Assistant is reachable from the internet](https://www.home-assistant.io/integrations/mcp_server/#prerequisites) | Don't work: the app has to run on a computer that can reach labgate |
| Setup | An integration in Home Assistant | A small container or virtual machine of its own |

**Why Claude Desktop differs:** Home Assistant's guide has you add it as a connector, and says "Claude connects to your
MCP server from the cloud, also when you use Claude Desktop." labgate's MCP server is a small program that Claude
Desktop starts on your own computer, so the connection to your home starts there too.

Reachable from the internet doesn't mean open to anyone: you still log in to Home Assistant to connect an app, and its
guide offers [Home Assistant Link](https://www.home-assistant.io/integrations/cloud/) for remote access. Not every app
needs remote access either: the guide's [example for
Codex](https://www.home-assistant.io/integrations/mcp_server/#example-codex) uses an address inside your home. [For
Claude Code](https://www.home-assistant.io/integrations/mcp_server/#example-claude-code), it asks for an HTTPS address
and uses your remote one.

- **Home Assistant's is simpler** if you only want to ask about Home Assistant or control it, and your AI app can
  already reach it.
- **labgate suits you better** if you want to look across several systems at once, or want finer control over what the
  agent may change.

With either one, what the agent reads goes to the AI model you use ([labgate's privacy page](PRIVACY.md)). This
describes Home Assistant's guide as it was on 26 December 2026, so check there for changes.

## Use it from Claude Desktop, Claude Code or another MCP client

Any agent with a shell can use the gateway with plain `ssh labgate …`. For one without a shell, or to allow and refuse
calls tool by tool, labgate comes with an **MCP server** that runs on the agent's machine, never on the gateway:

```mermaid
flowchart LR
  C[Claude Desktop, Claude Code<br/>or another MCP client] -- "MCP over stdio" --> M[labgate-mcp<br/>on the same machine,<br/>holds no keys]
  M -- "ssh, with your own key" --> G[labgate gateway<br/>holds the device keys]
  G -- "HTTPS, allowed calls only" --> D[Your devices]
```

- **The tools come from your gateway:** it offers only what your key's role may run, so there's no list to maintain.
- **Reads and writes are separate tools:** let the agent read freely and have your client ask you before each write.
- **Nothing new to trust with a secret:** it holds no credentials and opens no port, and the gateway still checks
  every call.
- **One Python file**, standard library only (Python 3.11 or later).

For Claude Code there's also a [plugin](plugin/), which adds two skills: one teaches Claude how to use the gateway, the
other [helps you set one up](#install). Two commands install the plugin. If your gateway is [installed](#install)
already, check first that `ssh labgate help` works from your machine (use your own `Host` alias from `~/.ssh/config` in
place of `labgate`, if you chose another). Up to 0.13.0 the installer prints `Host gw`: put `gw` there, or change that
line to `Host labgate gw`, which keeps both names.

```sh
claude plugin marketplace add sethkor/labgate
claude plugin install labgate@labgate --config gateway_host=labgate
```

For Claude Desktop's ordinary chats, releases after 0.13.0 have an [extension](mcp/README.md#claude-desktop): download it,
open it and check that the gateway is your `Host` alias.

Updates, pinning a release, permissions and other clients: [mcp/README.md](mcp/README.md).

### MCP or SSH?

Both make the same calls with the same key, and the gateway checks them the same way, so this is about convenience and
your client's permissions, not about what the gateway allows.

| Use | When |
|---|---|
| MCP | Your client has no shell (Claude Desktop), or you want it to allow reads and ask you before each write. A good default for single calls |
| SSH | Scripts, pipes and loops, sending one call's answer to another program, or an agent or machine without the MCP server set up |

An agent that has both can use both: MCP for most calls, and `ssh labgate …` when it needs a pipeline or the MCP server
isn't answering. If you rely on your client to ask before each write, make its rules for `ssh labgate …` just as strict:
over SSH, reads and writes are the same command to it.

## Install

**Using Claude Code?** [Install the plugin](#use-it-from-claude-desktop-claude-code-or-another-mcp-client) first, and ask
*"Help me set up labgate."* It takes you through the steps below. You still run the installer and type your keys into it
yourself, so Claude never has them. (In releases after 0.15.2.)

The guided installer, `labgate-install.sh`, does it all: it installs labgate, sets up your first device and checks that
it answers. Run it as root on one of these:

- **a Proxmox VE node:** it makes a small Debian container there and installs labgate in it;
- **any other machine with Debian 12 or 13, or Ubuntu Server 24.04 or 26.04 LTS**, such as a spare PC or a virtual
  machine on a NAS: it installs labgate on that machine. Set the machine aside for labgate, and **don't use the one
  your AI agent runs on**: an agent there could get at the keys ([where to run it](docs/placement.md)). (Not in 0.15.1
  or older: there, use [`install.sh`](#install-by-hand), on Debian only.)

**Raspberry Pi:** 64-bit Raspberry Pi OS (Debian 12 or 13) should work, but we haven't tested it. The 32-bit version
isn't supported. If you try it, please [open an issue](https://github.com/sethkor/labgate/issues) to say how it went.

**On a NAS or another machine that runs Docker,** use the Docker image instead: [docs/docker.md](docs/docker.md). Only if
your AI agent can't log in to that machine. (Not in 0.15.1 or older.)

You also need the computer your AI agent runs on, and an API key for one device.

**1. Download it and check it.** On the node or that machine, as root (on Ubuntu, run `sudo -i` first; put the [latest
release](https://github.com/sethkor/labgate/releases/latest)'s number in `v`; no `curl` there? `apt-get install curl`
first):

```sh
v=X.Y.Z
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-install.sh
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

The check must say `labgate-install.sh: OK`. If it says anything else, the file isn't the release's: delete it and
don't run it. The installer has its release's version and checksum built in, so it installs exactly that release.

That check shows the file arrived whole. It can't show who made it, because the checksums come from the same page. To
check that this repository's release workflow built it, run this before you run the installer, on any computer with the
[GitHub CLI](https://cli.github.com) signed in:

```sh
v=X.Y.Z
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-install.sh
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz.sigstore.json
gh attestation verify labgate-install.sh --bundle labgate-v$v.tar.gz.sigstore.json -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

If that's another computer, compare the file with the one you'll run: `sha256sum labgate-install.sh` (`shasum -a 256`
on a Mac) must print the same on both.

**2. Run it and answer its questions:**

```sh
sha256sum -c --ignore-missing SHA256SUMS && bash labgate-install.sh
```

(The check again, so a copy-paste of both steps never runs a file that failed it.)

Nothing changes until you say yes at the end, and Ctrl-C stops it at any time. It asks, in order, numbered as the
installer numbers them:

1. **The agent machine**, the computer your AI agent runs on:
   - **its address.** The gateway lets the agent's key in only from this address, so give the address the gateway
     *sees the agent connect from*. Usually that's the agent machine's own address, but anything in between changes
     it:
     - the agent at `192.0.2.10` connects straight to the gateway: give `192.0.2.10`;
     - the agent sits behind a router doing NAT, and its connections come out as `198.51.100.7`: give `198.51.100.7`;
     - the agent connects through a jump host at `203.0.113.5`: give `203.0.113.5`.

     An IP address or a DNS name (like `agent.example.com`) both work. A name is looked up once, now, so if that
     machine's address changes later, update the key.
   - **its SSH public key**: make it on the agent machine (`ssh-keygen -t ecdsa -b 384 -f ~/.ssh/labgate_gw`) and
     paste the `.pub` line, or type `make` to have one made for you: its private key is shown once, for you to copy, and
     never kept.
2. **An admin key** (optional, recommended): lets you change device keys later. Make it on the computer you work
   from, never on the agent machine, and give the address the gateway sees that computer connect from, as above. A key
   made in 1Password or another password manager works too, a separate one for each gateway
   ([docs/admin-keys.md](docs/admin-keys.md)).
3. **On Proxmox VE, the container's settings**: it suggests an ID, the host name `labgate`, a disk, the bridge `vmbr0`
   and an address from DHCP; change any you like. A fixed address (or one reserved in your router) is best, since the agent
   connects to it.

   **On any other machine, its other SSH logins**: keep them if SSH is how you reach that machine. Letting only labgate's
   own user log in over SSH is safer, but then you need the machine's own screen and keyboard, or its VM console.
   With no SSH server there yet it doesn't ask: only labgate's own user is let in.
4. **Your first device**: its type, a short name, its address (what you type in a browser to reach it) and its API
   key, which is typed hidden and goes straight to the gateway. To add more devices later, run
   `labgate-api init --add` there as root ([how](#change-settings-or-add-a-device)).
5. **Slack alerts** (optional): a webhook URL ([docs/slack.md](docs/slack.md)); press Enter to skip.

At the end it checks that the device answers, then prints a `Host labgate` block to add to the agent machine's
`~/.ssh/config` (and a `Host labgate-admin` block for your own computer, if you added an admin key) and a first call to
try, so `ssh labgate …` works as this README shows it. If the device didn't answer, it says the common causes and how to
check again. Up to 0.13.0 it prints `Host gw` and `Host gw-admin`: change them to `Host labgate gw` and
`Host labgate-admin gw-admin`, and both names work.

**Scripted installs.** `--non-interactive` asks nothing and takes every answer from a flag
(`bash labgate-install.sh --help` lists them all); the container settings keep their suggested values unless you
give `--vmid`, `--hostname`, `--storage`, `--bridge`, `--vlan`, `--ip` (`dhcp`, or an address like
`192.0.2.50/24` with `--gw`). On any other machine, give `--shared-host` (keep its other SSH logins) or
`--dedicated-host` (only labgate's user) in their place. Keys and secrets come from files, never the command line. For
example, a UniFi console named `unifi.home.arpa`, an agent connecting from `192.0.2.10` and an admin computer at
`192.0.2.20`:

```sh
bash labgate-install.sh --non-interactive \
  --agent-address 192.0.2.10 --agent-key ./labgate_gw.pub \
  --admin-key ./labgate_gw_admin.pub --admin-address 192.0.2.20 \
  --ip 192.0.2.50/24 --gw 192.0.2.1 \
  --device-type unifi-network --device-address unifi.home.arpa \
  --device-key-file ./unifi-api-key
```

Give the device's name if it has one. An IP address works too, but a device's certificate usually doesn't include its
address, so the certificate check described below would fail.

Use `--no-admin-key` instead of the two admin flags to skip it. Add `--dry-run` first to see what it would do
without changing anything. Its exit code says how it went:

- **0**: done, and the device answered the check (or a `--dry-run` or `--help` finished).
- **3**: labgate is installed, but the device didn't answer the check yet; the installer says how to check again once
  it's fixed.
- **anything else** (usually 1; 130 after Ctrl-C): it refused or failed, and in most cases says why. If that
  happened after it started making the container, the container may be left part-made. The installer's own refusals
  say so and how to remove it; if it stopped any other way, look for the container in Proxmox VE (the ID it
  suggested or you gave) and remove it (`pct stop <ID>; pct destroy <ID>`) before you run the installer again. On any
  other machine, run the installer again: it finishes what it started.

Most home devices come with a certificate nothing can check, which fails the device check (exit 3): the right fix is
in [docs/names-and-certificates.md](docs/names-and-certificates.md), and `--device-tls-insecure` turns
the check off for that device (still encrypted, but not verified). It's refused for `home-assistant` and
`unifi-access`, whose certificates labgate always checks.

**Every release is tested this way, once it's published** (a step of [the release
procedure](CONTRIBUTING.md#releasing-maintainers)): outside this repository's CI (which can only stand in for
Proxmox VE), the release's own `labgate-install.sh`, in non-interactive mode, installs it on a freshly built Proxmox VE
node, then calls the gateway as an agent would: a read must answer, and a write, a key change from the agent's key,
an unknown key and the agent's key from another address must all be refused.

### Install by hand

Every path runs the same [`install.sh`](install.sh) on a dedicated machine with Debian 12 or 13, or Ubuntu Server
24.04 or 26.04 LTS (0.15.1 and older: Debian only), from a pinned release (a version tag and the tarball's sha256, from
the [releases page](https://github.com/sethkor/labgate/releases)):

| Path | For | How |
|---|---|---|
| **Proxmox LXC** | Proxmox VE users who'd rather do each step themselves | On a node, as root: `packaging/proxmox/create-lxc.sh --keys ./authorized_keys --version vX.Y.Z --sha256 <sha256>`: an unprivileged Debian container, 1 core, 256 MB, then `install.sh` inside it |
| **Proxmox LXC image built by pvebakery** | Proxmox VE users who rebuild guests rather than patch them | pvebakery's [labgate example](https://github.com/sethkor/pvebakery/tree/main/examples/labgate): a container image built from a pinned release with `install.sh`, your keys supplied at launch, the device keys kept on a data volume across refreshes. An example to adapt; it hasn't been run on a real node yet |
| **VM through cloud-init** | Any hypervisor or cloud with Debian cloud images | [`packaging/cloud-init/user-data.yaml`](packaging/cloud-init/user-data.yaml): fill in the version, sha256 and keys |
| **install.sh** | A Debian or Ubuntu machine you've set aside for it, if you'd rather do each step yourself than use the guided installer | `sudo ./install.sh --keys ./authorized_keys` from the unpacked release. It installs what it needs, python3-yaml included. To see first what it would change, add `--dry-run`, which installs nothing: on a fresh machine, run `apt-get install python3-yaml` before a dry run, which needs it to read `labgate.yaml` |
| **Docker** | A NAS or another Docker host that **your AI agent can't log in to**: anyone who can run `docker` there can read the device keys | [docs/docker.md](docs/docker.md): the release's image, for amd64 and arm64, with a `compose.yaml`. On the agent's own computer, [only try it](#try-it-in-10-minutes-docker-try-only) |

Then, whichever path you took (pvebakery's example says where its keys and secrets go):

- **Keys:** one per caller, each with a role and `from=` its address
  ([example](packaging/config/authorized_keys.example)); keep your admin key off the agent machine
  ([docs/admin-keys.md](docs/admin-keys.md): what `from=` accepts, and why).
- **Config:** run `labgate-api init` as root on the gateway. It asks a few questions and writes
  `/etc/labgate/labgate.yaml`. [Run it again](#change-settings-or-add-a-device) to change a setting or add a device, or
  edit the file yourself ([example](packaging/config/labgate.yaml.example), [each device's lines](docs/devices.md)).
  Without `--config`, `install.sh` starts you with the example, which has a `unifi-network` device at a placeholder
  address: give `init` your console's address. If you don't have one, add your own device first, then take those lines
  out of the file (`targets:` can't be left empty).
- **Device keys:** `ssh -t labgate@<gateway> setkey UNIFI_NETWORK_API_KEY` from your admin key, or from a secrets
  manager ([docs/design.md](docs/design.md#plug-in-any-secret-manager)).
- **Slack** (optional): [docs/slack.md](docs/slack.md).

What's installed where, and all of `install.sh`'s options: [docs/design.md](docs/design.md#whats-installed-where). Where to
run it and why: [docs/placement.md](docs/placement.md).

### Change settings or add a device

Run `labgate-api init` again, as root on the gateway. It asks the same questions with your current settings as the
defaults, so Enter keeps each one, then asks for new devices:

```text
gateway name (lower-case letters and digits) [labgate]:
notifier (none or slack) [slack]:
home-assistant's URL [https://homeassistant.home.arpa:8123]:
home-assistant's writes (keep: your 3 rules; absent: read-only; open: any write) [keep]:
a new device's name, such as its type (just Enter: no more):
```

(Some questions are left out here.) `labgate-api init --add` asks only for new devices.

- **It shows what would change, and writes only if you answer `yes`.** Enter all the way through changes nothing.
- **It changes only the lines whose answers changed.** Your comments, rules and other settings stay as they are. If it
  can't change a line safely, it names the line and stops, with nothing written.
- **Your old file is kept** beside the new one, as `labgate.yaml.before-init-<date and time>`. Nothing removes these
  copies, so delete them once you're happy with the change.
- For a new device, it ends with the `setkey` commands to run from your admin key.
- To rename a device or take one out, edit the file. A new name means new key names, so save its keys again.

### Where your device keys are kept

The device keys and passwords you give the guided installer, or save with `setkey`, are kept on the gateway, **in plain
text**, in a file that only the gateway's own user and root can read. They can't be hashed as a website hashes your
password, because labgate has to send the real one to the device.

- **labgate doesn't give them to your agent.** The gateway adds the key to each call itself.
- **They're sent to your devices only over HTTPS.** labgate refuses a device address that starts with `http://`.
  It also checks the device's certificate, so nothing else can pose as the device and collect the key, unless you turn
  that check off.
- **The installer and `setkey` ask for a key at a hidden prompt,** so it isn't shown on your screen or saved in your
  shell history.
- **Who could read them:** anyone with root on the gateway or on the machine that hosts it, and anyone who can open a
  backup of it. Protect those backups as you would the keys.
- **So give each key the least access that does the job,** such as a read-only one where the device
  offers it, and don't reuse a password from anywhere else. [Each device's guide](docs/devices.md) says what to choose.

If you already use a secrets manager, labgate can [use the keys in it](docs/design.md#secrets-backends) instead. If the
gateway fetches them itself, the file holds the token it signs in to the manager with, if it needs one, and the fetched
keys are kept in a second file, in the gateway's memory (by default `/run/labgate/secrets`), also in plain text. If
whatever deploys your gateway delivers them, they're in the first file, as above. More: [the threat
model](docs/threat-model.md#assets).

### Upgrading and checking a release

**Before you upgrade:** if you installed with `--no-auto-updates`, give it again, or automatic updates get installed. You
don't need to give `--shared-host` again: the new release's `install.sh` sees that you used it, keeps it and says so
([more](docs/design.md#installshs-options)).

**In Docker,** [change the image](docs/docker.md#update-it) instead: it does the same checks as it starts.

**Upgrading:** run the new release's `install.sh` where labgate runs (on Proxmox VE, inside its container, however
you made it). It keeps your config, keys and secrets. If a version since yours changed what a line in your
`labgate.yaml` means, releases after 0.8.0 comment the line out or tell you, so read what `install.sh` prints
([details](docs/upgrading.md)).

**From 0.15.2 to 0.16.0:** nothing to change. `install.sh` refuses new DSA keys and new RSA keys under 3072 bits. One you
already use keeps working, with a warning, but give `--allow-old-keys` if you build a new gateway with it.
An AWS gateway's CA keeps working too; a new one has P-384 keys. `check` now says which SSH keys to replace and which TLS
version each device uses. If you check release tags yourself, get labgate's new release key from this one
([details](docs/upgrading.md#from-0152-to-0160)).

**From 0.15.1 to 0.15.2:** nothing to change, and no need to upgrade a gateway that works. The guided installer now also
installs on a Debian machine without Proxmox VE, labgate installs on Ubuntu Server 24.04 and 26.04 LTS too, and you can
run it in [Docker](docs/docker.md). If you tried it in Docker before, a rebuilt image needs `-e LABGATE_TRY=1`
([the command](#try-it-in-10-minutes-docker-try-only)).

**From 0.15.0 to 0.15.1:** nothing to change. Update the Claude Code plugin or the Claude Desktop extension, and your
agent can show a UniFi Protect camera live in a window. Claude Desktop also gets the plugin's advice on using your
devices ([details](docs/upgrading.md#from-0150-to-0151)).

**From 0.14.1 to 0.15.0:** upgrade the gateway: it's stricter about which calls count as reads, and it no longer follows a
device's redirects. Most people have nothing to change, but read
[what to check first](docs/upgrading.md#from-0141-to-0150). With the GitHub or AWS plugin, run its own installer again too.

**From 0.14.0 to 0.14.1:** nothing to change. The gateway works as before; only the plugin's advice and the guides are new
([details](docs/upgrading.md#from-0140-to-0141)).

**From 0.13.0 to 0.14.0:** nothing to change on the gateway. The usual SSH alias is now `labgate`, not `gw`: if you use
the Claude Code plugin and never gave it your gateway's name, set it to `gw` after you update the plugin
([details](docs/upgrading.md#from-0130-to-0140)).

**From 0.12.0 or 0.12.1 to 0.13.0:** nothing to change. labgate can now read from Frigate, if you add it
([details](docs/upgrading.md#from-0120-or-0121-to-0130)).

**From 0.11.0 or 0.11.1 to 0.12.0:** nothing to change. `labgate-api init` can now change your settings and add devices
([details](docs/upgrading.md#from-0110-or-0111-to-0120)).

**From 0.10.0 to 0.11.0:** nothing to change, but your agent can now do two new things: fetch pictures and files, such as
a camera's, and listen to events from Home Assistant, UniFi Protect and UniFi Access as they happen ([details, and how to
turn them off](docs/upgrading.md#from-0100-to-0110)).

**From 0.9.0 to 0.10.0:** nothing to change, unless your agent uploads JSON under a rule with `files: raw`: a few more
JSON content types are refused ([details](docs/upgrading.md#from-090-to-0100)).

**From 0.8.0 to 0.9.0:** nothing to change, unless a rule has `files: raw`: it now refuses JSON and form content types
([details](docs/upgrading.md#from-080-to-090)).

**From 0.7.0 to 0.8.0:** nothing to change, but `writes: open` now also allows sending files
([details](docs/upgrading.md#from-070-to-080)).

**From 0.6.0 or older to 0.7.0 or later:** the same command is all it takes. Two kinds of line in `labgate.yaml` did
nothing before and would start to matter: a `writes:` rule with a webhook in its path, and a `writes:` line for UniFi
Access. If you have any, `install.sh` comments them out, so your agent may do what it could do before, tells you which,
and keeps your old file beside it. (A file you give with `--config` is installed as it is, with a warning about such
lines.) To turn one on, or if you don't upgrade with `install.sh`, see [Upgrading, with examples](docs/upgrading.md).

Two things do change. Your admin key is no longer held to reads on UniFi Access. And a few calls that only look now
count as reads: Home Assistant's weather forecast, calendar events and to-do lists, four of its WebSocket messages, and
UniFi Access's log export. They need no `writes:` line, and with Slack they're no longer posted, only logged.

If a script of yours reads labgate's answers, check it when you upgrade from 0.4.0 or older: since 0.5.0 a `--jq`
filter that fails exits 5 with its error on stderr (it used to exit 0 with the error in the answer), and the line that
says an answer was cut short is on stderr too, not at the end of the answer.

**Checking a release** (optional): its tarball's provenance attestation, pinned to the release workflow on `main`
(why the pins matter, and checking the signed tag: [docs/verify-release.md](docs/verify-release.md)). For the guided
installer or the Claude Desktop extension, put its name in place of the tarball's as the file to check; the bundle is the
same.

```sh
v=X.Y.Z
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz
curl -fLO https://github.com/sethkor/labgate/releases/download/v$v/labgate-v$v.tar.gz.sigstore.json
gh attestation verify labgate-v$v.tar.gz --bundle labgate-v$v.tar.gz.sigstore.json -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

## Try it in 10 minutes (Docker: try-only)

> **Try-only.** Whoever can run `docker` on a machine can read the keys inside its containers, so beside your agent it
> gives away the very thing labgate protects. Use this to see how it behaves, with test keys. For real use, [install
> it](#install) as above, or run it [in Docker on a machine your agent can't log in to](docs/docker.md).

```sh
git clone https://github.com/sethkor/labgate && cd labgate
docker build -f packaging/docker/Dockerfile -t labgate-try .

# Two throwaway keys for the try (from= is optional in the try container only): an agent key for calls, as a
# real agent's, and an admin key for setkey
ssh-keygen -t ecdsa -b 384 -N '' -f ./try-agent
ssh-keygen -t ecdsa -b 384 -N '' -f ./try-admin
{ printf 'restrict,command="/usr/local/bin/labgate-ssh agent" %s\n' "$(cut -d' ' -f1,2 try-agent.pub)"
  printf 'restrict,pty,command="/usr/local/bin/labgate-ssh admin" %s\n' "$(cut -d' ' -f1,2 try-admin.pub)"; } > try-keys

# Your console's address: the example config's unifi-network target, read-only
sed 's|https://unifi.home.arpa|https://<your console>|' packaging/config/labgate.yaml.example > try.yaml

docker run --rm -d --name labgate-try -p 127.0.0.1:2222:22 -e LABGATE_TRY=1 \
  -v "$PWD/try-keys:/files/authorized_keys:ro" -v "$PWD/try.yaml:/files/labgate.yaml:ro" labgate-try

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
- **`LABGATE_TRY=1` makes it a try:** keys work from any address, and nothing is kept when the container goes. The
  example config posts nothing (`notify: none`).

## Related gateways

labgate is one of several small gateways, each holding one kind of power, so taking over one gives an attacker only
what that one holds ([design](docs/design.md#one-gateway-per-trust-domain)):

```mermaid
flowchart LR
  A[Agent machine<br/>SSH keys only, no device<br/>or bot tokens] -- "ssh: device API calls" --> L[labgate<br/>holds device API keys]
  L --> D[Router, NVR, Home Assistant,<br/>Proxmox VE, Backup Server,<br/>Frigate]
  P[You, with your<br/>authenticator app] -- "6-digit code" --> B[pvebreakglass<br/>on the Proxmox nodes]
  B -- "root SSH certificate,<br/>one hour, one address" --> N[Proxmox VE nodes]
  K[Whoever holds<br/>its own SSH key] -- "ssh: read-only<br/>logs and checks" --> LN[labgate-node<br/>on the Proxmox nodes]
  LN --> N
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
  asked, and every use is announced. No standing root key sits on any machine.
- **[`labgate-node`](docs/proxmox-node.md)** is a small program for your Proxmox VE nodes: read-only logs and checks, on
  the node and in its guests, over SSH with a key that can do nothing else. It's in releases after 0.16.0.
- **An ops gateway** is the plan for the Proxmox nodes, apart from the API gateway (this repository) that
  holds your devices' keys, so that taking over one never gives the other's power. **It isn't built yet**, so your agent
  can't use `labgate-node` through labgate or its MCP tools ([where it stands](docs/design.md#components)).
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
- [Setting up each device](docs/devices.md): a least-privilege key, the settings and the first calls for UniFi
  Network, UniFi Protect, UniFi Access, Home Assistant, Proxmox VE, Proxmox Backup Server and Frigate
- [Logs and checks on a Proxmox VE node](docs/proxmox-node.md): `labgate-node`, for what Proxmox VE's API doesn't show,
  with an SSH key of its own
- [MCP server, Claude Code plugin and Claude Desktop extension](mcp/README.md): labgate's
  tools in Claude Desktop, Claude Code and other MCP clients, with reads and writes as separate tools
- [Placement](docs/placement.md): where the gateway should live, and where it shouldn't
- [Docker](docs/docker.md): labgate on a NAS or another Docker host that the agent can't log in to
- [Names and certificates](docs/names-and-certificates.md): internal names, a private CA, and publicly-trusted device
  certificates from a registered domain without publishing addresses or making devices reachable
- [Post-quantum status](docs/post-quantum.md): which of labgate's connections and keys a future quantum computer
  could break, and what to do now
- [The gateway's own SSH keys](docs/host-keys.md): changing its host key with no warnings, and allowing only
  post-quantum connections
- [Verifying a release](docs/verify-release.md): the tarball's provenance and the signed tag
- [Extending labgate](docs/extending.md): more devices of a known type, plugins for new ones, and getting one built in
- [Admin keys](docs/admin-keys.md): a dedicated admin key per gateway, kept away from the agent
- [Slack alerts](docs/slack.md): the app and webhook for the audit posts, and `notify: none`
- [Privacy](PRIVACY.md): where your data goes and what is stored (the project collects nothing)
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

Debian 12 and 13 and Ubuntu Server 24.04 and 26.04 LTS as the gateway (CI installs it on all four, as root, twice), with
the system's own python3 and python3-yaml. The test suite runs the device modules against local HTTPS stubs, never a
real device (for those, see [In daily use](#in-daily-use)), and fuzzes the `labgate.yaml` loader and the `writes:` rule
matching with generated input (the system's python3-hypothesis). The MCP server's tests use a stand-in `ssh` that never
connects. If you run labgate against a device or setup the docs don't name yet, an issue or a discussion saying whether
it worked helps others.

## AI assistance

AI tools have helped write this repository, the code and its tests included. Every change is reviewed and tested
before it's merged.

## Sponsoring

If labgate is useful to you, you can [sponsor its development](https://github.com/sponsors/sethkor). It's a
thank-you: sponsorship buys no priority or support.

## Licence

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
