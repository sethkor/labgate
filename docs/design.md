# Design

labgate is a pattern and its code: **a small gateway that holds the credentials, and an agent that holds none.**
The agent asks the gateway, over SSH, to make a call. The gateway checks who is asking and what kind of call it is,
logs it, announces it if it changes anything, makes it with its own credential and returns the answer.

Licence: Apache-2.0. Threat model: [threat-model.md](threat-model.md).

## Components

| Component | Status | Holds | Interface |
|---|---|---|---|
| **API gateway** (`labgate-api`) | Released | Device API credentials (UniFi Network, Protect and Access consoles, Home Assistant, Proxmox VE, Proxmox Backup Server, Frigate) | A general REST and WebSocket proxy: `labgate-api <target> <METHOD> <path> [body] [--jq FILTER] [--max N]`, plus a few named verbs |
| **Ops gateway** | Not built yet. The two node programs it would use exist: the next two rows | SSH keys for your Proxmox nodes, each tied to one program there | Fixed commands with argument checks, no free-form paths |
| **`labgate-node`**, on each Proxmox node | In releases after 0.16.0, [with an SSH key of its own](proxmox-node.md) | No credential. It runs as root | Read-only logs and checks, on the node and in its guests |
| **[pvebreakglass](https://github.com/sethkor/pvebreakglass)**, on the Proxmox nodes | Released, as a project of its own | The key that signs short-lived SSH certificates for root | A 6-digit code gets a root certificate for an hour |

**What each gateway is for.** The API gateway talks to your devices' web APIs, with their keys. The ops gateway is for the
machines underneath, your Proxmox nodes, where the way in is SSH and ends at root. They're kept apart so that taking over
one never gives the other's power ([why](#one-gateway-per-trust-domain)): each gets **its own guest**. Where these pages
say only "the gateway", or `labgate`, they mean the API gateway.

## What's installed where

- **Root-owned, in `/etc/labgate`:** the entry `labgate-api` and the forced-command wrapper `labgate-ssh` (both
  linked from `/usr/local/bin`), the code `lib/labgate/`, your own plugins `lib/plugins/`, `labgate.yaml` and the
  Slack webhook files.
- **Owned by the gateway user** (`labgate`, home `/var/lib/labgate`): only its secrets
  (`~/.config/labgate/secrets.env`, `gateway.secrets_file`) and its state (`~/.local/state/labgate`,
  `gateway.state_dir`).
- **Those two paths must be below that home (`~/...`) and apart from each other.** `install.sh` refuses anything
  else, a `..` or a symlink on the way, before it changes anything, then has the gateway user make them itself
  (root makes only the home). The gateway refuses a path outside its home at every call.
- **On your Proxmox nodes: nothing,** unless you put [`labgate-node`](proxmox-node.md) there yourself. `install.sh`
  never touches a node.
- **Roles:** `agent` (the caller, `gateway.caller_role`) and `admin`; plugins can add more. `help --json` lists
  exactly what a role may run, for tools like an MCP adapter.

### `install.sh`'s options

Run `install.sh` as root from an unpacked release. Every option can be left out:

| Option | What it does |
|---|---|
| `--keys FILE` | Checks the SSH keys in `FILE` and installs them, replacing the ones there ([admin-keys.md](admin-keys.md#the-key-line)) |
| `--config FILE` | Installs `FILE` as `labgate.yaml`. Without it, the one there is kept, or the example is installed the first time |
| `--slack-webhook FILE` | Installs the alerts channel's webhook, from a file holding just its URL ([slack.md](slack.md#3-install-the-url-on-the-gateway)) |
| `--slack-routine-webhook FILE` | The same for the routine channel |
| `--dry-run` | Shows what would change and changes nothing. It doesn't need root, but does need `python3-yaml` |
| `--keys-only` | Checks and installs `--keys` and does nothing else, for example to replace a key |
| `--check-keys` | Only checks `--keys`: changes nothing, and runs on any machine, without root |
| `--allow-any-source` | Accepts keys with no `from=`, or with a very wide one. For trying labgate out in Docker |
| `--allow-old-keys` | Warns about a DSA key, or an RSA key under 3072 bits, instead of refusing it: only to keep one that's in use until you replace it. One that's already installed on this machine for the same role doesn't need it ([which keys labgate takes](admin-keys.md#which-kinds-of-key-work)) |
| `--shared-host` | Leaves other users' SSH logins alone, for a machine people also log in to. Not recommended: [what it leaves out](threat-model.md#residual-risks). Later runs keep it |
| `--dedicated-host` | Undoes an earlier `--shared-host`: only the gateway's user can log in over SSH. A first install does that anyway |
| `--no-auto-updates` | Doesn't install `unattended-upgrades`, which installs the system's security updates. For a machine you patch or rebuild yourself |
| `--skip-code` | Leaves the gateway's code out. Only for testing the installer |

**`install.sh` remembers `--shared-host`.** The file it writes for the SSH server,
`/etc/ssh/sshd_config.d/50-labgate.conf`, says in a comment that you used it. A later run without the option finds that,
keeps the machine's SSH logins as they are, and says so. An upgrade from an older release does too, because it's the new
release's `install.sh` that runs. To let only the gateway's user log in from now on, give `--dedicated-host`: everyone
else, you included, then needs the machine's own console.

- **Give `--shared-host` again if that file is gone or its comments were removed.** Without them the installer can't
  tell, and stops everyone but the gateway's user from logging in over SSH.
- **Give it again whenever you run the `install.sh` of 0.14.1 or older,** which doesn't remember it.
- **Give `--no-auto-updates` again at every run, upgrades included.** The installer doesn't remember that one, and
  installs automatic updates without it.

## One gateway per trust domain

The split is the security feature. Each gateway holds one kind of power, and a guest that held both would give an
attacker the union:

| | API gateway | Ops gateway ([not built yet](#components)) |
|---|---|---|
| Holds | Long-lived device admin credentials | SSH keys for the nodes, and the path to root on them |
| Main risk | Parses large, attacker-influenced device responses all day | Leads to root, so its code and surface stay tiny |
| A compromise gives | Device credentials, no way to root | A way to root, no device credentials |
| Audience | Anyone with Home Assistant, UniFi or Frigate; Proxmox optional | Proxmox users |

The same rule applies within one kind. If two sets of credentials serve different callers or carry different risk,
give each set its own gateway (its own guest, keys, secrets file and alerts) rather than more roles on one. Two
examples are your devices and a bot account's credentials. Taking over one gateway then yields only what that one
holds. How a bot account's gateway, a PR gate for AI reviews and a read-only cloud gateway would look:
[bot-gateways.md](bot-gateways.md) (a pattern; the GitHub writes gateway and the read-only AWS gateway ship:
[github.md](github.md), [aws.md](aws.md)).

The API gateway is useful on its own and came first. The ops gateway's riskiest part, short-lived root on the nodes,
is published on its own as [pvebreakglass](https://github.com/sethkor/pvebreakglass): you type a 6-digit code from
your authenticator app and get a root SSH certificate that works for one hour, from one address, with every use
announced. [`labgate-node`](proxmox-node.md) gives read-only logs and checks on the nodes and in their guests, and can
be used today with an SSH key of its own. The gateway that would hold that key isn't built yet, so an agent can't reach
`labgate-node` through labgate or its MCP tools.

## Placement: outside the agent's trust domain

The gateway helps only if **nothing that compromises the agent can also read the gateway's files or memory.** So:

- **Its own guest:** an unprivileged container or a VM, on a host the agent doesn't run on and can't log in to.
- **Never on the agent's host,** directly or in Docker. Membership of the `docker` group is root on that host in all but
  name. The agent, its tools and its plugins usually run as that user, so they could mount the container's volumes and
  read the secrets file. That is the one thing labgate exists to prevent. There, the Docker image is for trying labgate
  with test credentials, never for real ones. On a separate Docker host that the agent can't log in to, it's supported
  ([docker.md](docker.md)); labgate can't tell the two apart, so that check is yours.
- **Trust the gateway's host as much as the devices.** Root on the hypervisor or host can read everything in the
  gateway, and an unprivileged container doesn't change that. Run the gateway on a host whose administrators you'd
  trust with the device credentials themselves.
- **Network:** only the agent and admin hosts reach the gateway's SSH port, and the agent's host can't reach the
  devices' management interfaces at all.

Sizing, the firewall table and addressing are in [placement.md](placement.md).

## SSH forced command: the interface and the boundary

```mermaid
sequenceDiagram
  participant A as Agent
  participant S as sshd
  participant F as forced command
  participant L as labgate-api
  participant J as journal
  participant K as Slack
  participant D as device
  A->>S: ssh gw.home.arpa ha GET /states --jq '…'
  S->>F: key matched: role from the key line, from= checked
  F->>L: words split shell-style (no shell), role set from the key line
  L->>L: role known? target enabled? read or write? writes: allows it?
  alt write or admin call (first of its 5-minute window)
    L->>J: event=call … status=start
    L->>K: ✏️ role@source: ha POST /services/… (id), to the routine channel
  end
  L->>D: HTTPS with the device credential, verified
  D-->>L: response
  L->>J: event=call … status=200
  L-->>A: filtered, capped response
```

- **sshd** accepts public keys only, for one user, with forwarding off and no `~/.ssh/rc`. (With
  [`--shared-host`](#installshs-options) that holds for the gateway's user, and others can log in too.) `authorized_keys` is
  root-owned and outside the gateway user's home, so nothing the gateway user does can add a key.
- **Every key line** has `restrict`, a `from=` list and `command="… <role>"`:

  ```
  restrict,from="192.0.2.20",command="/usr/local/bin/labgate-ssh agent" ecdsa-sha2-nistp384 AAAA… agent@workstation
  restrict,pty,from="192.0.2.30",command="/usr/local/bin/labgate-ssh admin" ecdsa-sha2-nistp384 AAAA… admin@laptop
  ```

  Only the admin line gets `pty`, because only `setkey` and `delkey` need a terminal. `install.sh` checks every line:
  `restrict` first, then only `command=`, `from=`, `pty` (admin), `expiry-time=` and `verify-required`, each once,
  in any case, with no backslash in a value (sshd would read `\"` as a quote). `from=` takes addresses and
  networks only, negated entries too: a host name or a pattern (`*`, `?`) is refused outright, because sshd can
  match those against the client's reverse DNS name when the site has `UseDNS` on, which labgate leaves alone (it
  reaches every user of a shared host); an address can't be widened that way. It treats a `from=` with a network
  wider than a /8 (IPv4) or /16 (IPv6), or one over an IPv6 prefix that holds IPv4 addresses (6to4, Teredo, NAT64)
  and wider than a /8 of those (`0.0.0.0/0`, `::/0`), as no `from=`: both need `--allow-any-source` (trying
  it out in Docker). A `from=` with no entry that isn't negated, or an octet with a leading zero, is refused
  outright. That check catches mistakes; it doesn't guarantee a narrow source, which is yours to write. The Docker
  image also refuses to start with a key whose `from=` holds the Docker network's own gateway address, as clients
  whose address Docker hides all seem to have that one ([docker.md](docker.md#which-address-does-labgate-see)).
- **The forced command** reads `SSH_ORIGINAL_COMMAND` and splits it with shell quoting rules. A line it can't
  parse is refused and logged. It sets the role from its own argument, overwriting the role variables in the
  environment. It refuses `setkey` or `delkey` anywhere in the words from any role but admin, then starts the
  CLI. No shell runs: `;`, `|` and `$(…)` reach the CLI as plain text.
- **The CLI** refuses a role it doesn't know before it reads anything. Bodies come inline or on stdin (`@-`).
  `@file` is refused, because the file could be the secrets file. `--` ends the options, so a path starting with
  `-` can't be read as one.

Why SSH: it is mature and audited, it is already on every admin's machine, and it binds identity to a key the client
keeps. `from=` and forced commands give per-key limits on source and command with no extra code. Nothing on the
gateway is reachable before authentication except sshd.

## Roles

A role is the forced command's argument on the key line. The client can't choose it.

| Role | May | With Slack |
|---|---|---|
| The caller role (`agent` by default: `gateway.caller_role`) | Calls to the enabled targets (reads, and the writes each target's `writes:` allows), `check`, `help`, `classify` | Writes post before they are sent, to the routine channel if there is one (the first of each 5-minute window, then a count). Reads stay in the journal |
| `admin` | Everything, plus `setkey <NAME>` and `delkey <NAME>` (with `ssh -t`). `writes:` doesn't limit it, but a target's own gate (UniFi Access's path checks, Frigate's list of reads, a plugin's own rules) still does | Admin calls, reads included, post before they act, grouped like writes. Every `setkey`/`delkey` posts "starting" and is **refused if that post fails** |
| Narrow roles (from plugins) | One or two fixed verbs for one job, with their own `from=` | Refusals post |

A narrow role lets a script have one capability without the caller role's reach. A new role is added in code with
its own rules, and a role nothing defines is refused. It never falls back to the caller role.

## Reads and writes

### The read allowlist

`GET` and `HEAD` are reads, with exceptions per target. For example, a UniFi Network `GET` with a `dl` path segment is
a write, because such a download can be a backup that contains the console's secrets. So is a Home Assistant `GET`
with a `stream`, `camera_proxy_stream` or `follow` segment: those answers never end
([listen](#listen-a-devices-events-for-a-while) for events instead). A few `POST`s that only query are reads (Home
Assistant's template render and three of its services that only return data, some UniFi report queries, UniFi Access's
log fetch and log export), and so is a short list of Home Assistant WebSocket message types. Everything else is a
write, including:

- any path with `%`, because encoding could hide the checks below. The one exception is a `GET` or `HEAD` of a Proxmox
  Backup Server task, its `/log` or its `/status`: a task's id can hold an escaped character (`%5Cx3a` for a `:`), so
  a path that matches a task's exact pattern, with no other encoding in it, is a read (send the
  id's colons as they are: a `%3A` makes it a write);
- any path with `;`, `\`, `//`, or a `.` or `..` segment, whatever the method;
- any path with a `webhook` segment, whatever the method;
- unknown WebSocket message types and unknown methods;
- [listening](#listen-a-devices-events-for-a-while) to Home Assistant for anything but a short list of event types.

A REST path with a `#` (what follows it would never be sent), or over 1000 characters before its query string, is
refused on every target, for every role and whatever `writes:` says, so the log and Slack show exactly what the device
gets.

UniFi Access is stricter about paths: one with `%`, `//`, `;`, `\`, or a `.` or `..` segment is refused outright, a read's too, for
every role and whatever `writes:` says. Its API has no such paths.

Frigate's reads are a fixed list, for every role and whatever `writes:` says: a `GET` or `HEAD` of any other path is
refused. Some of its answers hold passwords or stream addresses, some of its `GET`s make it connect to an address the caller
gives, and some never end ([the list](devices.md#4-first-reads-6)).

A new read is added with a test, never inferred, and only when it's certain to change nothing. Home Assistant's two
configuration checks (`POST /config/core/check_config` and the WebSocket message `validate_config`) stay writes for that
reason: either can install the packages an integration needs. A rule can allow them.

A `ws` call returns one answer and closes, so subscriptions don't work with it, except `render_template`: Home Assistant
sends its text as an event, and labgate waits up to 30 seconds for the first one. A template that fails is an error with
Home Assistant's reason. For other events, there's `listen`. Every other `ws` call has 60 seconds in all: with no answer
by then it fails, and says that the request was sent, so check before you repeat a change.

### `listen`: a device's events for a while

Ask your agent *"Tell me if someone rings the doorbell in the next two minutes"*. It works as installed, with nothing to
set: labgate opens the device's event feed, waits, and returns what came as one answer. By hand, that's:

```sh
ssh labgate "unifi-protect listen '{\"feed\": \"events\", \"seconds\": 120, \"events\": 1, \"match\": {\"item.type\": \"ring\"}}'"
```

And this waits up to a minute for a door to open, with Home Assistant:

```sh
ssh labgate "home-assistant listen '{\"type\": \"subscribe_events\", \"event_type\": \"state_changed\", \"seconds\": 60, \"events\": 1, \"match\": {\"data.entity_id\": \"binary_sensor.front_door\", \"data.new_state.state\": \"on\"}}'"
```

What the JSON object can have:

| Key | What it does |
|---|---|
| `seconds` | How long to listen at most: 30 unless given, up to `gateway.max_listen_seconds` (default 300) |
| `events` | How many events to return at most, up to `gateway.max_listen_events` (default 100) |
| `match` | Return only events with these values: a dotted path to a value, or to a list of values, any of which will do. Every path must match. A number in a path picks from a list |
| The rest | What to listen to, by device, in the next table |

| Device | What to listen to | Read or write |
|---|---|---|
| UniFi Protect | `"feed"`: `events` (motion, rings, detections), `devices` or `updates` | Always a read |
| UniFi Access | Nothing to give: it has one feed, its notifications. The token needs `view:device` | Always a read |
| Home Assistant | `"type": "subscribe_events"` with an `event_type`, or `"type": "subscribe_trigger"` with a `trigger` | A read for one of the event types below. A write for any other, for `*` or no event type, and for every trigger |

- **The answer** is `{"events": […], "ended": …, "seconds": …, "seen": …}`. `ended` says why it stopped: `events` (it has
  as many as you asked for), `time`, `size` (`max_response_mib`), or `lost` (the connection ended first, and the exit
  code is 1). `seen` counts every event that came, those `match` left out too.
- **Only what happens while it listens is returned.** Something that happened between two calls isn't in either.
- **Home Assistant's event types that are reads** are the ones it lets a user who isn't an administrator listen to:
  `state_changed`, `shopping_list_updated`, and those that say its own setup changed, such as `entity_registry_updated`
  (`READ_EVENTS` in `lib/labgate/targets/home_assistant.py`).
- **Why the rest are writes:** a trigger can register a webhook or subscribe to a message queue, `call_service` events
  hold what was sent to a service, such as an alarm's code, and a custom event can hold anything. `writes: open`
  allows them all ([what an agent could pick up](threat-model.md#residual-risks)), and a `ws:` rule allows either type
  of message, by its `type`. The MCP server offers a tool for them, `<gw>_<target>_listen_write`, only with one of
  these.
- **Two calls can listen at once.** One more is refused (`listen-busy`) until one ends. A listener stops as soon as its
  SSH client has gone. `gateway.max_listeners` in `labgate.yaml` changes the number, and **`max_listeners: 0` turns
  listening off**, for your admin key too.
- **The log** has a line for each when it starts, and one when it ends, with `events=` and `seconds=`, never an event's
  content.
- **UniFi Access may leave out doorbell calls**, which its reference says it sends ([what we
  saw](devices.md#4-first-reads-2)).
- UniFi Protect's `events` feed and UniFi Access's have been tried on a real console. Protect's `devices` and `updates`
  are built from Ubiquiti's API reference and haven't been yet.

### `writes:`, the write allowlist

Each device target in `labgate.yaml` says what may be written:

| `writes:` | Effect |
|---|---|
| (absent) | **Read-only, the default.** Every write is refused, and the refusal posts |
| `open` | Any write goes, posted first when Slack is set up |
| rules | Only what a rule allows goes: a method and a path pattern, optionally the query parameters and the body's top-level keys it may have, required values, and the roles the rule applies to |
| presets, such as `[lights]` | Only what those ready-made sets of rules allow ([the names](../README.md#example-let-your-agent-control-the-lights)). To add rules of your own, use `presets:` and `rules:` together |

```yaml
targets:
  proxmox-ve:
    url: https://pve.home.arpa:8006
    writes:
      rules:
        - POST /nodes/{node}/qemu/{vmid}/status/start
        - method: POST
          path: /nodes/{node}/qemu/{vmid}/status/shutdown
          match: {vmid: "1[0-9][0-9]"}
        - method: DELETE
          path: /nodes/{node}/qemu/{vmid}
          match: {vmid: "9[0-9][0-9]"}
          query: [purge]
```

Presets and rules together:

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes:
      presets: [lights]
      rules:
        - DELETE /states/sensor.old
```

- **A preset lists what it allows.** None is "everything except locks": a script, a scene, an automation or Home
  Assistant's `homeassistant.turn_on` can reach a lock too, so a list of what's refused couldn't keep that promise.
- **A released preset never changes.** A wider one gets a new name, so an upgrade never lets an agent do more because of a
  name already in your file.
- Presets are for the caller role, and for ordinary calls: a WebSocket `call_service` still needs a `ws:` rule. The log
  shows which service an ordinary call used, and only the message type of a WebSocket one.
- `{name}` is one whole path segment, and `match:` narrows it with a pattern that must match in full.
- With rules, a path with `//`, `%`, `\`, or a `.` or `..` segment is refused before any rule is looked at.
- No `query:` means the call may have no query string. `query:` lists the parameters it may have, by name. Their values
  aren't checked, so list only those you'd accept any value for. A `;` in a query string is refused. A name can't be in
  both `query:` and `body:`: Proxmox VE, for one, takes the query's value over the body's, which would get round
  `values:`.
- A path with a `webhook` segment needs a rule that spells out that segment and everything after it, with no `{name}`:
  the webhook's id decides what the call sets off. The agent can see the id in `help`.
  A `{name}` there is a bad rule (see below). labgate 0.6.0 and older loaded any webhook rule but never allowed the
  call, so check yours before you upgrade.
- No `body:` means the call may have no body. `body:` lists the keys allowed, and `values:` pins a key's value.
- No `files:` means the call can't send a file. `files:` says it does: see [uploads](#uploads-sending-a-file).
- `roles:` defaults to the caller role. The admin role isn't limited, so naming it in a rule is an error.
- A bad rule, or a role the gateway doesn't have, refuses every call and names the file and line.

The check runs before anything is sent, and before any secret-source read. To write rules from what the agent
actually does, run with `open` for a while, then run `labgate-api allow suggest <target> --since <when>` on the
gateway. It reads the journal and prints rules that allow exactly the writes it saw. It never changes the file. The
journal doesn't record bodies, so a call that may have had one (`POST`, `PUT`, `PATCH`) gets a preset if one covers it,
which allows more than the call seen, and the draft says what. The others, and Home Assistant WebSocket writes, are
printed commented out for a person to finish ([an example, step by
step](../README.md#example-draft-the-rules-from-what-your-agent-did)).

Query parameters are the exception to "exactly". With `open` the journal doesn't name them, so a write that had some is
only listed in a comment, for you to write its rule with `query:`. For a write that a rule allowed, the journal has the
names but not the values, so the printed rule lists them in `query:`. It then takes any value for them, and the call
without them.

### Uploads: sending a file

A `POST`, `PUT` or `PATCH` can send files instead of JSON. The bytes come from the agent's machine on standard input,
and the agent says how many there are:

```sh
size=$(($(wc -c < debian.iso)))
ssh labgate "proxmox-ve POST /nodes/pve-a/storage/local/upload --form-field content=iso --form-file filename=debian.iso:$size" < debian.iso
```

| Option | What it sends |
|---|---|
| `--form-file <field>=<file name>:<bytes>[:<content type>]` | A file in a form (`multipart/form-data`), which most devices want. Repeat it for several files, and send them one after another: `cat key.pem cert.pem \| ssh labgate "…"` |
| `--form-field <name>=<value>` | A text field of the same form. Repeat it for more |
| `--upload <bytes>` | One file as the whole body, with no form. `--upload-type <type>` gives its content type |

**`writes:` decides, as for any write.** `writes: open` allows any upload, on purpose: `open` means any write, and
sending a file is one, so it has no setting of its own. `check` says so for each such target. A rule allows one only if
it has `files:`:

```yaml
targets:
  proxmox-ve:
    url: https://pve.home.arpa:8006
    writes:
      rules:
        - method: POST
          path: /nodes/{node}/storage/local/upload
          files: [filename]
          body: [content]
          values: {content: iso, filename: '[A-Za-z0-9_.-]+[.]iso'}
```

- `files:` lists the form fields that may hold a file. The call must send at least one, and no other. `files: raw`
  allows `--upload` instead.
- **`files: raw` doesn't check the body.** It refuses the content types that carry parameters, JSON and forms, but the
  agent says what the type is, and some devices read parameters from a body whatever its type. Home Assistant reads JSON
  that way. So use it only for a path that takes a file and nothing else.
- `body:` lists the form's text fields, and `values:` pins them, as for JSON. For a field in `files:`, `values:` checks
  the **file's name**, which is often what decides what gets replaced.
- A rule with `files:` allows only uploads, never the same call with JSON. A rule without it never allows an upload.
- **Nobody checks what's in the file**, or that it's what its name says.

How it behaves:

- **An upload is always a write:** posted first with Slack, and refused on a read-only target, from the admin key too.
  Once a target's `writes:` is `open` or has a `files:` rule, the admin key can send it any file. A call that only reads
  can't carry one.
- The file is passed on as it arrives and never held whole or kept on the gateway. `gateway.max_upload_mib` (default
  1024, 0 for no limit) caps what one call may send. labgate waits up to 5 minutes at a time for the device, and up to
  2 for the agent's next bytes.
- **The size must be exact.** Devices need it before the file. Standard input must end right after the last file. If
  fewer bytes come, or more, labgate breaks the request off before its end, so the device never gets a cut file that looks whole.
- **If it fails part-way, the device may still have received some or all of it.** The error says how much was
  sent. Check on the device before sending it again.
- The name in `--form-file` is only what the device is told. labgate never opens a file on the gateway: `@file` stays
  refused. Names may have letters, digits, spaces and `._+@()[]=~-`.
- An option with a value that can't be used, or on the wrong call, is refused (`bad-upload`, exit 2) and posted, so that adding one can't keep another
  refusal out of Slack. Uploads don't go with `--binary` or another body.
- A [plugin's](extending.md) target takes no files unless it says so.

The MCP adapter has no upload tool: it would let the model name any file on the agent's machine. Use SSH.

### `downloads:`, which files may be returned

An answer is text unless the call asks for a file with `--binary`. Then the bytes go to standard output exactly as the
device sent them, so a camera's picture, an export or a backup can be saved:

```sh
ssh labgate "unifi-protect GET /proxy/protect/integration/v1/cameras/<id>/snapshot --binary" > front-door.jpg
```

This works with nothing to set. `downloads:` on a target limits it or turns it off:

| `downloads:` | Effect |
|---|---|
| (absent) | **Any call the agent may make can return a file, the default** since 0.11.0. A target with no `writes:` line stays read-only. [What that can hand over](threat-model.md#residual-risks) |
| `open` | The same, said out loud |
| rules | Only what a rule names: a method and a path pattern, and optionally the query parameters and the roles |
| `none` | No files. A call with `--binary` is refused before anything is sent, from the admin key too |

This one lets files come only from the backups on one storage:

```yaml
targets:
  proxmox-ve:
    url: https://pve.home.arpa:8006
    downloads:
      rules:
        - method: GET
          path: /nodes/{node}/storage/backups/file-restore/download
          query: [volume, filepath]
```

- `{name}`, `match:` and `roles:` work as in `writes:`, and one line (`GET /camera_proxy/camera.driveway`) is enough for
  a rule with no options. The admin role isn't limited by the rules.
- `query:` lists the query parameters a call may have, by name. Without it the call may have no query string. The values
  aren't checked, so the example above allows any file in any backup on that storage.
- **It adds to the other checks and never replaces them.** The call must also be a read or be allowed by `writes:`. A
  UniFi Network backup file (a path with a `dl` segment) counts as a write, so it also needs a `writes:` rule or
  `writes: open`, and is posted as a write. It holds the console's secrets, so think twice. This allows it, and no other
  file:

  ```yaml
  unifi-network:
    url: https://unifi.home.arpa
    writes:
      rules:
        - GET /proxy/network/dl/backup/{file}
    downloads:
      rules:
        - GET /proxy/network/dl/backup/{file}
  ```

- **It governs `--binary` only.** A call without it still returns whatever is text, a text file included.
- `--binary` works with any method but `HEAD`, and with a body where the call may have one. It can't be
  used with `--jq` or `--max`, or on anything that isn't such a call: that's refused (`bad-binary`, exit 2) and posted,
  so that adding `--binary` can't keep another refusal out of Slack.
- The file is passed on as it arrives and never held whole or kept on the gateway. `gateway.max_download_mib` (default
  1024, 0 for no limit) caps its size; `max_response_mib` doesn't apply. labgate waits up to 2 minutes at a time for
  the device, and an hour at most for the whole file.
- **Check the exit code: anything but 0 means the file isn't whole.** If the device's connection drops or the cap is reached
  part-way, the exit code is 1, stderr says `incomplete`, and what was saved is only the first part. A device's error
  goes to stderr, never into the file. A few answers don't say how big the file is or where it ends. labgate can't
  notice one of those being cut short, so it exits 0 and says on stderr that it couldn't check.
- The file's type and size go to stderr (`--raw` leaves them out) and into the audit line.

Without `--binary`, an answer that isn't text is an error that says so (`NotText`). The call was sent all the same.

## Targets

Each device type is one module: how it authenticates, its TLS context, a `check` probe, its part of the read
allowlist and any extra verbs (for example a UniFi Network target's `backup`). The core is generic over the enabled targets.
`labgate.yaml` names each target, its `type:`, its `url:` (HTTPS only) and its `writes:`, so two devices of the same
type just take two names. A target with no URL is off.
A device type the core doesn't have is added by a plugin (`lib/plugins/<name>.py`, `lib/labgate/plugins.py`): how,
with a worked example, in [extending.md](extending.md).

- **TLS:** every call verifies the chain and the name with the system's CA store, except UniFi Access, whose
  certificate is pinned instead by the SHA-256 in its target's `cert_sha256:` (your console's own; no default, see
  the [threat model](threat-model.md#trust-boundaries)). With no pin, every Access call is refused, and the error
  gives the `openssl` command that prints it. A failure stops the call with the host and OpenSSL's reason. A
  per-device override (`<NAME>_TLS_INSECURE=1`, set by the admin with `setkey`, which posts) exists for emergencies.
  Home Assistant has none, and nothing skips Access's pin. Frigate's certificate is checked by chain and name, or against a
  pin if its target has a `cert_sha256:`, which the override doesn't skip either. TLS 1.2 is the oldest version accepted, or
  1.3 for a target with `min_tls: 1.3`, which the override doesn't skip. `check` shows what each device
  negotiated ([post-quantum status](post-quantum.md#check-your-devices)).
- **Signing in:** every device but Frigate takes a fixed key with each call. Frigate has none, so the gateway signs in
  with a user name and password just before each call (`POST /api/login`), sends the token it gets with that one call, and
  forgets it. The sign-in comes after every check that can refuse the call but the write budget, and before a write is
  posted. If it fails, the call isn't sent: exit 1, and a journal line for `POST /login` with
  `status=error:SignInFailed` (`error:NoUserName` if none is saved, when nothing was sent at all). One that works leaves no
  line of its own.
- **Several nodes** (Proxmox VE): each call goes to the first node in `url:` that answers. A `GET` or `HEAD` moves on
  to the next one after 8 seconds without an answer (2 minutes for a file). Any other call moves on only if the
  connection couldn't be opened, so a change is never sent twice.
- **A write with no answer** (any target): if it was sent and the device didn't answer in time, or the connection was
  lost, the call fails with `WriteUnsure`, which says that the change may have been made. A file being sent has its own
  error, `UploadStopped`.
- **URLs:** from `labgate.yaml` only, and every device URL must be https. A `*_URL` in the secrets file is ignored,
  and `setkey`/`delkey` refuse the name, so a URL changes only by editing `labgate.yaml`.
- **Redirects** aren't followed: every check was made on the path the caller gave, not on one a device answers with.
  The call fails with `Redirected`, which says where the device pointed, without the query string. The exception is a
  target that says so, the gh plugin's: GitHub keeps logs and archives on a storage host. There a `GET` may go on to
  another host, over https only, and none of the gateway's credentials go with it.
- **A body on stdin** (`@-`) is read only once the call could be allowed: a call that no body could make right is
  refused first, and stdin is never read for a call that takes no body. One over 16 MiB is refused (`bad-body`).
- **A `GET` or `HEAD` that only reads takes no body** (`bad-body`, nothing sent): the journal never shows a body, so a
  read is only what its path says. The admin key may send one, for the few APIs that read a query from it. A `GET` that
  counts as a write is `writes:`'s to judge, its body included.
- **Words after the body** are refused, so a body with spaces that wasn't quoted never goes out cut short. This, a body
  on a read and a body that isn't JSON are only in the journal, so they're refused last, just before the credentials are
  read: a call that the target's rules would refuse anyway is refused for that, and posted.
- **Output:** `--jq` filters on the gateway, so the agent's context stays small: jq runs as the gateway user,
  sandboxed (no modules, files or environment; 10 s, 128 MB, 32 MB of output: see [residual
  risks](threat-model.md#residual-risks)). `--max` caps the size (default 20,000 characters, `0` for none). A
  failed filter's error, and the line saying an answer was cut, go to stderr, never into the answer. With `--jq`, an
  answer that isn't JSON is given as it came, and the exit code is 5, so a script never takes it for the filter's. A
  device's answer over `gateway.max_response_mib` (default 32) is refused unread (`ResponseTooLarge`). A file asked for
  with `--binary` goes through as it is, [where `downloads:` allows it](#downloads-which-files-may-be-returned).
- **Certificates:** once a day the gateway's timer verifies every endpoint it can reach. It posts while any has fewer
  than 14 days left or doesn't verify, and posts once more when they're all OK again. The hour and the days are
  [settings](#configuration). An endpoint it can't reach is skipped that day, without a post. Getting devices
  certificates that verify: [names and certificates](names-and-certificates.md).
- **Timed actions:** a plugin can add fixed jobs that the gateway runs on a timer you install (`labgate-api
  --actions`), for jobs that need the gateway's keys. In Docker the container runs them without one. The core ships none: [timed
  actions](extending.md#timed-actions-jobs-the-gateway-runs-by-itself).

## `help --json` and `classify`

`labgate-api help --json` tells a program what **this key's role** may run on **this gateway**. Its format is
`labgate-help` version 1, with a published JSON Schema. It is built from the gateway's own registry on every run, so
it can't drift from what the gateway enforces.

It promises:

- **What can be called:** each enabled target with its verbs and parameters, the read rules (methods, path patterns,
  denied segments, guards), and how writes are treated (`announced`, an `allowlist` of the rules this role is in, or
  `none`). It also lists the commands (`check`, `classify`, `help`, and for admin `setkey` and `delkey`, marked
  `interactive`).
- **How to call it:** the argument prefix, shell-style quoting, `--` to end the options, the token for a body on
  stdin, and the exit codes: **0** done, **1** HTTP 400 or more, an unreachable device or a few configuration errors,
  **2** usage, **3** refused by the gateway with nothing sent, **5** the call was made but its `--jq` filter failed or
  the answer isn't JSON, so don't repeat a write (255 is ssh's own).
- **What it never contains:** URLs, host names, key names or values. It sends nothing to any device and uses no credential.
- **Stability:** a gateway adds fields a version-1 client doesn't know only by raising `version`, and a client
  refuses any version but 1. One exception: a target that can return files has a `downloads` key in its `access`
  (`flag`, the option that asks for a file; `mode`, `open` or `allowlist`; and the rules, as for writes, with `query`).
  It's left out with `downloads: none`, and a client that doesn't know it, such as the v0.6.0 adapter, loses
  nothing by ignoring it. In the same way, `writes` has an `allow_query` key once a rule has `query:`. It repeats those
  rules with their `query`. In `allow` they look like any other rule, and a client that doesn't know the key leaves the
  query string for the gateway to check. A rule with `files:` isn't in `allow` at all, because a client would take it for
  a call with JSON. It's in the target's `access` under `uploads`: `flags`, the options that send a file; `mode`; and
  the rules, each with `query` and either `raw` or `files` and `body_keys`. If a role's only rules are uploads, its
  `writes` mode is `none`. The mode leaves out `ws:` rules too: Home Assistant's `ws` and `listen` verbs have a
  `write_messages` key instead, the message types the role's `ws:` rules allow. It isn't there with `writes: open`, for
  the admin key or on a read-only target. A client that doesn't know it loses only the write tool it could have offered.

`help` alone prints the same as text. `classify <target> <METHOD> <path>` returns the gateway's own verdict,
`{"effect": "read"|"write", "allowed": true|false, "why": "…"}`, from the same code a real call runs. It sends
nothing, uses no credential and exits 0 even when `allowed` is false. The body isn't known, so `allowed` means
"these words may go, if the body fits". The body is checked when the call is made. With `--binary` after the path, the
verdict takes `downloads:` into account too.

The MCP adapter ([mcp/](../mcp/README.md)) makes one tool per verb from `help --json`, labelled read-only only
where the effect is `read`. **The labels are hints. The gateway decides every call itself.** A client that labels a call wrongly gets
refused, never let through.

## Prompt injection

Device data is attacker text: DHCP hostnames, Wi-Fi names, Home Assistant entity names, VM notes, log lines. The
gateway doesn't try to spot injected instructions. It limits what any call can do, whoever asked for it and whatever
transport carried it:

- the agent holds no credential, so there is nothing for injected text to steal;
- the read allowlist, `writes:` and the role are checked on the gateway, against the call's own words;
- with Slack, allowed writes are posted: the first of each 5-minute window before it is sent, the rest in a summary
  when the window ends, so a surprise is soon visible;
- `classify` and `help --json` let a client ask the gateway what a call is, instead of trusting the model.

The full argument and its limits are in the [threat model](threat-model.md#prompt-injection).

## Audit

Every call and refusal is one line in the systemd journal, with facility `auth` and the gateway's name as the
identifier ([`labgate-node`](proxmox-node.md#see-who-asked-for-what) writes similar lines to its own node's journal):

```
event=call id=gw-3f2a9c1e-412 from=192.0.2.20 role=agent target=ha method=POST path=/services/light/turn_on status=start
event=call id=gw-3f2a9c1e-413 from=192.0.2.20 role=agent target=ha method=POST path=/services/light/turn_on status=200
event=refused id=gw-3f2a9c1e-414 from=192.0.2.20 role=agent reason=setkey-not-admin
```

- `id` is `<gateway>-<boot id prefix>-<sequence>`, with the sequence counted per boot under a file lock. **A gap means
  a lost or deleted line.** Each Slack post carries the id of its journal line.
- Events: `call`, `refused`, `setkey`, `delkey`, and `unreported` (a post that should have gone out didn't, and
  couldn't even be spooled).
- A download's line also has the file's `size=` in bytes and its `type=`, never its content. One that ended early has
  the bytes that were passed on.
- An upload's result line has the files' names, `file=` (none for `--upload`), and their total `size=`, never their
  content. One that failed part-way has the bytes that were passed on.
- A `listen` has a `status=start` line, a read's too, and one when it ends, `method=LISTEN`, with how many events it
  returned, `events=`, and how long it listened, `seconds=`. Its `path=` is the feed, or Home Assistant's message type
  and, for a read, the event type.
- Values are single tokens: spaces, quotes, `=`, `\` and control characters become `_`, at most 200 characters
  (2000 for a path, so it's there whole).
- **Never logged:** bodies, `--jq` filters, responses, the values in a query string, and key values. Home
  Assistant webhook ids in a path are redacted, because they work as credentials.
- **A query string is logged as `?…`**, with one exception: when a `writes:` rule allows the call, the log and the Slack
  post name its parameters, so you can tell a delete with `purge` from one without. You listed those names in `query:`,
  so they give nothing away. The post says `DELETE /nodes/pve-a/qemu/901?purge=…`, and the journal `?purge_…`, as `=`
  becomes `_` there. Very many names are cut after a whole one, and `&…` says so. With `writes: open`, for the admin key, for reads and for refused calls the names are the caller's
  own text, so they stay out.
- Writes and admin calls log a `status=start` line before acting and a result line after. Hang-up and Ctrl-C are
  ignored while a request is in flight, so the result line is written. With `notify: none` the start line
  carries `reason=unnotified`.
- [A plugin's own command](extending.md#a-command-that-isnt-a-call-to-a-device) logs a `status=start` line too, with the
  command as its `target=`. How it ended is logged only if the plugin does so, or if it fails without a line of its own.
- A run that ends early for any reason still logs a `refused` line.

Make the journal persistent and capped (for example `Storage=persistent`, `SystemMaxUse=100M`). Shipping it off the
gateway is up to you. See [residual risks](threat-model.md#residual-risks). In Docker there's no journal: the lines go to
the container's log, which each update starts afresh ([docker.md](docker.md#day-to-day)).

## Notifications

`labgate.yaml`'s `notify:` is either `none` (the default: nothing is posted) or `slack:` with a webhook file. With
Slack the gateway posts through its own incoming webhooks, in two channels: routine posts (each write and admin call,
before it acts, and their summaries) go to the routine channel when `routine_webhook_file` is set, and everything
else (refusals, key changes, certificate and credential warnings) to the alerts channel. Without a routine webhook,
or when it doesn't take a post, routine posts go to the alerts channel, marked; a post neither takes is spooled with
its channel.

```mermaid
flowchart LR
  L[labgate-api] -->|"✏️ write, 👤 admin call: before it acts"| R{routine webhook set and took it?}
  R -->|yes| RC[routine channel]
  R -->|"no: marked"| AC[alerts channel]
  L -->|"⛔ refusal, 🔑 setkey/delkey, 🔒 ⚠️ warnings"| AC
  AC -.->|neither took it| SP[(spool, with its channel)]
  SP -->|"labgate-slack.timer, every minute: sent again, the same way"| L
```

What posts, how bursts are grouped, what happens when Slack is down, and the manual setup are all in
[slack.md](slack.md).

## Configuration

`labgate.yaml` holds the site settings: the gateway's name, the caller role, where the secrets and state live, the
time zone, the certificate check's hour and days, the write budget (`max_writes_per_window`, default 30 writes per
caller in 5 minutes), the caps on a device's answer (`max_response_mib`) and on a file fetched (`max_download_mib`) or
sent (`max_upload_mib`), listening (`max_listeners`, `max_listen_seconds` and `max_listen_events`), the
notifier, and each target. It holds no
secrets. A root-owned `max-writes-per-window` file beside it, one number from 0 to 999, sets one gateway's own
budget over the file's value (one that's bad or can't be read is ignored).

- **Strict:** an unknown key, a bad value, a key set twice, anchors, aliases, tags, a second document, nesting more
  than 32 deep, or a file over 64 KiB refuses every call, naming the file and line. `tests/test_fuzz.py` checks
  with generated files (Hypothesis) that any file refuses rather than crashes, as far as the core's settings go (a
  plugin's own checks of its `plugins.<name>` keys aren't fuzzed).
- It must be a regular file owned by root and not writable by group or other.
- `labgate-api init`, run on the gateway itself (never over SSH), asks for the settings on a terminal and writes a
  read-only file. It writes only once the file loads as the gateway will load it.
- With a file there already, `init` [changes that one](../README.md#change-settings-or-add-a-device). It edits the text
  rather than writing the file afresh, so comments and settings it doesn't ask about stay. After each edit it reads the
  text again, and stops unless the settings are the old ones with exactly that change. The new file replaces the old in
  one step, with the same owner and mode.

**The certificate check, and what messages tell you to run.** Leave these out unless a default doesn't suit you:

| Setting under `gateway:` | Default | What |
|---|---|---|
| `certs.check_hour` | `10` | The daily certificate check runs from this hour (0 to 23), in the gateway's `timezone` |
| `certs.min_days` | `14` | A certificate with fewer days left than this is a problem (1 to 90) |
| `hints.log` | `journalctl -t {name}` | How to read the gateway's log |
| `hints.log_unit` | `journalctl -u {unit}` | How to read the log of one of its systemd units |
| `hints.client_ssh` | `ssh {name}` | How your agent reaches the gateway |
| `hints.admin_ssh` | `ssh -t {name}-admin` | How you reach it with the admin key |

The `hints` are only text: messages and Slack posts show them so that you can copy the command. Change them if your SSH
alias isn't the gateway's name, for example. labgate fills in `{name}`, the gateway's name, in all four, `{id}` (from the
`instance` file below, `-` without one) in the two `log` ones, and `{unit}` in `log_unit`. Put a value with a `{` in it in quotes:

```yaml
gateway:
  certs: {check_hour: 7, min_days: 21}
  hints:
    client_ssh: ssh labgate
    admin_ssh: ssh -t labgate-admin
```

**Several gateways with the same `labgate.yaml`.** Three small files in `/etc/labgate`, beside it, can set one gateway
apart. Each is optional, one line, and written as root by you or whatever deploys your gateways (`install.sh` doesn't make
them). **Make each one root's with mode 0644** (`chmod 0644`), so that the gateway's user can read it. If it can't read
`targets`, every call stops. It ignores either of the others without a word, so a lower write budget wouldn't apply:

| File | Holds | Without it |
|---|---|---|
| `instance` | The gateway's name and a number for it, such as its container's ID: `labgate2 105`. The name is 2 to 16 lower-case letters and digits, starting with a letter; the number has 3 to 9 digits and doesn't start with 0. Slack posts, the log and its ids use the name | `gateway.name`, else the machine's host name. A line that isn't like that is ignored |
| `targets` | The devices this gateway uses, their names separated by spaces, or `none`. `HL_TARGETS` in the secrets file overrides it. A name labgate doesn't know stops every call | Every device in `labgate.yaml` that has a `url:`, and the plugins' (but for one that must be named) |
| `max-writes-per-window` | Its write budget, 0 to 999 | `gateway.max_writes_per_window` |

**Other names, for an install that already has them.** Leave these out and nothing changes:

| Setting under `gateway:` | Default | What |
|---|---|---|
| `refs_file` | `secret-refs` | The name of the file of secret references, beside `labgate.yaml`. A plain name (a-z, 0-9 and `-`, starting with a letter), never one of labgate's own files |
| `run_dir` | `/run/labgate` | The directory the boot fetch keeps its copy in. It must be under `/run`, which is in memory, so the values never reach a disk or a backup. Make it with your unit's `RuntimeDirectory=` |
| `units.secrets` | `labgate-secrets.service` | Your boot fetch unit's name, for messages and Slack posts. Letters, digits and `_ . @ -`, starting with a letter or digit and ending in `.service` |
| `units.actions` | `labgate-actions.service` | Your actions timer's service, for the Slack posts that say where its log is. The same characters |

`units` only changes what messages say: it doesn't create or rename a unit. This page uses the default names.

```yaml
gateway:
  refs_file: key-refs
  run_dir: /run/gateway
  units: {secrets: gateway-fetch.service, actions: gateway-timer.service}
```

After changing `refs_file` or `run_dir`, move the file, change your units to match (and a path unit that watches the
file) and run the fetch. With a new `run_dir`, calls that need a fetched key are refused until it has run. Then
delete the old directory: with `RuntimeDirectoryPreserve=yes` it keeps its copy of the keys in memory until a reboot.
While the file isn't under its new name, its keys are taken as not set.

## Secrets backends

| Backend | What | Use when |
|---|---|---|
| **Secrets file** (default) | `KEY=value` lines in the gateway user's config directory, mode 600 (the CLI refuses any group or other bit). Set with `ssh -t <gw> setkey NAME` (a hidden prompt that needs a terminal, so a script can't feed it). Removed with `delkey NAME`, which asks for the name again. Written atomically under a lock. Put it on its own data volume so a rebuilt gateway keeps it. Every value is the key itself, never a reference | Simple setups |
| **Secret sources** | Any secrets manager with a command-line tool. `labgate.yaml`'s `secret_sources:` says how to run it, and the root-owned `secret-refs` file lists `NAME=<source>:<ref>`. The boot fetch reads each one into a tmpfs copy, and calls read that copy | You already keep credentials in a manager, or want one place to rotate them |
| **Keys from a secret source** | Whatever deploys the gateway (an image pipeline, a configuration tool) reads the keys from any source and leaves one file per key; `labgate-api --import-keys <dir>`, run as root, checks them against the devices and puts them in the secrets file, and `setkey`/`delkey` then refuse those names ([admin-keys.md](admin-keys.md#keys-from-a-secret-source)) | The gateway shouldn't hold a token for your secrets manager, or your deploy already reads it |

### Secret sources

A source is a fixed command, as an argument list, with one `{ref}` argument that the reference replaces. It may
name a secrets-file key that holds its token:

```yaml
secret_sources:
  1password:
    command: [/usr/local/bin/op, read, --no-newline, '{ref}']
    token: OP_SERVICE_ACCOUNT_TOKEN   # a secrets-file key, set with setkey; passed under the same name
    env_prefix: OP_
    env: {OP_CACHE: 'false', OP_BIOMETRIC_UNLOCK_ENABLED: 'false'}
```

Then a `secret-refs` line `UNIFI_NETWORK_API_KEY=1password:op://Gateway/unifi/credential` reads that item.

| Key | What |
|---|---|
| `command` | The program's absolute path, then its arguments. Exactly one of them is `{ref}`, as a whole argument: `--path={ref}` or `{ref}` inside a word is refused |
| `token` | Optional. The secrets-file key that holds the source's token. It is never a device key: a target whose key slot would be it is refused (`OP_SERVICE_ACCOUNT_TOKEN` is reserved whether or not a source names it) |
| `token_env` | Optional. The environment variable the command gets the token in, when it isn't the key's own name |
| `env` | Optional. Fixed, non-secret settings for the command (an address, a config path). An allowlist: see below |
| `env_prefix` | Optional. The prefix of the tool's own variables (`OP_`, `BAO_`): `env:` may set any name that starts with it |
| `env_allow` | Optional. Other names `env:` may set, one by one |
| `timeout` | Optional. Seconds, 1 to 120, default 20 |
| `wait_for` | Optional. A host name, such as `vault.example.com`, that the boot fetch waits for DNS to resolve before it reads anything ([below](#the-boot-fetch-and-its-cache)) |
| `ref_spaces` | Optional. `true` lets a reference hold spaces (1Password item names may); default `false` |
| `ref_pattern` | Optional. A regular expression every reference to this source must match whole, checked before the command runs. Use it to narrow references to the shape your tool expects |

**References live only in `secret-refs`.** Every value in the secrets file is the key itself: `setkey` can never
make a reference. A secrets-file value that looks like one (`op://…`, or `<source>:…` for a defined source)
refuses every call, saying to move it, so a reference is never sent to a device as a key. A key in both the secrets
file and `secret-refs` refuses every call too (delkey the secrets-file one), so a stale literal can't come back if
`secret-refs` goes missing. While a file named `hl-keys` (the old name of `secret-refs`, unless `refs_file` names it) sits beside
`labgate.yaml`, every call is refused.

**The environment is an allowlist.** The command gets `PATH=/usr/bin:/bin` (not `/usr/local/bin`: a wrapper script
calls its tool by absolute path), `LANG`, a throwaway `HOME` and `TMPDIR`, its token, and the `env:` names that are
allowed: `TZ` and `NO_COLOR`, names starting with the source's `env_prefix`, and names its `env_allow` lists. An
`env_prefix` can't start like the names that steer libraries and runtimes: proxies (`HTTP*`, `NO_PROXY`), TLS trust
and OpenSSL (`SSL*`, `OPENSSL*`), `CURL*`, `GIT*`, `XDG*`, `GO*` (`GODEBUG`), Java, locale and the like. Those are
settable only by naming them in `env_allow`, so a proxy or a CA file is a deliberate choice. Never settable, even
when listed: `PATH`, `HOME`, `TMPDIR`, `LANG` and the other fixed ones; the variables labgate knows to load code
(`LD_*`, `DYLD_*`, `PYTHON*`, `PERL*`, `RUBY*`, `NODE_*`, `LUA_*`, `GEM_*`, `GLIBC_TUNABLES`, `JAVA_TOOL_OPTIONS`,
`CLASSPATH`, `MALLOC_*`, `BASH_FUNC_*`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`,
`DOTNET_STARTUP_HOOKS`, `CORECLR_*`, `GIT_EXEC_PATH`, `GIT_SSH*`, `GIT_CONFIG*`, `PAGER`, `EDITOR`) or to leak TLS
keys (`SSLKEYLOGFILE`). These lists are guardrails against mistakes in a root-owned file, not a complete catalogue.
Note that the prefix also lets through the tool's own switches: `BAO_ADDR` can point the tool elsewhere (or at
`http://`), and `BAO_SKIP_VERIFY` or `VAULT_SKIP_VERIFY` turns TLS checks off. Read what you set.

A source's name is lower-case letters, digits and `-`.

Guarantees, the same for every source:

- **No shell.** The command runs as its argument list. The reference is one whole argument, 1 to 256 letters,
  digits and `. _ / : @ + = , -` (and spaces with `ref_spaces`), starting with a letter, a digit or `/`, and
  matching the source's `ref_pattern`. It can never start with `-`, so it is never read as an option.
- **What a reference still means to the tool is the tool's.** labgate passes it as one argument, but some tools
  give arguments meanings of their own: the AWS CLI reads `file://…` as a file, some tools read `env:…` or `$NAME` as
  an environment variable, and some take a host and run a remote shell. Only a root-owned file names references, so
  this is about mistakes, not an attacker: pick a `ref_pattern` that allows only the shape you mean.
- **The token goes only into that command's environment:** never its argv, never the CLI's own environment, never
  a file. Nothing of the CLI's own environment reaches the command.
- **The program is checked like sshd's StrictModes.** Its path must be its real path: a symlink anywhere in it (the
  program itself, or a directory on the way) is refused, and the error names the real path to put in
  `labgate.yaml` instead. The program and every directory above it must be owned by root or the gateway user and
  not writable by group or other. A sticky directory such as `/tmp` is refused too, so a program can't live under one.
  The file must be a regular, executable one; it is opened, checked again on the open file, and run
  from that file (`/proc/self/fd/N`), so what was checked is what runs. A wrapper script's `#!` interpreter isn't
  checked: use a system one. On a Debian system upgraded from an old release, `/usr/local` and `/usr/local/bin` can
  be `root:staff` mode 2775; a program there is refused until you `chmod g-w` them.
- **Bounded.** The command runs in its own session, with no core dumps (the fetch itself dumps none either), and on
  Linux is killed if the CLI dies (`PR_SET_PDEATHSIG`). Past its timeout, or past 64 KiB of answer, it is stopped.
  When it ends, on success too, its whole process group is killed before it is reaped, so a process it left behind
  in that group dies with it. Its error output is kept to 16 KiB.
- **Strict about the answer.** It must be UTF-8, one line (one line break at the end is dropped) and not empty.
- **Fails closed:** no token, a program that fails the check, a non-zero exit, a timeout, an answer too big, not
  UTF-8, empty or with control characters, or a reference the source doesn't take: the key gets no value, and the
  calls that need it are refused before anything is sent (`reason=secret-unavailable`, posted).
- **The tool's own error text goes to the journal only.** Refusals, posts, the fetch's copy and `check` say only
  the source's name and a fixed reason (`exit status 1`, `no answer within 20 s`). The fetch's journal has the
  tool's error line, with the token (and every 8 characters of it in a row), what the tool wrote to stdout, and
  anything token-shaped removed. A secret the tool prints that labgate can't know stays in that line: the journal
  is the gateway's own.
- **Audited.** Each read is an audit line, `role=secrets-fetch target=secret:<source> method=READ path=<key>`, with
  `status=ok` or `error`, never a value.
- These are never references: a source's token, the enabled-targets key, URLs, and TLS overrides.

### The boot fetch and its cache

Sources are read by the boot fetch only. A call never runs one: it reads the copy.

- The `secret-refs` file beside `labgate.yaml` lists up to 32 `NAME=<source>:<ref>` lines. It is checked as
  `labgate.yaml` is: a regular file (not a link), owned by root (or the owner of `labgate-api`, as for
  `labgate.yaml`), not writable by group or other, at most 64 KiB.
  The installer doesn't write it. A file that fails that, a line the CLI doesn't take (a reference to an undefined
  source, a ref the source doesn't take, a token or a URL key), more than 32 lines, or none at all refuses every call
  until it's fixed. Write it whole and rename it into place, so no run sees it half-written.
- `labgate-api --fetch-secrets`, run as the gateway user by a unit of your own (`labgate-secrets.service` in the
  messages; none is shipped) at boot, when the file changes and daily, reads each reference once into
  `/run/labgate/secrets`. That is the unit's `RuntimeDirectory`: tmpfs, owned by the gateway user, the file mode
  600, at most 8 MiB. Over SSH it is refused (`fetch-secrets-restricted`, posted) for every role.
- **Waiting for DNS.** A container or VM can start the unit before its DNS answers, and then every read fails until the
  unit's next try. With `wait_for: <host name>` on a source, the fetch first looks that name up every 2 seconds until it
  resolves, for about 60 seconds at most (all sources together), then reads anyway. Only sources the `secret-refs` file
  uses count. Without the line nothing waits. If it's stopped while waiting, the copy stays as it was. Slack gets
  a post, so a `TimeoutStartSec` too short for the wait shows.
- The unit must use `KillMode=control-group` (systemd's default), so that stopping it kills every process a source
  started, even one that left its process group, and a `TimeoutStartSec` longer than all its reads can take
  (the references times each source's `timeout`, plus about 60 seconds and a DNS timeout if a source has `wait_for`,
  plus a margin):

  ```ini
  [Unit]
  Description=labgate: fetch the secret-refs file's references
  [Service]
  Type=oneshot
  User=labgate
  RuntimeDirectory=labgate
  RuntimeDirectoryMode=0700
  RuntimeDirectoryPreserve=yes
  KillMode=control-group
  TimeoutStartSec=300
  ExecStart=/usr/local/bin/labgate-api --fetch-secrets
  ```

  Add a timer (daily, and retrying a failed fetch) and a path unit (on `secret-refs` changes) of your own. After
  changing a source's token with `setkey`, start the unit: the copy's values were read with the old one.
- The fetch turns `SIGTERM`, `SIGHUP` and `SIGINT` into a clean stop: the running source's process group is killed,
  the reads that finished are written as any run's and the ones not reached as errors, and the stop is posted. So a
  fetch that keeps being stopped (a `TimeoutStartSec` too short) shows, rather than leaving an old copy looking
  current. A stop during the reads with none of them finished leaves a working copy as it was; a stop before the reads
  begin (while the fetch reads its files) removes the copy, failing closed, but one during a `wait_for` wait leaves it
  as it was. `SIGKILL` can't be caught; then the unit's
  control group is what stops the sources. A tool that puts a process in a process group of its own (`setpgid`, a
  shell's job control) escapes the group kill but not the control group; one that also leaves the control group
  can't be contained by either.
- A fetch that fails before it can write a new copy posts to the alerts channel every time: the `secret-refs` file or
  the secrets file can't be used, a file with the old name `hl-keys` is still there, or `/run/labgate` can't be
  written. So does a stop that removed the copy before any read. The post names which; the full reason
  is in the unit's journal only, as it can quote a line of the file.
- Each entry in the copy records its reference and a hash of its source's definition (command, `env:`, token key
  and variable, reference rules). A call reads only an entry fetched for the reference and the definition there are
  now: change either, and the key is refused until the next fetch.
- A key the latest fetch didn't give is refused (`secret-unavailable`). No older value is kept, and nothing falls
  back to the secrets file. One exception: when every read of a run fails (an outage, a rate limit, a broken token),
  the copy that last worked is kept, and posted as kept.
- **No value is served or kept 48 hours or more after it was fetched**, so revoking a source's token stops every
  credential it gives within 48 hours. The limit is fixed in code. A copy past it is dropped and posted once as a
  security refusal. (A fetch time up to an hour ahead of the clock is accepted, so after the clock is stepped back
  a value can last up to 49 hours of real time.)
- No `secret-refs` file: the fetch removes any copy left and does nothing else.
- `check` shows when the fetch ran, each key's fetch time or why it's refused, and a kept copy's age and expiry.
  Never a value.

### Plug in any secret manager

Any manager with a command-line tool that prints one secret to stdout can be a source. Define it in
`secret_sources:`, put its token (if it needs one) in the secrets file with `setkey`, list the keys in
`secret-refs` as `NAME=<source>:<ref>`, and set up the boot fetch's unit. If the tool's output isn't the bare value
(JSON, say), or it needs the reference inside an argument, point `command` at a small wrapper script that takes the
reference as its one argument (root-owned, in a root-owned directory, calling its tool by absolute path). Run
`labgate-api check` after a fetch: it says what failed.

**1Password service account: tested, and how we run ours.**

```yaml
secret_sources:
  1password:
    command: [/usr/local/bin/op, read, --no-newline, '{ref}']
    token: OP_SERVICE_ACCOUNT_TOKEN
    env_prefix: OP_
    env: {OP_CACHE: 'false', OP_BIOMETRIC_UNLOCK_ENABLED: 'false'}
    ref_pattern: 'op://[A-Za-z0-9]+/[A-Za-z0-9]+(/[A-Za-z0-9._-]+){1,2}'
```

References are `1password:op://<vault>/<item>/[<section>/]<field>`, by ID as the pattern above wants (IDs cost
fewer requests than names, and have no spaces; with names, set `ref_spaces: true` and widen the pattern). The token
reads the whole vault it's granted, so give the gateway a vault of its own. Service accounts have request limits:
the boot fetch costs one read per key a day, plus retries. The `op` CLI is closed source and runs with the token:
pin and verify it.

The options below are **suggestions, untested by us**. The commands are a starting point: check your tool's docs
for its exact flags and output, and test with a fetch and `check` before you rely on one.

**systemd-creds: a suggestion, untested by us. The free, simple one** (already on Debian 12 and 13 and Ubuntu 24.04 and 26.04). Each secret
is a file encrypted with the host's key or its TPM (`systemd-creds encrypt`). Reading one usually needs root (the
host key is root's), so let systemd do it: `LoadCredentialEncrypted=` in the boot fetch's unit decrypts each one,
for that unit alone, into `$CREDENTIALS_DIRECTORY` (`/run/credentials/<unit>/`, readable by the unit's user), and
the source only reads a file there. Add to the unit above:

```ini
LoadCredentialEncrypted=unifi:/etc/labgate/creds/unifi.cred
```

```yaml
secret_sources:
  creds:
    command: [/usr/bin/cat, --, '{ref}']
    ref_pattern: '/run/credentials/labgate-secrets\.service/[a-z0-9-]+'
```

and in `secret-refs`: `UNIFI_NETWORK_API_KEY=creds:/run/credentials/labgate-secrets.service/unifi`. No token: the
key that protects the files is the host's.

**SOPS with age: a suggestion, untested by us.** One small encrypted file per secret, say
`/etc/labgate/sops/unifi.yaml` holding `value: …`:

```yaml
secret_sources:
  sops:
    command: [/usr/local/bin/sops, --decrypt, --extract, '["value"]', '{ref}']
    token: SOPS_AGE_KEY        # the age private key, set with setkey
    ref_pattern: '/etc/labgate/sops/[a-z0-9-]+\.yaml'
```

References: `sops:/etc/labgate/sops/unifi.yaml`. Keeping every secret in one file needs a wrapper script that
takes the key name and builds the `--extract` path, since `{ref}` can't sit inside an argument.

**Bitwarden Secrets Manager, or Vaultwarden: a suggestion, untested by us.** Secrets Manager's `bws` takes a
machine account's access token, but `bws secret get <id>` prints the whole secret as JSON, so use a wrapper that
prints only its value:

```yaml
secret_sources:
  bitwarden:
    command: [/usr/local/libexec/labgate-bws-value, '{ref}']   # your wrapper: bws secret get, then its value
    token: BWS_ACCESS_TOKEN
    ref_pattern: '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
```

Vaultwarden is a self-hosted server for the password manager's `bw` CLI, which needs a logged-in data directory
(`BITWARDENCLI_APPDATA_DIR`, through `env_allow`) and an unlocked session key (`BW_SESSION`, as the token) before
`bw get password <id>` works. That state has to be set up and kept by you.

**OpenBao or HashiCorp Vault: a suggestion, untested by us.**

```yaml
secret_sources:
  openbao:
    command: [/usr/bin/bao, kv, get, -mount=secret, -field=value, '{ref}']
    token: OPENBAO_GW_TOKEN
    token_env: BAO_TOKEN
    env_prefix: BAO_
    env: {BAO_ADDR: 'https://bao.home.arpa:8200'}
    ref_pattern: 'labgate/[a-z0-9-]+'
```

References: `openbao:labgate/unifi`. Vault's `vault` CLI takes the same arguments with `VAULT_ADDR` and
`VAULT_TOKEN`. A token with a short lifetime will expire under the gateway; use a long-lived, narrowly scoped
token, or a wrapper that logs in first. A private CA for the server goes through `env_allow: [BAO_CACERT]`
(already under the prefix here) or `SSL_CERT_FILE`, named in `env_allow`.

## Why no HTTP or MCP server on the gateway

An MCP server is the natural way for many agent clients to use tools. labgate's answer is an MCP **adapter on the
client** ([mcp/](../mcp/README.md)): a stdio MCP server that turns each tool call into `ssh <gw> …` with the user's own
key. Its tools are generated from `help --json`, so they can't drift.

A remote MCP or HTTP server on the gateway would add:

- an HTTP server, TLS, OAuth, and code reachable before authentication, in place of sshd with forced commands and
  `from=`;
- bearer tokens in place of key-bound identity;
- more code in the one place that holds the credentials.

It would also change nothing central. The client would still hold no device credentials, and the gateway would
still enforce the roles, the allowlist and `writes:`. Prompt injection is the same over any transport. A remote MCP
front end, if one is ever built, would be a separate service that itself calls the gateway over SSH.
