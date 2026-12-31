# labgate-mcp: the gateway as MCP tools

`labgate-mcp` is a small MCP server that runs **on your machine, beside the agent**, and turns each tool call into
one `ssh <gateway> …` with your own SSH key. It's for clients that have no shell (Claude Desktop and other MCP
clients), and for any client where per-tool permissions beat shell prefix rules.

```mermaid
flowchart LR
  A[Agent / MCP client] -- "stdio JSON-RPC" --> M[labgate-mcp<br/>on the client]
  M -- "ssh -T labgate 'proxmox-ve -- GET /version'" --> G[gateway<br/>forced command]
  G -- "HTTPS + device key" --> D[Devices]
```

- **Tools come from the gateway**: at startup, in the background, it runs `ssh <gateway> help --json` (format
  `labgate-help`, version 1) and makes one tool per verb your key's role may run, except `interactive` ones
  (`setkey`, `delkey`: they need a terminal). Nothing to keep in sync; `<gw>_refresh_tools` re-reads it.
- **It starts without the gateway.** The client is answered at once. The first tool list waits up to 5 seconds for
  the gateway's answer (normally well under a second), so a client that asks only once still gets the tools. If the
  gateway is away, the list has just `labgate_refresh_tools`, and the adapter tries again after 15 seconds, then
  after pauses that double up to 10 minutes: each try is an SSH login, and a gateway may shut out an address that
  fails too often. When the tools arrive, clients that opened with `initialize` are told
  (`notifications/tools/list_changed`); a `2026-07-28` client finds them when it lists again, which `ttlMs` puts at 5
  seconds without tools and a minute with them. `labgate_refresh_tools` tries at once.
- **Tool names start with the gateway's name**, `<gw>` here: `gateway.name` in its `labgate.yaml` (by default the
  first label of its host name, or `labgate` when that isn't 2 to 16 letters and digits starting with a
  letter), as `help --json` reports it. It isn't the SSH alias you pass to `--host`. The target part is the target's
  name in that `labgate.yaml` (`unifi-network`, `home-assistant`).
  Keep `<gw>_<target>_<verb>` to 35 characters (the longest verb part is `_listen_write`, 13): some clients and model
  APIs cap a tool name at 64 characters including the client's prefix, which is 29 for this plugin in Claude Code
  (`mcp__plugin_labgate_labgate__`). The adapter warns on stderr about any name over 35, and still offers it.
- **Reads and writes are separate tools.** A REST `call` becomes `<gw>_<target>_call` (only what the gateway
  treats as a read by its published `reads` rules and guards, `readOnlyHint`) and `<gw>_<target>_call_write`
  (everything else, `destructiveHint`, offering only the target's `access.methods`). Allow the first, get asked for
  the second. A target your role may not write to (the default, until its `writes:` in `labgate.yaml` allows some) has
  no `_write` tool. Home Assistant's `ws` and `listen` follow the `ws:` rules there, `call` the others. Unsure which a call is? `<gw>_classify` asks the gateway, which runs its own check and sends
  nothing.
- **Files have tools of their own**, unless the target's `labgate.yaml` entry [turns them off (`downloads:
  none`)](../docs/design.md#downloads-which-files-may-be-returned): `<gw>_<target>_fetch` for calls that are reads, and
  `<gw>_<target>_fetch_write` for the rest, where there can be any. A JPEG, PNG, GIF or WebP picture up to 3.75 MB comes
  back as a picture the agent can see, and isn't kept. **Any other file is saved on your machine**, readable by you
  only, and the agent gets its path. It goes in a new private directory in the system's temporary one, or in
  `--download-dir`, under a name the adapter makes. Nothing deletes it for you there and then, so delete a backup or
  anything else private once you're done. A download that fails part-way leaves no file. A big one can take up to an
  hour, and until it ends, changes to that device wait their turn. While a `_fetch_write` runs, other changes on the
  same gateway wait too.
- **Live video has a tool of its own**, `<gw>_<target>_watch`, for UniFi Protect: [below](#live-video).
- **A guide**, `<gw>_guide`, gives the agent the rules for every device and, with `target`, the paths, examples and
  pitfalls of that one. It's the text of the plugin's `labgate-api` skill, for clients that have no skills, such as
  Claude Desktop, and for agents that skip them. Nothing is sent to the gateway. It's there when the server finds that
  text: the plugin and the extension have it. A copy of `labgate_mcp.py` on its own needs it [beside it](#install), and
  says so on stderr.
- **It can't send files.** An upload tool would let the model name any file on your machine. Where `writes:` allows an
  upload, the agent can use [SSH](../docs/design.md#uploads-sending-a-file).
- **No credentials, no HTTP, no shell.** It holds nothing but the host alias, and for [live video](#live-video) a
  console's public certificate. ssh gets an argv list; the call's words are joined with shlex quoting into ssh's one remote-command argument, which the gateway splits again (it runs no
  shell either). Options come first, then `--` (the gateway parses no option after it), then the positionals, so a
  path can never be read as `--jq`. Request bodies go on stdin (`@-`), never on the command line.
- **The gateway stays the enforcer.** The adapter checks every argument against the help document first (method
  list, path pattern, read rules, write allowlists) to pick the right tool and fail early; the gateway checks again,
  logs every call and, with Slack set up, announces writes: the first of each 5-minute window before it's made, the
  rest in a summary when the window ends.

Python 3.11 or later, standard library only. macOS's own `/usr/bin/python3` can be
older (3.9), so install a newer one there, from Homebrew for example. Protocol: MCP `2026-07-28` (per-request
`_meta`, `server/discover`), and `initialize` for clients on `2025-11-25`, `2025-06-18` or `2025-03-26`. A
client on `2025-03-26` may send several messages as one array (a batch, which only that version has), and gets their
answers as one array, once they're all there.

## Install

1. Set up SSH to the gateway first, as for the shell: a key the gateway admin added for your role, and a `Host`
   entry in `~/.ssh/config`. The guided installer prints one to paste; it looks like this (an IP address works too):

   ```
   Host labgate
     HostName gw.home.arpa
     User labgate
     IdentityFile ~/.ssh/labgate_gw
     IdentitiesOnly yes
   ```

   Check it: `ssh labgate help --json | head -c 200`, and say yes to the host key the first time. The adapter runs ssh
   with `BatchMode=yes`, which never asks: the host key must already be in `known_hosts`, and a key with a passphrase
   must be loaded in `ssh-agent`. So before you change the gateway's host key, see [how to do it with no
   failures](../docs/host-keys.md).
2. Get `labgate_mcp.py`: it's one file, in `mcp/` of a checkout or an unpacked
   [release](https://github.com/sethkor/labgate/releases/latest). Copy it anywhere, and
   `plugin/skills/labgate-api/SKILL.md` beside it as `guide.md`, for the guide tool. For Claude Code, skip to the
   [plugin](#claude-code) below, which ships it,
   and for Claude Desktop to the [extension](#claude-desktop).
3. Check it on its own: `python3 labgate_mcp.py --host labgate </dev/null` prints how many tools it found, the gateway's
   name and your role, then exits. If ssh failed, it says why.
4. Add it to your client, below.

Options: `--host` (required: the alias or `user@host`; [several gateways](#several-gateways) too, each with
`=read-only` after it or not), `--ssh` (path to ssh, default `ssh` on `PATH`),
`--timeout` (seconds per call, default 60; a verb with a `timeout_s` of its own, such as a backup, gets at
least that plus 30, and a file an hour), `--max-output` (bytes kept from one call, default 1,000,000: the rest is thrown away as it
comes, never held in memory; the gateway's own `max` cuts at 20,000 characters), `--download-dir` (where files are saved), `--read-only` (offer no write tools of any gateway, [below](#read-only)).
Logs go to stderr.

## Live video

*"Show me the front door live"* opens a window on the computer `labgate-mcp` runs on. The tool,
`<gw>_unifi-protect_watch`, takes a camera's name (or a part of it) and, if you like, a quality.

- **It needs `ffplay`**, which comes with FFmpeg (`brew install ffmpeg` on a Mac), and your computer must reach the
  console on port 7441: the video doesn't go through the gateway.
- **It plays a stream that is set up already, or sets one up** (medium quality) where the target's `writes:` allows it,
  and removes that one when its last window closes. If `writes:` allows setting one up but not removing it, the stream
  stays, and the answer says so. It never removes one that was there before. If something else, such as
  Home Assistant, starts to use a stream that this tool set up, it stops there too when the window closes.
- **Windows close when the MCP server stops**, so when you quit the client. If it's killed instead, or the gateway takes
  over 8 seconds to answer then, the stream can stay, and after a kill the window too: close the window, and remove the
  stream in Protect.
- **The console's certificate** is saved in `~/.config/labgate/protect-stream-<address>.pem` the first time, without
  asking, so do that on a network you trust. If the console has another one later, nothing is played until you delete that
  file.
- **The stream's address stays out of the chat**, but while a window is open other users of your computer can read it in
  the process list.
- Tried only with FFmpeg 9.1, and Protect 7.4.119 on a UniFi NVR.

## Claude Code

As a plugin (the MCP server, the `labgate-api` skill for using a gateway and the `labgate-setup` skill for installing
one), installed for every session. This repository is its own plugin marketplace; put your `Host` alias after
`gateway_host=`:

```bash
claude plugin marketplace add sethkor/labgate
claude plugin install labgate@labgate --config gateway_host=labgate
```

Restart Claude Code, and `/mcp` lists the server. It runs `python3` from your `PATH`, which must be 3.11 or later.
Without `--config` the alias is `labgate`, the name the installer prints (up to 0.13.0, both are `gw`);
`--config timeout=120` sets the call timeout too. To change either later, run `/plugin configure labgate@labgate`
in Claude Code. `claude plugin marketplace remove labgate` removes it all: the marketplace, the plugin and its settings.

**What you get, and updates.** The marketplace file on `main` (`.claude-plugin/marketplace.json`) names a release tag,
and Claude Code installs the plugin from that tag, so changes merged but not yet released never reach you. Claude Code
leaves auto-update off for a marketplace like this one unless you turn it on. To take a new release:

```bash
claude plugin marketplace update labgate
claude plugin update labgate@labgate
```

**Pin a release.** The plugin runs on your machine as you, and whoever can merge to this repository can change which
code an update installs. To decide that yourself, leave auto-update off, or add the marketplace at a release's tag
instead (a release after v0.4.0: older ones have no marketplace file):

```bash
claude plugin marketplace add sethkor/labgate#vX.Y.Z
```

then install as above. Updates stay on that release. Claude Code refuses to add the same marketplace at a second tag,
so to move to another release run `claude plugin marketplace remove labgate` (it uninstalls the plugin and forgets its
settings too), then add the new tag and install again.

Claude Code doesn't check the tag's signature. To check it yourself first, follow
[docs/verify-release.md](../docs/verify-release.md), then load the plugin from the unpacked release, one session at a
time:

```bash
claude --plugin-dir ./plugin      # from a checkout or an unpacked release; uses the alias labgate
```

Or just the server, without the skills or updates:

```bash
claude mcp add --transport stdio --scope user labgate -- python3 /path/to/labgate_mcp.py --host labgate
```

or in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "labgate": {
      "command": "python3",
      "args": ["/path/to/labgate_mcp.py", "--host", "labgate"]
    }
  }
}
```

**Permissions.** Allow the read tools and leave the writes to prompt, in `.claude/settings.json` or
`~/.claude/settings.json`. Tool names are `mcp__<server>__<tool>` (`mcp__plugin_labgate_labgate__<tool>` when it
comes from the plugin). This list is for a gateway named `labgate` with all of the example config's device
types turned on (`packaging/config/labgate.yaml.example`); use the tool names your client lists:

```json
{
  "permissions": {
    "allow": [
      "mcp__labgate__labgate_unifi-network_call",
      "mcp__labgate__labgate_unifi-network_backups",
      "mcp__labgate__labgate_unifi-protect_call",
      "mcp__labgate__labgate_unifi-access_call",
      "mcp__labgate__labgate_home-assistant_call",
      "mcp__labgate__labgate_home-assistant_ws",
      "mcp__labgate__labgate_proxmox-ve_call",
      "mcp__labgate__labgate_proxmox-backup_call",
      "mcp__labgate__labgate_frigate_call",
      "mcp__labgate__labgate_check",
      "mcp__labgate__labgate_classify",
      "mcp__labgate__labgate_guide",
      "mcp__labgate__labgate_help",
      "mcp__labgate__labgate_refresh_tools"
    ]
  }
}
```

`labgate_refresh_tools` is this gateway's refresh tool and also the one that asks [every gateway](#several-gateways).

Name each tool: never allow the whole server (`mcp__labgate`), which would allow the `_write` tools too.

## Claude Desktop

These are for Claude Desktop's ordinary chats. In its Claude Code sessions, use the [plugin](#claude-code).

Both ways below run the server on your own computer, and it reaches the gateway over SSH, so nothing at home has to be
reachable from the internet. That's different from adding a connector by its web address, which Claude connects to from
the cloud ([labgate or Home Assistant's MCP server?](../README.md#labgate-or-home-assistants-mcp-server)).

**As an extension** (in releases after 0.13.0), with no Python to install and no file to edit. It's been tested on macOS
only; Linux may work, but nobody has tried it:

1. Do step 1 of [Install](#install), and check that `ssh -o BatchMode=yes labgate help` works.
2. Download `labgate-vX.Y.Z.mcpb` from the [latest release](https://github.com/sethkor/labgate/releases/latest).
3. Open it with Claude Desktop, or drag it onto Settings → Extensions, and choose Install. Claude Desktop warns that the
   extension can reach everything on your computer: it runs as you, like any program you install.
4. In Settings → Extensions, choose Configure, check that the gateway is your `Host` alias (it starts as `labgate`, the
   name the installer prints) and turn the extension on. The timeout and [read-only](#read-only) settings are there too.

- **It downloads Python if it needs to.** Claude Desktop runs the server with [uv](https://docs.astral.sh/uv/). The
  first start fetches uv and a Python where they're missing, so it needs the internet and can take a few minutes.
- **It isn't signed**, so Claude Desktop can't tell you who made it. Get it only from this repository's releases, and
  [check it](../docs/verify-release.md#the-claude-desktop-extension) if you like.
- **It doesn't update itself.** For a new release, download and install its file the same way.
- **ssh can't ask you anything.** If the terminal works but the extension says `Permission denied`, your key may be only
  in `ssh-agent`, which Claude Desktop may not pass on. On macOS, add `UseKeychain yes` to that `Host`'s entry in
  `~/.ssh/config`, connect once from the terminal and type the key's passphrase: macOS's own ssh then keeps it in your
  Keychain. If your agent's socket has a fixed path, as 1Password's does, name it with `IdentityAgent` there instead.
  Failing both, use a key file without a passphrase, only for this gateway.

**Or by hand**, on any system: Settings → Developer → Edit Config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "labgate": {
      "command": "/path/to/python3",
      "args": ["/path/to/labgate_mcp.py", "--host", "labgate"]
    }
  }
}
```

Desktop starts servers without your shell's `PATH`, so give full paths: `which python3` prints
Python's (3.11 or later), and add `"--ssh", "/path/to/ssh"` to `args` if it can't find `ssh`.
For the guide tool, `guide.md` goes beside `labgate_mcp.py` ([Install](#install), step 2).
Restart Desktop; the tools appear under the server's name and Desktop asks before each call unless you
allow it.

## Several gateways

Give `--host` once for each gateway, and one server offers all their tools:

```bash
claude mcp add --transport stdio --scope user labgate -- python3 /path/to/labgate_mcp.py --host labgate --host labgate2
```

In a JSON config that's `"args": ["/path/to/labgate_mcp.py", "--host", "labgate", "--host", "labgate2"]`. One `--host`
can also name them all, separated by commas or spaces: `--host labgate,labgate2`. That form and `=read-only` (below)
need v0.6.0 or later.

The Claude Code plugin takes them that way, in its one "Gateway SSH host (or several)" setting (up to v0.5.0 it takes a
single gateway). A setting with one alias works as before:

```bash
claude plugin install labgate@labgate --config gateway_host=labgate,labgate2
```

With the plugin already installed, change the setting with `/plugin configure labgate@labgate`. If you had added the
server by hand for the other gateways, remove that one (`claude mcp remove <its name>`), or their tools are there twice;
permissions you gave its tools need the plugin's tool names ([Permissions](#claude-code)).

The Claude Desktop extension has the same setting, in Settings → Extensions.

To offer only the reads of one of them, put `=read-only` after it: `labgate,labgate2=read-only`
([Read-only](#read-only)). Each gateway adds its own tool definitions to what your client loads.

- **A call goes only to the gateway whose help defined the tool.** Tool names start with the gateway's own name, and
  with several gateways the titles do too.
- **One that's away doesn't hide the others.** The list has the tools of those that answered, and
  `labgate_refresh_tools` while any is missing; it says which host failed and why, and so does a call to a tool that
  isn't there yet. The missing one is tried again as [above](#labgate-mcp-the-gateway-as-mcp-tools), and announced
  the same way.
- **Each needs its own `gateway.name`** in its `labgate.yaml`. When two answer with one name, neither's tools are
  offered and nothing is sent to either under that name, because which one a tool means would depend on which answered
  first. The adapter can only see this once both have answered: while one is away, the other's tools are offered.
  Rename one, then call `labgate_refresh_tools`. A name stays with the first host that had it until the adapter ends, so
  if it says to restart, restart it. The same `--host` twice is an error at startup.
- **Refreshing:** `<gw>_refresh_tools` asks that gateway, and `labgate_refresh_tools` asks them all (also when one is
  itself named `labgate`). A later call waits only for its own gateway's answer, and a later tool list up to 5 seconds
  for the rest.
- **Limits and order are for each gateway** ([below](#several-calls-at-once)): four calls at once on each, and writes
  to different gateways don't wait for each other. `labgate_refresh_tools` doesn't wait for a free place, so that calls
  stuck on one gateway can't hold it up: while it runs, a busy gateway can have a fifth connection. If a write on one
  must come after a write on another, wait for the first one's answer before you send the second.

## Read-only

`--read-only` leaves out every tool that isn't a read: the `_write` tools, a backup, and any call the gateway doesn't
publish read rules for. The [live video](#live-video) tool stays, but plays only streams that are set up already.
Read-only is for trying labgate out, or for a session that should only look, whatever your key's role may do. In the
plugin it's the "Read-only" setting, off by default (`--config read_only=true` when you install it, or `/plugin
configure labgate@labgate` later), and the Claude Desktop extension has the same one. `--read-only false` is the same
as leaving it out.

That covers every gateway. **For one of [several](#several-gateways)**, put `=read-only` after its host instead, with no
spaces (since v0.6.0): `--host labgate --host labgate2=read-only`, or `gateway_host=labgate,labgate2=read-only` in the
plugin. `labgate` keeps its write tools and `labgate2` has only its reads. `--read-only` still makes them all read-only,
and `--read-only false` doesn't undo a gateway's own `=read-only`. Anything else after the `=` stops the server with an
error.

**It's a convenience on your machine, not the enforcement.** Whoever can change the adapter's options, or run `ssh`
with your key, isn't held by it. What stops a write is the gateway: your key's role, and `writes:` in `labgate.yaml`.
For an agent that must never write, give its key a role that can't.

## Several calls at once

With [several gateways](#several-gateways), all of this is for each one separately.

- **Reads run side by side**, at most four calls at a time, writes included. Each is its own SSH connection, and the
  installer's sshd starts dropping new ones when five are still logging in (`MaxStartups`), other clients' included.
  Several adapters at once (two sessions, say) share that limit, so now and then one of their calls can fail with
  `ssh … failed (exit 255)`: send a read again; for a write, read the current state first.
- **Writes run one at a time, in the order they were sent.** A write and a read of the same target keep their order
  too: a read sent after a write waits for it and shows its result, and a write waits for the reads sent before it.
  Reads of other targets don't wait, so a backup (up to ten minutes) holds only its own target's calls, other
  writes, and reads sent after one of those waiting writes to the same target. Two targets that are one device (a UniFi
  console's apps, for example) count as two. One exception: closing a [live video](#live-video) window removes its
  stream there and then, whatever else is running.
- **A `listen` takes its place for as long as it listens** (up to `gateway.max_listen_seconds`, 5 minutes by default):
  a write to the same target sent after it waits until it ends, so an agent can't start listening and then switch
  something on through the same target. A `listen_write` holds every other write too.
- What's sent after `<gw>_refresh_tools` waits for it and gets the new tools, unless the refresh is cancelled.
- **Cancelling** (`notifications/cancelled`) stops that call's ssh, or drops the call if it was still waiting its
  turn, and nothing more is sent for it. **A cancelled write may have been made all the same**: stopping ssh doesn't
  undo what the gateway already passed on. The same goes for a write that timed out or lost its connection. Read the
  current state before repeating one. A cancel is logged on stderr, with whether the call had been sent.
- **Progress:** a call whose request has a `progressToken` gets a `notifications/progress` about every 5 seconds until
  its answer, with the seconds so far and whether it's running or waiting its turn. How far the device has got isn't
  known.
- **When the client leaves:** closing the adapter's input alone doesn't stop anything, since a script may pipe its
  requests and close; everything asked is answered, then the adapter exits. When its output is closed too, or it gets
  a `SIGTERM`, it exits at once, or within about 8 seconds if live video windows are open, whose streams it
  removes first: running reads are stopped, waiting calls are never sent, and a write that's running
  isn't killed, but its answer is lost. It can still be cut short, if its request body wasn't all sent yet or the
  gateway sends output before the end, so read the current state afterwards.

## Security notes

- **Why stdio, not a remote MCP server on the gateway:** a network MCP server needs HTTP, TLS, OAuth and code that
  answers before authentication, with bearer tokens instead of key-bound identity. Over stdio the only thing exposed
  on the gateway stays sshd with a forced command and `from=` limits, and your identity is your SSH key, as for the
  shell. The adapter adds no new place a secret lives.
- **Who can call what is decided on the gateway**, by your key's role. The adapter only sees the tools that role
  gets in `help --json`, and its checks are a convenience: a modified adapter gains nothing the key couldn't do with
  plain `ssh`.
- **Annotations are hints.** `readOnlyHint` is set only for calls the gateway's own rules treat as reads (it posts
  nothing for them, unless your role is set to post every call); everything else is `destructiveHint`, but for the live
  video tool: it removes only a stream it set up, so it isn't, and in read-only mode it's a read, since it changes no
  device, though it opens a window on your computer. Clients may use them for prompting, but set permissions per tool
  name as above.
- **Arguments are checked before ssh runs:** unknown arguments, values outside the method list or path pattern
  (Python `re.fullmatch`, as the gateway matches), option values starting with `-`, control characters, and anything
  a read tool's rules or a write allowlist rejects are refused with a tool error, and nothing is sent.
- **Errors:** exit 1 is the device's HTTP error (or it couldn't be reached), 2 bad usage, **3 the gateway refused the
  call and sent nothing**, 5 the call was made but its `jq` filter failed, or the answer isn't JSON (leave `jq` out; and
  don't repeat a write), 255 ssh itself failed; each comes back as a tool error with the gateway's stderr.
- **Device output is untrusted.** Device names, DHCP host names, log lines and HA entity names are text anyone on
  the network can set. The adapter returns output as plain text content and never acts on it; the server's
  instructions tell the model the same. The defence against prompt injection is the gateway's allowlist and its
  write announcements, and your permission prompts on `_write` tools.
- **Times come back in the user's own time zone:** devices mostly give them in UTC, so the server's instructions tell
  the model to convert them, and to say so if it can't find the zone.
- **What a gateway says about itself is shown, tidied.** Titles, descriptions and rules from its `help --json` go into
  the tool definitions your agent reads. Control characters and invisible ones are taken out, and very long texts and
  lists are cut, which is said there ("…", "and 12 more"). So a long or odd path rule in a description may not be shown
  exactly. An argument's pattern or list of values that can't be shown exactly is left out of the definition instead.
  This is only about what's shown: calls are still checked against all of it. A help document with a
  mistake in it is refused as a whole: only that gateway's tools are missing or, after a refresh, stay as they were.
- **A gateway's patterns run on your machine**, to check a call before it's sent. A badly written one can take so long
  that the adapter stops answering, for every gateway it has.
- **A gateway chooses its own name**, so with several gateways one could answer with another's. Once both have
  answered, both are refused. While the real one hasn't answered since the adapter started, the other can't be told
  apart from it: don't put a gateway you don't trust in the same adapter as one you do.
- **Cached tool lists stay with one user:** the results that carry cache hints say `cacheScope: private`, because the
  tools depend on your key's role.

## Tests

In a clone of the repository: the release tarball leaves `mcp/tests/` out.

```bash
cd mcp && python3 -m unittest
```

They put a fake `ssh` (`tests/bin/ssh`) first on `PATH`, which never connects anywhere: it serves
`tests/fixtures/help.json` (the help document from the design, version 1) and echoes the words it was given, so the
tests check tool generation, argument checks, the exact argv, bodies on stdin, error mapping and the protocol.
`plugin/server/labgate_mcp.py` must be a byte copy of `mcp/labgate_mcp.py`; a test checks it.
