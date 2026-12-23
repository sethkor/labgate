# labgate-mcp: the gateway as MCP tools

`labgate-mcp` is a small MCP server that runs **on your machine, beside the agent**, and turns each tool call into
one `ssh <gateway> …` with your own SSH key. It's for clients that have no shell (Claude Desktop and other MCP
clients), and for any client where per-tool permissions beat shell prefix rules.

```mermaid
flowchart LR
  A[Agent / MCP client] -- "stdio JSON-RPC" --> M[labgate-mcp<br/>on the client]
  M -- "ssh -T gw 'proxmox-ve -- GET /version'" --> G[gateway<br/>forced command]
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
  Keep `<gw>_<target>_<verb>` to 35 characters (the longest verb part is `_call_write`, 11): some clients and model
  APIs cap a tool name at 64 characters including the client's prefix, which is 29 for this plugin in Claude Code
  (`mcp__plugin_labgate_labgate__`). The adapter warns on stderr about any name over 35, and still offers it.
- **Reads and writes are separate tools.** A REST `call` becomes `<gw>_<target>_call` (only what the gateway
  treats as a read by its published `reads` rules and guards, `readOnlyHint`) and `<gw>_<target>_call_write`
  (everything else, `destructiveHint`, offering only the target's `access.methods`). Allow the first, get asked for
  the second. A target your role may not write to (the default, until its `writes:` in `labgate.yaml` allows some) has
  no `_write` tool. Unsure which a call is? `<gw>_classify` asks the gateway, which runs its own check and sends
  nothing.
- **No credentials, no HTTP, no shell.** It holds nothing but the host alias. ssh gets an argv list; the call's words
  are joined with shlex quoting into ssh's one remote-command argument, which the gateway splits again (it runs no
  shell either). Options come first, then `--` (the gateway parses no option after it), then the positionals, so a
  path can never be read as `--jq`. Request bodies go on stdin (`@-`), never on the command line.
- **The gateway stays the enforcer.** The adapter checks every argument against the help document first (method
  list, path pattern, read rules, write allowlists) to pick the right tool and fail early; the gateway checks again,
  logs every call and, with Slack set up, announces writes: the first of each 5-minute window before it's made, the
  rest in a summary when the window ends.

Python 3.11 or later, standard library only. macOS's own `/usr/bin/python3` can be
older (3.9), so install a newer one there, from Homebrew for example. Protocol: MCP `2026-07-28` (per-request
`_meta`, `server/discover`), and `initialize` for clients on `2025-11-25`, `2025-06-18` or `2025-03-26`.

## Install

1. Set up SSH to the gateway first, as for the shell: a key the gateway admin added for your role, and a `Host`
   entry in `~/.ssh/config`. The guided installer prints one to paste; it looks like this (an IP address works too):

   ```
   Host gw
     HostName gw.home.arpa
     User labgate
     IdentityFile ~/.ssh/labgate_gw
     IdentitiesOnly yes
   ```

   Check it: `ssh gw help --json | head -c 200`, and say yes to the host key the first time. The adapter runs ssh
   with `BatchMode=yes`, which never asks: the host key must already be in `known_hosts`, and a key with a passphrase
   must be loaded in `ssh-agent`.
2. Get `labgate_mcp.py`: it's one file, in `mcp/` of a checkout or an unpacked
   [release](https://github.com/sethkor/labgate/releases/latest). Copy it anywhere. For Claude Code, skip to the
   [plugin](#claude-code) below, which ships it.
3. Check it on its own: `python3 labgate_mcp.py --host gw </dev/null` prints how many tools it found, the gateway's
   name and your role, then exits. If ssh failed, it says why.
4. Add it to your client, below.

Options: `--host` (required: the alias or `user@host`), `--ssh` (path to ssh, default `ssh` on `PATH`),
`--timeout` (seconds per call, default 60; a verb with a `timeout_s` of its own, such as a backup, gets at
least that plus 30), `--max-output` (bytes kept from one call, default 1,000,000; the gateway's own `max`
cuts at 20,000 characters).
Logs go to stderr.

## Claude Code

As a plugin (the MCP server and the `labgate-api` skill), installed for every session. This repository is its own
plugin marketplace; put your `Host` alias after `gateway_host=`:

```bash
claude plugin marketplace add sethkor/labgate
claude plugin install labgate@labgate --config gateway_host=gw
```

Restart Claude Code, and `/mcp` lists the server. It runs `python3` from your `PATH`, which must be 3.11 or later.
Without `--config` the alias is `gw`; `--config timeout=120` sets the call timeout too. To change either later, run
`/plugin configure labgate@labgate` in Claude Code. `claude plugin marketplace remove labgate` removes it all: the
marketplace, the plugin and its settings.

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
claude --plugin-dir ./plugin      # from a checkout or an unpacked release; uses the alias gw
```

Or just the server, without the skill or updates:

```bash
claude mcp add --transport stdio --scope user labgate -- python3 /path/to/labgate_mcp.py --host gw
```

or in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "labgate": {
      "command": "python3",
      "args": ["/path/to/labgate_mcp.py", "--host", "gw"]
    }
  }
}
```

**Permissions.** Allow the read tools and leave the writes to prompt, in `.claude/settings.json` or
`~/.claude/settings.json`. Tool names are `mcp__<server>__<tool>` (`mcp__plugin_labgate_labgate__<tool>` when it
comes from the plugin). This list is for a gateway named `gw` with all of the example config's device
types turned on (`packaging/config/labgate.yaml.example`); use the tool names your client lists:

```json
{
  "permissions": {
    "allow": [
      "mcp__labgate__gw_unifi-network_call",
      "mcp__labgate__gw_unifi-network_backups",
      "mcp__labgate__gw_unifi-protect_call",
      "mcp__labgate__gw_unifi-access_call",
      "mcp__labgate__gw_home-assistant_call",
      "mcp__labgate__gw_home-assistant_ws",
      "mcp__labgate__gw_proxmox-ve_call",
      "mcp__labgate__gw_proxmox-backup_call",
      "mcp__labgate__gw_check",
      "mcp__labgate__gw_classify",
      "mcp__labgate__gw_help",
      "mcp__labgate__gw_refresh_tools"
    ]
  }
}
```

Name each tool: never allow the whole server (`mcp__labgate`), which would allow the `_write` tools too.

## Claude Desktop

Settings → Developer → Edit Config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "labgate": {
      "command": "/path/to/python3",
      "args": ["/path/to/labgate_mcp.py", "--host", "gw"]
    }
  }
}
```

Desktop starts servers without your shell's `PATH`, so give full paths: `which python3` prints
Python's (3.11 or later), and add `"--ssh", "/path/to/ssh"` to `args` if it can't find `ssh`.
Restart Desktop; the tools appear under the server's name and Desktop asks before each call unless you
allow it.

## Security notes

- **Why stdio, not a remote MCP server on the gateway:** a network MCP server needs HTTP, TLS, OAuth and code that
  answers before authentication, with bearer tokens instead of key-bound identity. Over stdio the only thing exposed
  on the gateway stays sshd with a forced command and `from=` limits, and your identity is your SSH key, as for the
  shell. The adapter adds no new place a secret lives.
- **Who can call what is decided on the gateway**, by your key's role. The adapter only sees the tools that role
  gets in `help --json`, and its checks are a convenience: a modified adapter gains nothing the key couldn't do with
  plain `ssh`.
- **Annotations are hints.** `readOnlyHint` is set only for calls the gateway's own rules treat as reads (it posts
  nothing for them, unless your role is set to post every call); everything else is `destructiveHint`.
  Clients may use them for prompting, but set permissions
  per tool name as above.
- **Arguments are checked before ssh runs:** unknown arguments, values outside the method list or path pattern
  (Python `re.fullmatch`, as the gateway matches), option values starting with `-`, control characters, and anything
  a read tool's rules or a write allowlist rejects are refused with a tool error, and nothing is sent.
- **Errors:** exit 1 is the device's HTTP error (or it couldn't be reached), 2 bad usage, **3 the gateway refused the
  call and sent nothing**, 255 ssh itself failed; each comes back as a tool error with the gateway's stderr.
  A `jq` filter that fails is not one of these: its error text comes back as the call's output, and the call was still
  made, so don't repeat a write because of it.
- **Device output is untrusted.** Device names, DHCP host names, log lines and HA entity names are text anyone on
  the network can set. The adapter returns output as plain text content and never acts on it; the server's
  instructions tell the model the same. The defence against prompt injection is the gateway's allowlist and its
  write announcements, and your permission prompts on `_write` tools.
- Calls run one at a time, in the order they were sent; a slow call (a backup waits up to ten minutes) holds the
  others. `ping` is answered meanwhile. When the client closes the adapter's input, what it had already asked is
  still answered before the adapter exits.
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
