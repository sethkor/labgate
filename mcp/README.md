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

- **Tools come from the gateway**: at startup it runs `ssh <gateway> help --json` (format `labgate-help`, version 1)
  and makes one tool per verb your key's role may run, except `interactive` ones (`setkey`, `delkey`: they need a
  terminal). Nothing to keep in sync; `<gw>_refresh_tools` re-reads it.
- **Tool names start with the gateway's name**, `<gw>` here: `gateway.name` in its `labgate.yaml` (by default the
  first label of its host name, or `labgate`), as `help --json` reports it. It isn't the SSH alias you pass to
  `--host`. The target part is the target's name in that `labgate.yaml` (`unifi-network`, `home-assistant`).
  Keep `<gw>_<target>_<verb>` to 35 characters (the longest verb part is `_call_write`, 11): some clients and model
  APIs cap a tool name at 64 characters including the client's prefix, which is 29 for this plugin in Claude Code
  (`mcp__plugin_labgate_labgate__`). The adapter warns on stderr about any name over 35, and still offers it.
- **Reads and writes are separate tools.** A REST `call` becomes `<gw>_<target>_call` (only what the gateway
  treats as a read by its published `reads` rules and guards, `readOnlyHint`) and `<gw>_<target>_call_write`
  (everything else, `destructiveHint`, offering only the target's `access.methods`). Allow the first, get asked for
  the second. Unsure which a call is? `<gw>_classify` asks the gateway, which runs its own check and sends nothing.
- **No credentials, no HTTP, no shell.** It holds nothing but the host alias. ssh gets an argv list; the call's words
  are joined with shlex quoting into ssh's one remote-command argument, which the gateway splits again (it runs no
  shell either). Options come first, then `--` (the gateway parses no option after it), then the positionals, so a
  path can never be read as `--jq`. Request bodies go on stdin (`@-`), never on the command line.
- **The gateway stays the enforcer.** The adapter checks every argument against the help document first (method
  list, path pattern, read rules, write allowlists) to pick the right tool and fail early; the gateway checks again,
  logs every call and announces writes before they act.

Python 3.11 or later, standard library only. Protocol: MCP `2026-07-28` (per-request `_meta`, `server/discover`),
and `initialize` for clients on `2025-11-25`, `2025-06-18` or `2025-03-26`.

## Install

1. Set up SSH to the gateway first, as for the shell: a key the gateway admin added for your role, and a `Host`
   entry, e.g. in `~/.ssh/config`:

   ```
   Host gw
     HostName gw.home.arpa
     User labgate
     IdentityFile ~/.ssh/labgate_agent
     IdentitiesOnly yes
   ```

   Check it: `ssh gw help --json | head -c 200`. The adapter runs ssh with `BatchMode=yes`, so a key with a
   passphrase must be in your agent, and the host key must already be in `known_hosts`.
2. Copy `labgate_mcp.py` anywhere (it's one file), or use the Claude Code plugin below, which ships it.

Options: `--host` (required: the alias or `user@host`), `--ssh` (path to ssh, default `ssh` on `PATH`),
`--timeout` (seconds per call, default 60; a verb's own `timeout_s`, such as a backup's, adds to it),
`--max-output` (bytes kept from one call, default 1,000,000; the gateway's own `max` cuts at 20,000 characters).
Logs go to stderr.

## Claude Code

As a plugin (MCP server, the `labgate-api` skill, a prompt for the host alias):

```bash
claude --plugin-dir ./plugin      # from a checkout; a marketplace entry comes with the first release
```

Or just the server:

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
comes from the plugin). This list is for a gateway named `gw` with the example config's targets
(`packaging/config/labgate.yaml.example`); use the tool names your client lists:

```json
{
  "permissions": {
    "allow": [
      "mcp__labgate__gw_unifi-network_call",
      "mcp__labgate__gw_unifi-network_backups",
      "mcp__labgate__gw_unifi-protect_call",
      "mcp__labgate__gw_home-assistant_call",
      "mcp__labgate__gw_home-assistant_ws",
      "mcp__labgate__gw_proxmox-ve_call",
      "mcp__labgate__gw_proxmox-backup_call",
      "mcp__labgate__gw_check",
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
      "command": "/usr/bin/python3",
      "args": ["/path/to/labgate_mcp.py", "--host", "gw"]
    }
  }
}
```

Desktop starts servers without your shell's `PATH`, so give full paths (`--ssh /usr/bin/ssh` if yours lives
elsewhere). Restart Desktop; the tools appear under the server's name and Desktop asks before each call unless you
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
  nothing for them); everything else is `destructiveHint`. Clients may use them for prompting, but set permissions
  per tool name as above.
- **Arguments are checked before ssh runs:** unknown arguments, values outside the method list or path pattern
  (Python `re.fullmatch`, as the gateway matches), option values starting with `-`, control characters, and anything
  a read tool's rules or a write allowlist rejects are refused with a tool error, and nothing is sent.
- **Errors:** exit 1 is the device's HTTP error (or it couldn't be reached), 2 bad usage, **3 the gateway refused the
  call and sent nothing**, 255 ssh itself failed; each comes back as a tool error with the gateway's stderr.
- **Device output is untrusted.** Device names, DHCP host names, log lines and HA entity names are text anyone on
  the network can set. The adapter returns output as plain text content and never acts on it; the server's
  instructions tell the model the same. The defence against prompt injection is the gateway's allowlist and its
  announce-before-write, and your permission prompts on `_write` tools.
- Calls run one at a time; a slow call (a backup waits up to ten minutes) holds the others.

## Tests

In a clone of the repository: the release tarball leaves `mcp/tests/` out.

```bash
cd mcp && python3 -m unittest
```

They put a fake `ssh` (`tests/bin/ssh`) first on `PATH`, which never connects anywhere: it serves
`tests/fixtures/help.json` (the help document from the design, version 1) and echoes the words it was given, so the
tests check tool generation, argument checks, the exact argv, bodies on stdin, error mapping and the protocol.
`plugin/server/labgate_mcp.py` must be a byte copy of `mcp/labgate_mcp.py`; a test checks it.
