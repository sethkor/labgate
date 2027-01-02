# Privacy

This covers labgate: the gateway, its MCP server, its Claude Code plugin and its Claude Desktop extension.
You run all of it yourself, on your own machines.

**The labgate project collects nothing.** labgate has no telemetry, analytics, accounts or update checks, and no server
run by the project. The maintainers never receive your device data, your keys or how you use it.

## Where your data goes

| From | To | What |
|---|---|---|
| Your AI client | The MCP server, on the same machine | The calls the agent makes |
| The MCP server | Your gateway, over SSH with your own key | Those calls |
| Your gateway | Your devices | Those calls, with the device's API key |
| A window the MCP server opens for live video | Your UniFi Protect console, straight from your machine | The request for that camera's video, which comes back the same way and isn't kept |
| Your devices | Back the same way to your AI client | Their answers, which can hold names, addresses, logs and camera pictures |

An agent with a shell can also run `ssh` to the gateway itself, without the MCP server. The rest is the same, but a file
it downloads or uploads that way is wherever its command says.

Four parts of this can involve other companies:

- **Your AI client** normally sends what a tool returns to the company that runs its model, such as Anthropic for
  Claude. That company's privacy terms and your settings with it apply, not this page. Whatever the agent can read
  through the gateway can end up there, so give it a role and device keys that read only what you're happy to share.
- **Claude Desktop's extension** needs uv and Python. Where they're missing, Claude Desktop downloads them from the
  companies that publish them, such as GitHub.
- **Slack is off by default**, and labgate works without it. If you [set it up](docs/slack.md), the gateway posts
  writes, admin calls, refusals and warnings to your own workspace. A post can name the call's path, where it
  came from and its role.
- **Services you connect yourself:** the [AWS](docs/aws.md) and [GitHub](docs/github.md) plugins call those services
  with your account, and a [secrets backend](docs/design.md#secrets-backends) you choose is asked for your device keys.
  Any other plugin you add contacts what it was written to contact.

## What is stored, and for how long

On the gateway:

- **Credentials:** your device keys, a Slack webhook's address if you use Slack, and what a plugin needs, such as the AWS
  plugin's certificate and key. They stay until you delete them. Keys fetched from a
  [secret source](docs/design.md#secret-sources) are kept in memory only, for about 48 hours at most.
- **The audit log**, in the system journal: each call's time, source address, role, device, method, path and result, and
  an uploaded file's name. It never has bodies, answers, key values or the values in a query string
  ([Audit](docs/design.md#audit)). Your journal's settings decide how long it's kept. `install.sh` caps the whole journal
  at 100 MB, so the oldest lines go first. In [Docker](docs/docker.md) it's in the container's log instead, also capped at
  100 MB, and goes when the container is replaced.
- **Short-lived state:** which role and address made recent writes, to limit how many it can make. With Slack, also the
  recent events waiting for a summary, and up to 200 posts that Slack didn't take, until they're sent or dropped.

On a Proxmox node, if you put [`labgate-node`](docs/proxmox-node.md) there: lines in that node's journal for each call,
with its time, source address, who it says it's for, guest, unit and result, never what was shown.

Elsewhere:

- **On the machine that runs the MCP server:** files the agent downloads through it, readable only by you. A small
  picture is passed to the AI client and not kept. Any other file stays until you or your system deletes it. After you watch live video, also the console's public
  certificate, in `~/.config/labgate/`, until you delete it.
- **In Slack**, if you use it: the posts, by your workspace's rules.
- **In your AI client:** its own history and logs, by its own rules.

The MCP server holds no credentials of its own: `ssh` uses your key as it does for you.

## Removing your data

Uninstall the plugin or the extension and delete any files it downloaded, and
`~/.config/labgate/protect-stream-*.pem` if you watched live video. Then delete the gateway's whole guest, which
takes its keys, log and state with it, and any backups you made of it. Revoke the device keys on the devices, and the
Slack webhook if there is one. Posts in Slack and your AI client's history are deleted there. The project holds nothing
to delete.

## Downloads and GitHub

Installing fetches files from GitHub (its container registry too) and, depending on how you install, from Debian,
Ubuntu, Proxmox, Docker Hub or AWS. Like any download, that shows them your internet address. Opening an issue,
discussion or security report uses GitHub, under [GitHub's privacy
statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Leave real
addresses, keys and tokens out of what you post there.

## Questions and changes

Ask in [Discussions](https://github.com/sethkor/labgate/discussions), or report a privacy problem that shouldn't be
public [privately](SECURITY.md). Changes to this page are in its
[history](https://github.com/sethkor/labgate/commits/main/PRIVACY.md).
