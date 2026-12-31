# labgate for Claude Code

Let Claude read and change your home network's devices through a [labgate](https://github.com/sethkor/labgate) gateway
that you run, without giving it their API keys. UniFi Network, UniFi Protect, UniFi Access, Home Assistant, Proxmox VE,
Proxmox Backup Server and Frigate are built in, and you can add more.

**You need your own labgate gateway.** This plugin is the part that runs beside Claude. The gateway is a small
machine or container on your network that holds the device keys, checks every call and logs it. On its own the plugin
can't reach anything. No gateway yet? The plugin can help you set one up.

## What you get

- **Tools made from your gateway:** Claude sees only the calls your key's role may make.
- **Reads and writes as separate tools:** let reads run freely, and have Claude Code ask you before each change.
- **Room for your other devices:** add a second one of the same type with a few lines of configuration, or a new type
  with a small Python file on the gateway. Their tools then come from the gateway too, so this plugin needs no change.
  [Extending labgate](https://github.com/sethkor/labgate/blob/main/docs/extending.md) has a worked TrueNAS example.
- **A skill for using it**, which teaches Claude how to call each built-in device and when to ask you first.
- **A skill for setting it up**, which guides you through installing a gateway. You run the installer and type the keys
  into it yourself, so Claude never has them.

## Set up

**Want help?** Do steps 3 and 4 first, then ask Claude: *"Help me set up labgate."* It takes you through the rest.
(In releases after 0.15.2.)

1. [Install a gateway](https://github.com/sethkor/labgate#install) and add your first device.
2. Give the gateway a `Host` alias in `~/.ssh/config` (`labgate` here, as the installer prints it). Run
   `ssh labgate help` once and accept its host key, then check that `ssh -o BatchMode=yes labgate help` works too. The
   plugin can't answer ssh's questions, so if your key has a passphrase, load it into `ssh-agent` first. For the same
   reason, [change the gateway's host key in steps](https://github.com/sethkor/labgate/blob/main/docs/host-keys.md), or every call fails.
   Up to 0.13.0 the installer prints `Host gw`: use `gw` in these steps, or change that line to `Host labgate gw`.
3. Check that `python3` on your `PATH` is 3.11 or later. The plugin needs no other packages.
4. Install the plugin, with your alias after `gateway_host=`, then restart Claude Code:

   ```sh
   claude plugin marketplace add sethkor/labgate
   claude plugin install labgate@labgate --config gateway_host=labgate
   ```

| Setting | What it does |
|---|---|
| Gateway SSH host | The alias from step 2. Separate several with commas |
| Call timeout | Seconds to wait for one call (60 unless you change it) |
| Read-only | Offer only the read tools |

## Try it

- "Which of my Proxmox guests are stopped, and which node is each one on?"
- "Did the garage door open last night? Check Home Assistant's history."
- "Which UniFi devices have a firmware update waiting? Don't install anything."

## What it runs and sends

The plugin starts one local Python program, `server/labgate_mcp.py`. That program runs your own `ssh` to the gateways
you name, and makes no other network connection. It holds no credentials: `ssh` uses your key, and the device keys
stay on the gateway. Files that Claude downloads from a device are saved on your machine, except small pictures, which
go straight to Claude.

What a device answers becomes part of your conversation with Claude. The
[privacy page](https://github.com/sethkor/labgate/blob/main/PRIVACY.md) says what is stored and where.

A change can have real effects, such as unlocking a door or stopping a server. What stops an unwanted one is your role
and the write rules on the gateway, so [set those](https://github.com/sethkor/labgate/blob/main/docs/devices.md) to
what Claude should be able to do.

## Help

- [Settings, permissions and troubleshooting](https://github.com/sethkor/labgate/blob/main/mcp/README.md)
- [Questions](https://github.com/sethkor/labgate/discussions) and
  [bugs](https://github.com/sethkor/labgate/issues/new/choose)
- [Reporting a vulnerability](https://github.com/sethkor/labgate/blob/main/SECURITY.md), privately

labgate is an independent open-source project (Apache-2.0), not made or endorsed by the makers of these devices.
