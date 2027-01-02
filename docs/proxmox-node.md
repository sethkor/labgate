# Logs and checks on a Proxmox VE node: `labgate-node`

`labgate-node` lets you, or a script of yours, look inside a Proxmox VE node and its guests without a shell there. It's
one small program that you put on each node. An SSH key of its own can run it, and nothing else.

```sh
ssh pve-a-logs ct-log 104 nginx          # a service's log in container 104
ssh pve-a-logs vm-check 210 df           # how full the disks in VM 210 are
ssh pve-a-logs host-check failed         # which services on the node itself have failed
```

It only looks: no built-in command starts, stops or changes anything. **That doesn't make it harmless.** Logs can hold
passwords and personal details, so read [what it can leak](threat-model.md#labgate-node-logs-and-checks-on-a-proxmox-node)
before you install it. No guest is open until you list it.

## What works today

- **Works:** `labgate-node` itself, with its own SSH key, as this page sets up. It's in releases after 0.16.0.
- **Not built yet: the gateway's side.** labgate has no target for it, so there is no MCP tool, no labgate role, no
  Slack post and no `labgate.yaml` setting. Whoever has the key connects to the node directly.
- **Not tried on a real node yet.** Its tests use stand-ins for Proxmox's commands.
  [Try it on a spare node first](#try-it-on-a-spare-node-first).

**Only want the node's own log?** You may not need this. Proxmox VE's API has it, and labgate can ask for it once you add
one more permission: [how](devices.md#9-the-nodes-log). `labgate-node` is for what the API doesn't give: logs and checks
inside guests, and checks that need root on the node.

## Who holds the key

This key opens your nodes, so keep it apart from the one your agent uses for labgate. The plan is two gateways,
[kept apart](design.md#one-gateway-per-trust-domain): the API gateway for your devices, which is labgate today, and an
ops gateway for the nodes. The ops gateway would hold this key, so that the agent never does.

**Until that's built, keep the key on your own computer,** and run the commands yourself. Don't put it:

- **on your agent's computer.** Anything that takes over the agent could then read every log and run every check you
  opened, and nothing is posted to Slack;
- **on the gateway that holds your device keys.** Whoever took that over would get both.

## Install it

You need Proxmox VE 8 or later (`labgate-node` needs Python 3.11), and root on the node. The examples use a node named
`pve-a.home.arpa`, and a computer at `192.0.2.10` that will connect to it. Use your own. A node's IP address works
wherever its name is used.

**1. Put the program on the node.** As root there, from the folder of an unpacked release
([how to check a release](verify-release.md)):

```sh
install -o root -g root -m 755 packaging/node/labgate-node /usr/local/sbin/labgate-node
install -o root -g root -m 644 packaging/node/labgate-node.toml.example /etc/labgate-node.toml
```

On a node first installed years ago and upgraded since, the group `staff` may still be able to write to `/usr/local`.
`labgate-node` then refuses every call, because anyone in that group could replace it, and says
`/usr/local can be written by its group or by everyone`. Look, and if the group has a `w` (`drwxrwsr-x`), take it away:

```sh
ls -ld /usr/local /usr/local/sbin
chmod go-w /usr/local /usr/local/sbin
```

**2. List the guests it may read.** Edit `/etc/labgate-node.toml`:

```toml
guests = [104, 210]
```

**Leave out a container you don't trust,** above all a privileged one. `labgate-node` starts programs inside it from the
node, as root, and a bug in that step could let whoever controls the container out onto the node
([more](threat-model.md#whats-left)). A virtual machine doesn't have that step.

Then see what's open, and try one, still as root on the node:

```sh
labgate-node help
labgate-node ct-log 104 nginx 20
```

**3. Make a key for it,** on the computer that will connect. Use it for nothing else:

```sh
ssh-keygen -t ecdsa -b 384 -f ~/.ssh/labgate-node
```

**4. Let that key run `labgate-node`, and only that.** On the node, add one line to `/root/.ssh/authorized_keys`, with
your address and what `~/.ssh/labgate-node.pub` holds:

```text
restrict,from="192.0.2.10",command="/usr/local/sbin/labgate-node" ecdsa-sha2-nistp384 AAAA... labgate-node
```

- `command=` is what makes it safe: whatever the caller asks for, `sshd` starts `labgate-node` and nothing else.
  **Without it, this key would be a root login.**
- `restrict` turns off everything else SSH can do, such as tunnels.
- `from=` is the only address the key works from. Give an IP address here, not a name.

**In a cluster, that file is shared.** Proxmox VE keeps one copy for all nodes, so the key works on every node at once.
Do steps 1 and 2 on each node. On one without the program, the key can do nothing.

**5. Add a short name for it,** in `~/.ssh/config` on the computer that connects:

```text
Host pve-a-logs
  HostName pve-a.home.arpa
  User root
  IdentityFile ~/.ssh/labgate-node
  IdentitiesOnly yes
  RequestTTY no
```

`IdentitiesOnly` matters: without it, `ssh` may offer another key of yours that is a full root login.

**6. Check it, the refusals too:**

```sh
ssh pve-a-logs help                 # what's open
ssh pve-a-logs ct-log 104 nginx 20  # a log
ssh pve-a-logs id                   # must say: not a command
ssh pve-a-logs                      # must say: no command given
ssh pve-a-logs ct-log 999 nginx     # must say: guest 999 isn't open
```

If `id` prints `uid=0(root)`, the line in step 4 is wrong, or another key was used. Take the line out and start again.

## The commands

| Command | What it shows |
|---|---|
| `klog [boot] [text]` | The node's kernel log. `boot` is `0` for this start (the default), `-1` for the one before. With `text`, only the lines that have it. To look for a number, give `boot` too: `klog 0 404` |
| `ct-log <id> <unit> [lines]` | A service's log in a container. 100 lines, or as many as you ask for, up to 2,000 |
| `vm-log <id> <unit> [lines]` | The same in a virtual machine |
| `ct-check <id> <check> [unit]` | One check in a container |
| `vm-check <id> <check> [unit]` | One check in a virtual machine |
| `host-check <check> [unit]` | One check on the node |
| `help` | The guests and checks that are open |

A `unit` is a systemd service such as `nginx`, or another unit by its full name, such as `backup.timer`.

**The checks, in guests and on the node:**

| Check | What it shows |
|---|---|
| `failed` | Services that have failed |
| `running` | Whether the system is up and well |
| `unit` | One unit's state (needs its name) |
| `df`, `mem`, `uptime` | Space on local disks (not network shares), memory, how long it's been up |
| `ip`, `listen` | Its addresses, and the ports it listens on |
| `ps` | Running programs, by name only: their arguments can hold passwords. On the node, that includes what runs in **every** container, closed ones too |
| `os` | Which system it is |

**On the node only:** `zpool` (ZFS disks), `pvecm` (the cluster), `pvesm` (storage), `pveversion` (package versions),
`pct-list` and `qm-list` (this node's containers and virtual machines: **every** guest's name, closed ones too).

**What guests need:** systemd, and for a virtual machine the QEMU guest agent, installed in it and turned on under its
**Options**. Some systems, such as Red Hat's, ship the agent with running commands turned off.

### When it can't answer

| It says | Why |
|---|---|
| `guest 104 isn't open` | It's not in that node's `guests` |
| `container 104 is on node pve-b` | Guests move. Ask the node it names |
| `container 104 isn't running` | It's stopped, or paused for a backup |
| `VM 210 gave no answer` | It's stopped, or has no working guest agent |
| `calls are already running on this node` | Four run at once. Try again shortly. If it stays, a program on the node may be stuck on a disk that's gone: it keeps its place until it ends. One started inside a container doesn't keep a place |

For scripts, the exit code says which kind it was: 0 is fine, 1 the command itself ended with an error, 2 wrong words, 3
refused, 4 couldn't be run or was stopped, 75 the guest is on another node.

### Limits

- **Time:** 120 seconds in a container and 60 seconds on the node. In a virtual machine, 30 seconds for the command, and
  45 seconds for the whole call, in case its agent doesn't answer. Then the caller has a minute to take the
  answer.
- **Size:** the newest 2,000 lines, and about 1 million characters at most. A line is cut at 4,096 bytes. A program that
  prints more than 16 MiB (64 MiB for `klog`) is stopped, and you get the newest of what came. A virtual machine whose
  answer is over 4 MiB shows nothing: ask for fewer lines.
- **Cleaned up:** control characters and invisible ones become `?`, and colours are taken out, so a log can't play
  tricks on your terminal.
- **Secret-looking values become `***`,** as in `password=***`. [It misses some](threat-model.md#what-masking-misses).

What `labgate-node` has to say itself goes to the error output, and starts with `labgate-node:`. A guest can print such
a line too, so don't rely on it.

## The config file

`/etc/labgate-node.toml` is read at every call, so a change works at once. Each node has its own.

- **Without the file,** no guest is open. The node's own checks and `klog` still work: they need only the key.
- **Take out a guest's ID when you delete the guest.** A new one that gets the same ID would be open at once.
- **`guests = "all"`** opens every guest, and every one you make later. Listing them is safer.
- **It must belong to root, and nobody else may be able to change it,** or the folders it's in. The same goes for the
  program.
- **A mistake in it refuses every call,** with what's wrong, rather than guess what you meant.

### Checks of your own

Give each a name, and the exact command:

```toml
[checks.host]
disk-health = ["/usr/sbin/smartctl", "-H", "/dev/nvme0"]

[checks.ct]
nginx-config = ["/usr/sbin/nginx", "-t"]

[checks.vm]
enabled = ["/usr/bin/systemctl", "is-enabled", "--", "UNIT"]
```

Then `ssh pve-a-logs host-check disk-health`, or `ssh pve-a-logs vm-check 210 enabled nginx`.

- **They run as root, as you wrote them.** List only programs that just look: `labgate-node` can't tell whether one
  changes something.
- **The caller can't add to them.** The one thing they may choose is a unit's name, where you wrote `UNIT`. It always
  arrives with its type (`nginx.service`).
- **No shell:** pipes, `$VARIABLES` and `*` don't work, and a command that names a shell is refused. For more than one
  step, write a script and name that.
- **On the node, only root may be able to change the program** or the folders it's in. That's checked at each call, for
  the program itself, not for files it reads.
- **Nothing that stays running.** A check is killed when it goes over a limit, but a program that puts itself in the
  background can escape that.
- **Don't print secrets.** What a check prints goes to the caller, and the masking is a safety net with holes.

## See who asked for what

Each call writes a line to the node's journal when it starts and when it ends. A call that's refused, or that can't be
answered, ends with a line that says why:

```sh
journalctl -t labgate-node
```

```text
event=call id=pve-a-3f2a9c1e-41 from=192.0.2.10 by=- cmd=ct-log guest=104 unit=nginx.service lines=20 status=start
event=call id=pve-a-3f2a9c1e-42 from=192.0.2.10 by=- cmd=ct-log guest=104 unit=nginx.service lines=20 status=ok exit=0 seconds=1
event=refused id=pve-a-3f2a9c1e-43 from=192.0.2.10 by=- cmd=ct-log reason=guest-closed
```

- `event=failed` is a call that was allowed but couldn't be answered, such as one for a stopped guest.
- `from=` is the address that connected. `by=` is who a gateway says it asked for. Nothing checks that, so it's only a
  hint.
- The last number in `id=` goes up by one each time, so a gap means a line is missing.
- Words that were refused, and the text `klog` looked for, aren't logged: they could be a password pasted by mistake.

## Upgrade it

Repeat the **first** line of step 1 from the new release, on every node. Leave out the second: it would replace your
config file. Then run `labgate-node help` as root, which says if the config needs a change. labgate's `install.sh` and its
guided installer don't touch the nodes, so they don't upgrade it.

## Remove it

1. Take its line out of `/root/.ssh/authorized_keys`. From then on the key opens nothing.
2. On every node, as root:

   ```sh
   rm -rf /usr/local/sbin/labgate-node /etc/labgate-node.toml /var/lib/labgate-node /run/labgate-node
   ```

3. Delete the key and the `Host` lines on the computer that connected.

## Try it on a spare node first

The automated tests can't show how the real `pct`, `qm` and `lxc-info` behave. Use a node you can lose, with a running
container 104, a virtual machine 210 with the guest agent, and both open. Run these as root on it. **Steps 2 and 3
replace the container's `journalctl`** with a hostile one, and the end of step 3 puts the real one back.

**1. Every built-in check answers.** Look for `isn't installed`, or an error you don't expect:

```sh
for c in failed running df mem uptime ip listen ps os zpool pvecm pvesm pveversion pct-list qm-list; do
  echo "== $c"; labgate-node host-check $c | head -n 5
done
for c in failed running df mem uptime ip listen ps os; do
  echo "== $c"; labgate-node ct-check 104 $c | head -n 3; labgate-node vm-check 210 $c | head -n 3
done
```

**2. Endless output from a container is stopped, and nothing keeps running.** The last command should print nothing:

```sh
pct exec 104 -- mv /usr/bin/journalctl /usr/bin/journalctl.real
pct exec 104 -- sh -c 'printf "#!/bin/sh\nexec yes hostile\n" > /usr/bin/journalctl; chmod 755 /usr/bin/journalctl'
labgate-node ct-log 104 nginx | tail -n 2; sleep 3
pgrep -af 'yes hostile'
```

**3. A command that hangs is stopped** after 120 seconds. If `pgrep` prints something, it was left behind in the
container:

```sh
pct exec 104 -- sh -c 'printf "#!/bin/sh\nexec sleep 7777\n" > /usr/bin/journalctl'
time labgate-node ct-log 104 nginx
pgrep -af 'sleep 7777'
pct exec 104 -- mv /usr/bin/journalctl.real /usr/bin/journalctl
```

**4. Stopped guests, a paused one and a virtual machine with no agent** each get a plain answer. The one with no agent may
take up to 45 seconds. The third line stops the agent in 210 two seconds after it's asked, so that the agent can still
answer. **Run the last line too:** it restarts 210, which brings its agent back:

```sh
pct stop 104; labgate-node ct-log 104 nginx; pct start 104
lxc-freeze -n 104; labgate-node ct-log 104 nginx; lxc-unfreeze -n 104
qm guest exec 210 -- systemd-run --on-active=2 systemctl stop qemu-guest-agent; sleep 5; labgate-node vm-log 210 ssh
qm stop 210; labgate-node vm-log 210 ssh; qm start 210
```

**5. A long answer from a virtual machine** fits in the memory `qm` gets. Once 210 is up again, this should show lines, or
say it's over 4 MiB, and never `Out of memory`:

```sh
labgate-node vm-log 210 systemd-journald 2000 | tail -n 2
```

**6. The key's line survives Proxmox's own clean-up** of that file. Both counts should be the same:

```sh
grep -c labgate-node /root/.ssh/authorized_keys; pvecm updatecerts; grep -c labgate-node /root/.ssh/authorized_keys
```

If something differs from this page, please [open an issue](https://github.com/sethkor/labgate/issues/new/choose).
