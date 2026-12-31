# Run labgate in Docker

For a machine that already runs Docker, such as a NAS, when you have no spare computer or virtual machine for labgate.

> **Only on a machine your AI agent can't log in to.** Anyone who can run `docker` on a machine can read every key in its
> containers. If your agent runs on that machine, or can log in to it, it could read your devices' keys, and keeping
> them from it is the whole point of labgate. labgate can't tell whether that's so: it's up to you to check. The
> same goes for whoever administers the machine, so choose one whose administrators you'd trust with the keys
> themselves ([more](placement.md#docker-on-a-machine-of-its-own)).
>
> On your agent's own computer, only [try labgate out](../README.md#try-it-in-10-minutes-docker-try-only), with test keys.

## Before you start

You need:

- **Docker with Compose** (`docker compose version` answers), on Linux, which is what a NAS runs. The image is for 64-bit
  Intel and AMD processors (amd64) and 64-bit ARM ones (arm64). On Docker Desktop, rootless Docker and Podman, read
  [Which address does labgate see?](#which-address-does-labgate-see) first.
- **The address of your agent's computer,** and of the one you'll do the admin from. Give both a fixed address in your
  router's settings.
- **Two SSH keys,** each made on the computer that will use it. On your agent's computer:

  ```sh
  ssh-keygen -t ecdsa -b 384 -N '' -f ~/.ssh/labgate_agent
  ```

  And on your own, for yourself as the admin. Give this one a passphrase, and keep it off the agent's computer
  ([why](admin-keys.md)):

  ```sh
  ssh-keygen -t ecdsa -b 384 -f ~/.ssh/labgate_admin
  ```

## Set it up

**1. Make a folder for it** on the Docker machine, with a folder called `labgate` inside:

```sh
mkdir -p labgate-gateway/labgate && cd labgate-gateway
```

**2. Add the keys that may log in.** Save this as `labgate/authorized_keys`, one line for each key. Put in your own two
addresses, and after each `ecdsa-sha2-nistp384` the long text from that key's `.pub` file:

```
restrict,from="192.0.2.20",command="/usr/local/bin/labgate-ssh agent" ecdsa-sha2-nistp384 AAAA... agent
restrict,pty,from="192.0.2.30",command="/usr/local/bin/labgate-ssh admin" ecdsa-sha2-nistp384 AAAA... admin
```

`from=` is the address of the computer that has the key. The key won't work from anywhere else. Anyone who can change
this file can let themselves in, so keep the folder yours: not in a shared folder.

**3. Save [`compose.yaml`](../packaging/docker/compose.yaml)** in `labgate-gateway`, and replace its `image:` line with
the one in the [latest release](https://github.com/sethkor/labgate/releases/latest)'s notes. That line names one exact
image, so you get that one or none. To check first that this project's release workflow built it, use the `oci://`
command in the same notes, on any computer where you're signed in to [`gh`](https://cli.github.com).

**4. Start it:**

```sh
docker compose up -d
docker logs labgate
```

Look for the line `labgate-container: ready`. The one before it gives the gateway's SSH host key, `SHA256:` and some
letters: check that `ssh` shows the same one the first time it connects. If something's wrong with your keys file, the
log names the line, and Docker keeps starting labgate again until you put it right.

A gateway you first started with 0.15.2 or earlier keeps its Ed25519 host key; a new one has a P-384 key. If you have put
several host keys on the volume, the log has a line for each. To change the key, [offer both for a
while](host-keys.md#in-docker).

It refuses a DSA key, and an RSA key under 3072 bits ([which kinds work](admin-keys.md#which-kinds-of-key-work)). When you
upgrade a gateway from 0.15.2 or earlier, the first start that works takes every key that's in your keys file then, with a
warning in the log for a weak one, so that nobody is locked out. The gateway can't tell a key you used before from one you
added for that start. After that it refuses any new weak key. A new gateway that you gave your own SSH host keys before
its first start is treated the same way, because it looks like an older one.

`LABGATE_TRY=1`, which is only for trying labgate out, only warns too; a new gateway then started for real on the same
volumes still refuses the key.

**5. Say which devices you have.** It asks a few questions, then writes the settings:

```sh
docker exec -it labgate labgate-api init
```

**6. Add each device's key,** from your admin computer. `nas.home.arpa` stands for the Docker machine: its name or its IP
address. [Each device's guide](devices.md) gives the name of its key and where to get it:

```sh
ssh -t -i ~/.ssh/labgate_admin -p 2222 labgate@nas.home.arpa setkey UNIFI_NETWORK_API_KEY
```

**7. Try it from the agent's computer.** Add this to `~/.ssh/config` there, so `ssh labgate` finds the gateway:

```
Host labgate
  HostName nas.home.arpa
  Port 2222
  User labgate
  IdentityFile ~/.ssh/labgate_agent
  IdentitiesOnly yes
```

Then `ssh labgate check` tells you whether each device answers. Next, [connect your
agent](../README.md#use-it-from-claude-desktop-claude-code-or-another-mcp-client).

## What's kept, and backups

| Where | What | If you lose it |
|---|---|---|
| `labgate/` beside `compose.yaml` | Your `authorized_keys` | Make the file again |
| The `config` volume (`/etc/labgate`) | Settings, plugins, Slack webhooks, the SSH host key, a copy of your keys file as last accepted | Set it up again. Each computer has to accept the new host key |
| The `data` volume (`/var/lib/labgate`) | **The devices' keys,** in plain text, and labgate's own notes | Make new keys on the devices |

Replacing the container keeps all three. **`docker compose down -v` deletes both volumes, and your devices' keys with
them.** Without `-v` they stay. If your NAS backs up Docker's volumes, protect that backup as you would the keys.

labgate doesn't start unless both volumes are there, so you can't lose the keys by leaving one out.

## Update it

A container doesn't update itself, and labgate's image holds Debian's software (SSH and Python, say) as it was on the
day the image was made. So **update when a release comes out**: on GitHub, choose **Watch**, then **Custom**, then
**Releases** to be told.

1. Replace the `image:` line with the new release's.
2. Run `docker compose up -d`, then `docker logs labgate`.

At each start, labgate checks your settings as `install.sh` does on any other machine. If a version since yours changed
what a line means, it comments that line out, says so in the log, and keeps your old file
([details](upgrading.md)). **To go back to an older version,** first take out any setting it doesn't have yet, or it stops at the start and says
which. The "Going back" notes for each version are in [upgrading.md](upgrading.md). Then put the old `image:` line back.

**For Debian's fixes between releases,** build the image yourself from the release you have, whenever you like. In
the unpacked release (from the [releases page](https://github.com/sethkor/labgate/releases)):

```sh
docker build --pull --no-cache -f packaging/docker/Dockerfile -t labgate:mine .
```

Then set `image: labgate:mine` in `compose.yaml` and run `docker compose up -d`.

## Day to day

| To | Do this |
|---|---|
| Change settings or add a device | `docker exec -it labgate labgate-api init` |
| Read the log: every call, and every refusal | `docker logs labgate` |
| Add, replace or remove an SSH key | Change `labgate/authorized_keys`, then `docker restart labgate` |
| Get Slack posts | Save the webhook's URL as `labgate/slack-webhook` (and the routine channel's as `labgate/slack-webhook-routine`), `docker restart labgate`, then turn Slack on in the settings ([slack.md](slack.md)) |
| Stop Slack posts | Set `notify: none` in the settings ([slack.md](slack.md#notify-none)). To remove the webhooks too, delete those files and labgate's copies: `docker exec labgate rm -f /etc/labgate/slack-webhook /etc/labgate/slack-webhook-routine` |
| Add a plugin | `docker cp truenas.py labgate:/etc/labgate/lib/plugins/`, then `docker exec labgate sh -c 'chown root:root /etc/labgate/lib/plugins/*.py && chmod 0644 /etc/labgate/lib/plugins/*.py'` ([extending.md](extending.md)) |
| Stop or start it | `docker compose stop`, `docker compose start` |

You can also keep `labgate.yaml` itself beside your keys, as `labgate/labgate.yaml`. It's then copied in at each start, so
change it there, not with `init`. An update warns about lines in it that changed, but never changes your file.

**Where other pages say `journalctl`, use `docker logs labgate`.** Each line starts with the user that sent it, so
labgate's own start with `labgate: ` and the gateway's name (`labgate` too, unless you set `gateway.name`). To have
labgate's messages and Slack posts say so too, add this to `labgate.yaml`:

```yaml
gateway:
  hints:
    log: docker logs labgate
    log_unit: docker logs labgate
```

`compose.yaml` keeps the newest 100 MB of the log. **Replacing the container, as an update does, starts a new log,** so
save the old one first if you want to keep it: `docker logs labgate > labgate.log 2>&1`.

To [draft rules from what your agent did](../README.md#example-draft-the-rules-from-what-your-agent-did), give `allow suggest` the log. Here, for the device `home-assistant`:

```sh
docker logs labgate 2>&1 | sed -n 's/^labgate: [^ ]*: event=/event=/p' |
  docker exec -i labgate labgate-api allow suggest home-assistant --since today --journal-file /dev/stdin
```

It reads every line you give it, whatever `--since` says.

## Which address does labgate see?

`from=` only helps if labgate sees each computer's own address. On Linux, Docker passes it on when both computers use
IPv4, which is how `compose.yaml` is set up and tested.

In some setups Docker makes the connection itself instead. Then every computer seems to have the same address, Docker's
own (the `Gateway` that `docker network inspect labgate_default` shows):

- Docker Desktop (Mac and Windows), and rootless Docker or Podman;
- a computer that reaches the Docker machine over IPv6;
- a connection from the Docker machine itself;
- a Docker set not to use the machine's firewall (`"iptables": false`), as on some NAS models.

**What you'd see:** `ssh` says `Permission denied`, and `docker logs labgate` shows the login refused from Docker's own
address. Nobody gets in who shouldn't.

**Don't put that address in `from=`.** The key would then work from every computer that reaches the port. labgate
refuses to start with such a key, and says which line it is. If a `from=` names a whole network that happens to include
that address, leave the address out of it with `!`: `from="192.0.2.0/24,!192.0.2.1"`. Do the same if the
address it names is your own router's: that can happen with `network_mode: host` when Docker itself runs in an LXC
container. Otherwise:

- **IPv6:** give `ssh` the Docker machine's IPv4 address.
- **Anything else on Linux:** use the machine's own network. In `compose.yaml`, replace `ports:` and the line under it
  with `network_mode: host`, and take out `hostname:`. labgate then listens on port 22 of the machine itself, so this
  works only if nothing else, such as the machine's own SSH, uses that port.
- **Docker Desktop or rootless:** use another machine, or one of the [other ways to install](../README.md#install).

## What's different from a machine of its own

- **The machine's administrators can read the devices' keys,** and so can anyone in its `docker` group.
- **It shares the machine's kernel** with everything else that runs there. A virtual machine keeps them further apart.
- **Scheduled jobs run by themselves:** Slack summaries every minute, and plugins' timed actions every 15 minutes. You
  add no timer, so installing a plugin with a timed action turns it on. The container is what confines them, not the
  service's own lockdown ([extending.md](extending.md#timed-actions-jobs-the-gateway-runs-by-itself)).
- **Secrets managers:** a source read at each call works if its program is in the image. The [copy fetched at
  boot](design.md#secrets-backends) isn't supported here.
- **The [GitHub](github.md) and [AWS](aws.md) gateways** aren't supported in Docker: each has an installer of its own to run
  again after every update. Give them a machine of their own.

## Limits it runs with

`compose.yaml` gives the container only the few rights `sshd` and the installer need, and no way to gain more. labgate's
code and settings are root's, and the device keys belong to its own user, `labgate` (number 970), as on any other
machine. Nothing but SSH listens.
