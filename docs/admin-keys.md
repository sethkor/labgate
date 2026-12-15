# Admin keys

The admin role can set and remove the gateway's credentials. Its key is the most valuable thing outside the gateway.

## One dedicated key per gateway

- **Make a new key for each gateway's admin role.** Never your everyday `~/.ssh/id_ed25519` or `id_rsa`: that key
  already opens your servers and Git hosting, so one leak would open the gateway's admin role too, and a key shared
  across gateways opens all of them at once.
- **Never give the agent the admin key**, and never put it on the agent's host.
- Prefer a **hardware-backed key** (FIDO2: `ed25519-sk` on a security key, or a platform key store) so it can't be
  copied off the machine. A touch per use is fine: admin calls are rare.

```sh
# a FIDO2 key (needs OpenSSH 8.2+ and a security key)
ssh-keygen -t ed25519-sk -C "admin@laptop for gw.home.arpa" -f ~/.ssh/labgate_gw_admin
# or a plain one, with a passphrase
ssh-keygen -t ed25519 -C "admin@laptop for gw.home.arpa" -f ~/.ssh/labgate_gw_admin
```

On the client, give it a host alias so it's never offered elsewhere:

```
Host gw-admin
  HostName gw.home.arpa
  User labgate
  IdentityFile ~/.ssh/labgate_gw_admin
  IdentitiesOnly yes
  RequestTTY yes
```

`ssh gw-admin setkey HASS_TOKEN` then prompts for the value with echo off.

The agent gets its own key and alias the same way, with role `agent` and no `pty`. Set `IdentitiesOnly yes` on both
aliases so the SSH agent never offers the wrong key.

## The key line

```
restrict,pty,from="192.0.2.30",command="/usr/local/bin/labgate-ssh admin" ssh-ed25519 AAAA… admin@laptop
```

- `restrict` turns off forwarding, X11, agent forwarding, `~/.ssh/rc` and the terminal; `pty` adds back the one
  thing the admin role needs (`setkey` and `delkey` refuse to run without a terminal, so a script can't feed them).
- `from=` lists the admin host's address. Add a VPN range only if you really administer from away. `install.sh`
  takes addresses and networks only: it refuses a host name or a pattern (`*`, `?`), and, as it refuses none, a
  network wider than a /8 (IPv4) or /16 (IPv6) (`0.0.0.0/0`, `::/0`). That catches mistakes, not a wide list: keep
  it to the one host's address.
- The role is fixed by `command=`; the client can't pick it.

`authorized_keys` is root-owned on the gateway. No role, admin included, can change it through the gateway: add,
replace or remove a key from the gateway's host (or your configuration management), never over the gateway's SSH.

## What a stolen admin key gives

It can set or remove any credential, and make any call: `writes:` doesn't limit the admin role. It can't point a device at
another host: device URLs come from `labgate.yaml` only, and `setkey`/`delkey` refuse any `*_URL` name. It can set a
device's TLS override (`<NAME>_TLS_INSECURE=1`), which stops verifying that device's certificate (never UniFi
Access's pin, which only `labgate.yaml` changes), so a stolen admin key plus a man in the middle on the network can
still take that device's credential: treat a stolen admin key as stolen credentials too. A `setkey` of the override
posts ⛔ rather than 🔑. With the Slack notifier it can't do either quietly: admin calls post before they act (the first of each 5-minute window, then a count), and
every `setkey`/`delkey` refuses to run when its "starting" post fails. With `notify: none` nobody is told ([slack.md](slack.md#notify-none)). It can't change the webhook or
`authorized_keys`. It can't be used from outside `from=`.

## Rotation

Rotate on a schedule you'll keep (for example yearly), and at once if the key or its machine may be compromised.

1. Make the new key (above).
2. Add its line to `authorized_keys` beside the old one.
3. Test it through its alias, so only the new key is offered: `ssh -t gw-admin check` with the alias's
   `IdentityFile` pointing at the new key and `IdentitiesOnly yes`. The check posts an admin event; confirm it in Slack, and the
   journal line shows the new source.
4. Remove the old line. Confirm the old key is refused.
5. Remove the old key from the client and the alias.

If the key was stolen, don't wait to test: remove its line first, then rotate the device credentials it could have
set or read about. Look for 🔑 and 👤 posts you didn't make, and check the journal for `role=admin` lines.

## Agent keys

The same rules, with less at stake: one key per agent host, `from=` that host's address, no `pty`. Rotate the same
way. To cut an agent off, remove its line; its next call is refused by sshd.
