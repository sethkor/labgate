# Admin keys

The admin role can set and remove the gateway's credentials. Its key is the most valuable thing outside the gateway.

## One dedicated key per gateway

- **Make a new key for each gateway's admin role.** Never your everyday `~/.ssh/id_ed25519` or `id_rsa`: that key
  already opens your servers and Git hosting, so one leak would open the gateway's admin role too, and a key shared
  across gateways opens all of them at once.
- **Never give the agent the admin key**, and never put it on the agent's host.
- **Keep it where it can't easily be copied.** Each of these is a good choice:

| Where the key is | Good | Not so good |
|---|---|---|
| In a file, with a passphrase | P-384, which NIST, the US standards body, [allows for longer than Ed25519](#nists-dates) | Someone who copies the file and learns the passphrase has the key |
| On a security key (FIDO2, such as a YubiKey) | It can't be copied, and you touch the key each time you use it. That can matter more than the kind of key | Most make only Ed25519 or P-256 keys, which NIST [disallows after 2027](#nists-dates) |
| [In a password manager](#keep-it-in-a-password-manager) | No key file on your disk, and it can ask you before the key is used | Whoever can open the vault can copy it |

```sh
# in a file: give it a passphrase when it asks
ssh-keygen -t ecdsa -b 384 -C "admin@laptop for gw.home.arpa" -f ~/.ssh/labgate_gw_admin
# or on a security key (your computer and the gateway both need OpenSSH 8.2 or later)
ssh-keygen -t ed25519-sk -C "admin@laptop for gw.home.arpa" -f ~/.ssh/labgate_gw_admin
```

On the client, give it a host alias so it's never offered elsewhere (`HostName` is the gateway's DNS name; an IP address
works too):

```
Host labgate-admin
  HostName gw.home.arpa
  User labgate
  IdentityFile ~/.ssh/labgate_gw_admin
  IdentitiesOnly yes
  RequestTTY yes
```

`ssh labgate-admin setkey HOME_ASSISTANT_TOKEN` then prompts for the value with echo off. The key's name starts with the
device's name in `labgate.yaml`, in capitals, with `_` for `-`: this one is for the device named `home-assistant`. `setkey`
also takes a name no device uses, and then nothing reads it. [Each device's guide](devices.md) gives its key names.

The agent gets its own key and alias the same way, with role `agent` and no `pty`. Set `IdentitiesOnly yes` on both
aliases so the SSH agent never offers the wrong key.

### NIST's dates

[NIST's page on moving to post-quantum cryptography](https://csrc.nist.gov/projects/crypto-transitions), gives these dates. The
page was new on 23 December 2026 and last updated on 30 December. The words in quotes are its own, checked against it on 31
December; if it has changed since, go by the page:

- **Ed25519 and P-256:** "elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is
  deprecated" now, and after 31 December 2027 "those elliptic curves are disallowed".
- **RSA and P-384:** after 31 December 2028, "other quantum-vulnerable public-key algorithms, such as RSA and
  elliptic-curve cryptography on P-384 and larger curves, are deprecated". NIST plans to disallow them after 2032.

So the dates go by the kind of key, not by its strength in bits. Older NIST papers (SP 800-57 and the 2024 draft of IR
8547) went by strength, with RSA of 3072 bits and Ed25519 alike and later dates for both. This page is newer than those and replaces their dates here.

## Keep it in a password manager

Some password managers can hold SSH keys and use them for you: they sign when `ssh` asks, and never hand the key over.
These steps use 1Password as the example (its pages as of 31 December 2026). Others work in a similar way.

**What you gain:** there's no private key file on your disk to steal, and the password manager can ask you before a key
is used.

**What you don't:**

- **One approval can cover many uses.** In 1Password it normally lasts 8 hours, for the app that asked (your terminal, say)
  and everything run from it. To be asked each time, choose **Every time** in its settings, and don't tick **Approve for
  all applications** ([the choices](https://developer.1password.com/docs/ssh/agent/security)).
- **The key can be copied out.** Whoever can open the vault [can export it](https://developer.1password.com/docs/ssh/manage-keys). A
  key made on a security key can't be.

**Set it up:**

1. **Make a new key in it for each gateway,** and name each one after its gateway ([one key per
   gateway](#one-dedicated-key-per-gateway)). Then a key that leaks, or that you take out, affects that gateway only.
   Choose P-384 if it's offered. 1Password makes [only Ed25519 and RSA
   keys](https://developer.1password.com/docs/ssh/manage-keys): choose **RSA, 4096 bits**, which NIST [allows for longer
   than Ed25519](#nists-dates).
2. **Keep the keys in a vault that only you can open.** No service account, script or other automation should be able to
   read it, and above all not your AI agent: whoever can read the vault has the admin keys.
3. **Turn on its SSH agent,** the part that signs for `ssh` ([1Password's steps](https://developer.1password.com/docs/ssh/agent)).
   1Password's uses only the keys in your built-in vault (Personal, Private or Employee) unless you name others in
   `~/.config/1Password/ssh/agent.toml`. That file replaces the default, so list every vault you want it to use
   ([its format](https://developer.1password.com/docs/ssh/agent/config)):

   ```toml
   [[ssh-keys]]
   vault = "Private"

   [[ssh-keys]]
   vault = "Gateways"
   ```

   Also turn on **Display key names when authorizing connections** in its Developer settings. Each request then names the
   key, so you can see which gateway it's for, even while 1Password is locked.
4. **Add the public key to the gateway:** paste it when the guided installer asks for your admin key, or add
   [its line](#the-key-line) yourself. Moving from an everyday key such as `id_rsa`? Follow [Rotation](#rotation).
5. **Download the public key** from the password manager to `~/.ssh/labgate_gw_admin.pub`, and put this in
   `~/.ssh/config`, with your gateway's DNS name or IP address after `HostName`. On Linux, the `IdentityAgent` line is
   `IdentityAgent ~/.1password/agent.sock`. On Windows, leave that line out.

   For each further gateway, add another block with its own name, `HostName` and `.pub` file. `IdentityFile` is the
   **public** key here: with `IdentitiesOnly yes`, `ssh` offers that one key, not every key in the vault.

```
Host labgate-admin
  HostName gw.home.arpa
  User labgate
  IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
  IdentityFile ~/.ssh/labgate_gw_admin.pub
  IdentitiesOnly yes
  RequestTTY yes
```

## The key line

```
restrict,pty,from="192.0.2.30",command="/usr/local/bin/labgate-ssh admin" ecdsa-sha2-nistp384 AAAA… admin@laptop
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

## Which kinds of key work

This goes for the agent's key and the admin key alike. The type is the first word in the `.pub` file.

| Type | How to make it | Taken? |
|---|---|---|
| `ecdsa-sha2-nistp384` | `ssh-keygen -t ecdsa -b 384` | Yes, and it works with every OpenSSH labgate runs on |
| `ssh-rsa` | `ssh-keygen -t rsa -b 4096` | Yes, from 3072 bits. For a program that can't use an ECDSA key |
| `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp521` | | Yes |
| `ssh-mldsa44-ed25519` | `ssh-keygen -t mldsa44-ed25519` | Yes, if **both** the gateway and the computer with the key have OpenSSH 10.6 or later |
| `ssh-mldsa87-p384` | `ssh-keygen -t mldsa87-p384` | Yes, if both have OpenSSH 10.7 or later |
| `sk-…`, on a security key | `ssh-keygen -t ed25519-sk` | Yes, but `sk-ecdsa-sha2-nistp384@openssh.com` only if both have OpenSSH 10.7 or later |
| `ssh-rsa` under 3072 bits, `ssh-dss` (DSA) | | No, unless it's already in use |

The two `mldsa` types are OpenSSH's post-quantum hybrids. To see whether a computer has them, run `ssh -Q key` there
(`ssh -V` gives its version). Debian 13 came with OpenSSH 10.0, which doesn't. `install.sh` installs such a key anyway
and warns you, but it can't log in until the gateway's OpenSSH knows it, so keep a key of another type beside it.

**A short RSA key you already use keeps working after an upgrade.** `install.sh` warns about it when you give it your
keys file, and doesn't remove it. To replace it, follow [Rotation](#rotation). When you build a new gateway with that
key, `install.sh` and `create-lxc.sh` refuse it, unless you add `--allow-old-keys`. The guided installer, and a new
gateway in Docker, always refuse it: make a new key for them. (Docker's `LABGATE_TRY=1`, only for trying labgate out,
just warns.) A DSA key can't log in with OpenSSH's defaults anyway: take its line out.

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
3. Test it through its alias, so only the new key is offered: `ssh -t labgate-admin check` with the alias's
   `IdentityFile` pointing at the new key and `IdentitiesOnly yes`. The check posts an admin event; confirm it in Slack, and the
   journal line shows the new source.
4. Remove the old line. Confirm the old key is refused.
5. Remove the old key from the client and the alias.

If the key was stolen, don't wait to test: remove its line first, then rotate the device credentials it could have
set or read about. Look for 🔑 and 👤 posts you didn't make, and check the journal for `role=admin` lines.

## Keys from a secret source

You can keep some or all of the gateway's keys somewhere else, such as a password manager (1Password, Bitwarden), a
secrets service (HashiCorp Vault, AWS Secrets Manager) or plain files on the machine that builds or deploys the
gateway, rather than typing each one with `setkey`. Whatever deploys the gateway (an image pipeline's launch hook, a
configuration tool, your own script) reads the keys from there and hands them over; the gateway itself never needs
access to the password manager.

The hand-over is a directory of files, one file per key, named after the key, the whole file being the value (a
newline at the end is fine). The deploy writes it on the gateway, owned by root with mode 600 (the directory 700;
the import refuses files or a directory anyone else could have written), then runs the import as root:

```sh
# on the gateway, as root (a launch hook, say); the keys came from your source
install -d -m 700 /run/labgate-keys
trap 'rm -rf /run/labgate-keys' EXIT   # the import removes the files only when it succeeds
# HASS_TOKEN: the token of the labgate.yaml target named hass (a target named home-assistant would be
# HOME_ASSISTANT_TOKEN: <NAME>_TOKEN, unless the target's keys: names another)
(umask 077; printf '%s' "$ha_token" > /run/labgate-keys/HASS_TOKEN)   # mode 600
# HOME is the gateway user's (install.sh's is labgate), so labgate.yaml's ~/ paths are its own
HOME=~labgate labgate-api --import-keys /run/labgate-keys
```

What `--import-keys` does:

- **All or nothing.** Every file must be a key `setkey` would take on this gateway (the same name rules, at most 64
  characters, and the `setkey-keys` file where there is one) and not one the `secret-refs` file reads; its value one
  line of text, not starting or ending with a quote (the secrets file's reader takes a pair of quotes around a
  value off).
  Anything else refuses the whole import, and nothing changes.
- **Only what changed.** A key whose value is already the same is left alone. A key that wasn't delivered stays as it
  is: a missing file never removes a key.
- **Checked before it counts.** The new values go into a copy of the secrets file first, and each device whose key
  changed is tested with the copy, as `check` tests it (every enabled device when `HL_TARGETS` changed). Only if
  every one of them answers is the copy moved into place (under `setkey`'s lock, in one step, so a call never sees
  half of it). If one fails, the secrets file is left as it was and the import exits 1; a key no enabled device of
  `labgate.yaml`'s uses (a plugin's, or a device `HL_TARGETS` leaves out) is set without a test, and the import says
  so.
- **Posted, names only.** One 🔑 post naming the keys that changed (nothing when none did), or a ⛔ post when it was
  refused or a test failed. A delivered TLS override (`<NAME>_TLS_INSECURE`) or `HL_TARGETS` posts ⛔ too, as
  `setkey` of an override does. Each of those, and an import where nothing changed, is also one `notice:` line in
  the journal, whether or not Slack took the post (nothing delivered writes none). Never a value.
- **Then tidied up.** On success the delivered files are removed, and their names are written to the `source-keys`
  file beside `labgate.yaml` (root's), replacing the last import's list. The list is at most 4096 characters (about
  60 keys at the longest names): a delivery over that is refused, and a longer file, written some other way, makes
  `setkey` and `delkey` refuse every key until root fixes it. An empty or missing directory changes
  nothing, that list included: to stop delivering every key, remove the `source-keys` file as root.

Exit codes: 0 imported (or nothing changed, or nothing delivered), 1 a device test failed, 2 usage, 3 refused; on 1,
2 and 3 the secrets file is unchanged. A deploy should treat anything but 0 as a failed deploy.

**`setkey` and `delkey` refuse a delivered key.** For a name in the `source-keys` file they say the key comes from a
secret source: change it there, then have the deploy deliver it again. Keys the source doesn't deliver work with
`setkey` as before, so you can move keys over one at a time, or keep some (a device's `<NAME>_TLS_INSECURE`
override, say) as admin-key settings. The guided installer's key step refuses them too.

**Rotating a key** is a change in the source followed by a new delivery: redeploy or refresh the gateway, or rerun
the step that runs the import. Do it the safe way round: make the new key on the device, put it in the source,
deliver it, check the gateway (`ssh -t labgate-admin check`; `labgate-admin` is the alias above, and its `HostName` can
be the gateway's DNS name or its IP address), and only then revoke the old key.

**When the source is down,** the deploy can't read the keys, so it should stop before it changes anything: the
running gateway keeps the keys it has, with no expiry, until a delivery succeeds. A device that can't be reached at
import time stops the import the same way (exit 1, old keys kept); try again once it's back.

This differs from `labgate.yaml`'s `secret_sources` ([design.md](design.md#secret-sources)), where the gateway reads
the manager itself at boot with a token it holds. Here the deploy holds the access and the gateway holds only the
keys. A key comes from one place: the import refuses a name the `secret-refs` file has.

## Agent keys

The same rules, with less at stake: one key per agent host, `from=` that host's address, no `pty`. Rotate the same
way. To cut an agent off, remove its line; its next call is refused by sshd.

[`labgate-node`](proxmox-node.md), which shows logs from a Proxmox node, needs a key too, on the node instead of the
gateway. Make a new one for it: its line goes in root's own `authorized_keys` there.
