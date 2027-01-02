# Upgrading, with examples

How to run an upgrade is in the [README](../README.md#upgrading-and-checking-a-release). This page is about your own
`labgate.yaml`.

In releases after 0.8.0, each time `install.sh` replaces another version and keeps your `labgate.yaml`, it goes through
what changed in every version since yours, so you can skip versions. For each one it does one of two things:

- **It comments out** lines that would start to matter, so your agent may do what it could do before, and keeps your old
  file as `/etc/labgate/labgate.yaml.before-<new version>` (0.7.0 and 0.8.0 call it `labgate.yaml.before-0.7.0`).
- **It tells you** about a change, and which of your targets it affects. It changes nothing.

It never adds a permission to your file. Installing the same version again changes nothing. A file you give with
`--config` is never changed: you only get the warnings.

**New features work straight after an upgrade**, with nothing to set, unless their notes below say otherwise. Your agent
can only use them within what your file already allows: a target without a `writes:` line stays read-only. With
`writes: open`, it can use new kinds of writes too, and `install.sh` names those targets. The notes say what's new and
how to turn it off.

## From 0.16.0 to a later release

**The AWS plugin has more settings, all off until you add them.** An AWS gateway works as before with the `labgate.yaml` you
have, and your agent can't read anything new. Run `install-aws.sh` again to get them:

- reads of your service quotas, and of the CodeBuild projects and logs you name;
- two new commands: `state`, for the Terraform states you list, and `trail-find`, which searches a CloudTrail trail's files;
- a sign-in program of your own, in place of the certificate;
- one set of files for several gateways.

[What each one opens](aws.md#more-settings). **Before you go back** to 0.16.0 or older, take these lines out of
`labgate.yaml`, and the actions you added for them out of `aws-reads.json` on the gateway, if you use one. An older plugin
takes neither, and refuses every call.

## From 0.15.2 to 0.16.0

**If you check release tags yourself,** put labgate's new release key in a file of its own once you've checked this
release's tag: later releases are signed with it, not with the key that signs this one
([how](verify-release.md#the-release-key-changes-after-0160)). If you don't know what that means, there's nothing to do.

**Nobody's key stops working.** `install.sh` now refuses a *new* DSA key, and a new RSA key under 3072 bits. One that's
already installed for the same role stays, with a warning when you give `install.sh` your keys file again, so you can
replace it when it suits you ([which kinds of key work](admin-keys.md#which-kinds-of-key-work), [how to replace one](admin-keys.md#rotation)).

- **If you build a new gateway with your old keys file** (with `create-lxc.sh`, cloud-init or your own image, say) and it
  has such a key, it's refused, because the new machine can't tell that you already use it. Add `--allow-old-keys` to
  `install.sh` or `create-lxc.sh`, or replace the key first.
- **In Docker,** nothing to do for a key you already use: the first start after the upgrade takes the keys in your keys file, and
  only warns about a weak one. A new gateway, or a key you add later, needs a stronger one.
  "Later" includes going back to 0.15.2 for a while: a DSA or short RSA key you add there is refused when you upgrade
  again, and the gateway doesn't start until you take it out of the keys file or replace it.
- **The guided installer** only makes new gateways, so it needs a new key too.

**`check` says which SSH keys to replace.** It names each Ed25519 and P-256 key by its line and role, and warns about a
DSA key or a short RSA key. They keep working, except the ones OpenSSH itself no longer accepts: a DSA key, or an RSA
key under 1024 bits. If a script reads `check`'s output, expect new lines starting `ssh keys` at the end
([more](post-quantum.md#ssh-keys)).

**A new gateway in Docker makes a P-384 SSH host key,** not an Ed25519 one. Yours keeps the key it has, so `ssh` doesn't
warn you about a changed key. **Going back** to 0.15.2 or older with a gateway you first started on this version makes a
second, Ed25519 host key, so `ssh` warns that the key has changed: compare it with the one in `docker logs labgate`.

**A new Proxmox container offers only a P-384 SSH host key too,** whether the guided installer or `create-lxc.sh` made it.
Containers you already have keep theirs, and so does any Debian or Ubuntu machine you install labgate onto directly.

**The guided installer** takes OpenSSH's post-quantum keys, and makes a P-384 key when you ask it to make one.

**The AWS gateway: a new CA has P-384 keys.** The CA you have keeps working and nothing about it changes. `labgate-aws-ca.sh
init` now makes a P-384 one, which needs a gateway that's on 0.16.0 and has had its `install-aws.sh` run again. When you're
ready to replace yours, follow [Replace an older CA](aws.md#replace-an-older-ca): the gateway keeps its AWS access throughout.

**`check` shows each device's TLS version,** at the end of its `cert` line, and its key exchange where the gateway's Python
can tell. If a script reads those lines, expect the extra text. A new setting, `min_tls: 1.3`, refuses anything older for one
device. It's off unless you add it ([how](post-quantum.md#check-your-devices)). **Before you go back** to 0.15.2 or older,
take that line out of `labgate.yaml`: an older labgate doesn't know it, and refuses every call.

**The Claude Code plugin can help set up a new gateway.** Its new skill, `labgate-setup`, guides you through an install.
You still run the installer and type the device keys yourself. A gateway you already have isn't affected.
[What's left to you](threat-model.md#an-agent-that-helps-you-set-labgate-up).

## From 0.15.0 to 0.15.1

**Live video from UniFi Protect opens in a window.** Ask your agent *"Show me the front door live"*. The new tool,
`<gw>_unifi-protect_watch`, is in `labgate-mcp`, so update the Claude Code plugin or the Claude Desktop extension to get
it. The gateway needs no upgrade for it, and your `labgate.yaml` no change. It needs `ffplay` on your computer
([how it works](../mcp/README.md#live-video)).

- Where the target's `writes:` allows it, the tool sets up a stream on a camera that has none, and removes it when the
  window closes, if `writes:` allows that too. The agent could already do both with the same `writes:`.
- It saves the console's stream certificate on your computer the first time, without asking.
- To turn it off, block that tool in your client. With `--read-only`, it only plays streams that are set up already.

**Claude Desktop gets the plugin's advice on your devices.** A second new tool, `<gw>_guide`, gives an agent the text
of the plugin's skill, which the extension had no way to use. It reads a file that comes with the plugin and the
extension, sends nothing to the gateway and lets the agent do nothing new. To turn it off, block it in your client.

## From 0.14.1 to 0.15.0

Run the new release's `install.sh` soon: this release hardens the gateway. Your agent can do nothing it couldn't before.
(There was no 0.14.2.) For most people there's nothing to change.

**Check these first.** Each stops something that worked by luck, or not at all:

- **A device that redirects.** labgate no longer follows a redirect, since it checked the call for the address you gave,
  not the next one. If a target's `url:` sends you on to another name or port, its calls now fail with `Redirected`, and
  the error says where to. Put that address in `url:`.
- **A quote at one end only of a value in `secrets.env`** is now part of the value. It used to be dropped. If you have
  one there by mistake, take it out. A matching pair of quotes is still taken off.
- **A port that can't exist** (0, or over 65535) in a `url:`, or in the GitHub plugin's `api_url:`, now stops every call,
  and the error names the line.
- **The plugins for GitHub and AWS:** after `install.sh`, run
  [`packaging/gh/install-gh.sh`](github.md) or [`packaging/aws/install-aws.sh`](aws.md) again on a gateway that has one.
  Without it, the GitHub plugin's downloads of logs and artifacts fail with `Redirected`.
- **`--no-auto-updates`:** if you installed with it, [give it again](design.md#installshs-options), as at every upgrade.

**Which calls are refused, or count as writes**

- **Fewer calls count as reads.** A path with a `;`, a `\`, a `.` or `..` segment or a `//` in it is now always a write, so
  a read-only target refuses it. No device labgate knows needs one. What's in the query string, after the `?`, is judged
  as before.
- **A `#` in a path is refused**, in the query string too, because what follows it never reached the device. In a value,
  write `%23`.
- **A path over 1,000 characters is refused**, not counting its query string. So is a body on stdin over 16 MiB.
- **A `GET` or `HEAD` that only reads takes no body**, not even an empty `{}`: leave it out. The admin key may still send
  one.
- **More words after the body are refused.** They used to be dropped without a word.
- **Home Assistant's answers that never end aren't reads any more:** its event stream, a camera's live stream and a log
  that is followed. For events, use [listen](design.md#listen-a-devices-events-for-a-while). A camera's still picture is
  still a read.
- **The AWS plugin's `s3 ls` refuses `--query` and `--output json`**, which it used to ignore. Use
  `s3api list-buckets` or `s3api list-objects-v2`.
- **The AWS plugin refuses a value that starts with `-`** for `--query`, `--region`, `--output` and `--max-items`. A new
  certificate that isn't marked for client use is refused at its install.
- **The GitHub plugin finds more** addresses and MACs in text for a public repository, and refuses it.

**What happens after a call is sent**

- **Several Proxmox VE nodes: a change is never sent twice.** If a node was slow to answer, the call used to go to the next
  node too. Now only reads do that.
- **A clearer error when a change got no answer:** the call fails with `WriteUnsure`, which says that the change may have
  been made, so check before you repeat it. In the journal it's `status=error:WriteUnsure`, where it was
  `error:URLError` or `error:TimeoutError`.
- **`--jq` on an answer that isn't JSON** prints the answer as it came and exits 5. It used to exit 0, as if the filter had
  run. An answer that is one JSON string is now filtered like any other JSON, so `--jq .` prints it in quotes.
- **Time limits:** a download stops after an hour, and a Home Assistant `ws` call after a minute (a template gets up to 30
  seconds more).

**On the gateway**

- **An upgrade keeps `--shared-host`.** Leaving the option out used to lock everyone but the gateway's user out of SSH on
  that machine. Now `install.sh` sees that you used it, keeps it and says so. To give the machine over to the gateway,
  use the new `--dedicated-host`. Going back to 0.14.1 or older, give `--shared-host` again.
- **The journal shows the whole path of a call.** `path=` can now be about 2,000 characters long, where it was cut at 200.
- **`install.sh` restarts sshd and journald at every full run.** Open SSH sessions stay up. It also stops at the first
  file it can't write, and puts the old sshd settings back if sshd refuses the new ones.
- **A `setkey-keys` file over 4,096 characters** makes `setkey` refuse every name. It used to read only the start of it.
- **The Slack and actions timers run with less access** to the machine: no hardware, no kernel settings. Only a plugin's
  action that uses hardware or Bluetooth needs a change: [the line to add](extending.md).

**In your agent's MCP server** (the Claude Code plugin or the Claude Desktop extension; update it too)

- **Times come back in your own time zone.** Devices mostly give them in UTC. The server now tells your agent to convert
  them, and to say that they're in UTC if it can't find your zone.
- **A request is no longer left without an answer**, and one gateway's faulty help no longer hides another gateway's
  tools.

**If you wrote a plugin:** its `allowed` is now also asked before a body on stdin is read, with `writes.UNKNOWN_BODY`; a
verb that answers in plain text returns `http.PlainText`, or `--jq` reads the text as a JSON string; and the MCP server
refuses help with a wrong type in it, saying which. [How to write one](extending.md) has all three.

**Going back to 0.14.1:** nothing to take out. Run its `install.sh`, and a plugin's own installer, as you would for an
upgrade.

## From 0.14.0 to 0.14.1

There's nothing to change in `labgate.yaml`, and the gateway works as before. Only the Claude Code plugin's advice, its
icon and the guides are different, so update the plugin if you use it; the gateway can wait for a later release.

- **Safer live video from UniFi Protect:** the plugin tells your agent to check that a stream's address looks right before
  using it in a command, and to warn you that other users of a shared computer can read it while `ffplay` plays.

**Going back to 0.14.0:** nothing to take out.

## From 0.13.0 to 0.14.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml`, and your agent can do nothing it couldn't
before. If you use the Claude Code plugin and never gave it your gateway's name, read the first point.

- **The usual SSH alias is now `labgate`, not `gw`** (and `labgate-admin`, not `gw-admin`): the installer prints it, and
  it's the plugin's default. Nothing on the gateway changes, and a `Host gw` entry you already have keeps working.
  Only if you installed the plugin without giving a gateway name, so it used `gw`, do you need to act: after you
  update the plugin, run `/plugin configure labgate@labgate` in Claude Code and enter `gw`. Or change the entry's first
  line in `~/.ssh/config` to `Host labgate gw`: both names then work, so your scripts and other settings can stay as
  they are. For the admin entry that's `Host labgate-admin gw-admin`.
- **`--jq` can't pass jq an option any more:** text that starts with `-`, such as `-n` or `-f`, is always read as a
  filter. A filter that starts with a minus sign, such as `-1` or `-(.x)`, works as before.
- **Two more words are refused in a `--jq` filter:** `get_jq_origin` and `get_prog_origin`.
- **New: an [extension for Claude Desktop](../mcp/README.md#claude-desktop)**, on the release page. The gateway doesn't
  change for it. If you added the server to `claude_desktop_config.json` by hand, take that out when you install the
  extension, or its tools are there twice.
- **New: [live video from UniFi Protect](devices.md#9-live-video).** The gateway doesn't change for it: the plugin now
  tells your agent how. Reading the address of a stream that exists is a read; setting one up needs a `writes:` line that
  allows it. The address works like a password until the stream is removed.

**Going back to 0.13.0:** nothing to take out. The older plugin's default is `gw` again, which is fine if your `Host`
line has that name. If it has only `labgate`, run `/plugin configure labgate@labgate` and enter `labgate`.

## From 0.12.0 or 0.12.1 to 0.13.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml`, and your agent can do nothing it couldn't
before.

- **New, if you want it: [Frigate](devices.md#frigate).** Add it with `labgate-api init --add`. It's read-only until you
  give it a `writes:` line. It has been tested on Frigate 0.18.4, not used daily yet.

**Going back to 0.12.1:** take any `type: frigate` target, or one named `frigate`, out of `labgate.yaml` first. An older
version refuses every call while it's there.

## From 0.11.0 or 0.11.1 to 0.12.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml`, and your agent can do nothing it couldn't
before.

- **New: change settings or add a device by answering questions.** Run `labgate-api init` as root on the gateway, or
  `labgate-api init --add` to add devices only. It shows what would change, and writes only if you answer `yes`
  ([how](../README.md#change-settings-or-add-a-device)). Before, `init` stopped if there was a `labgate.yaml` already.
- **A few more `--jq` filters are refused:** those that read the environment with a gap after the `$`, such as `$ ENV`.
  Once a comment follows a `$`, the words `ENV`, `__loc__` and `__prog_args` anywhere after it are refused too.
- **With Slack:** a secrets fetch that fails before it can write its copy is now posted, each time it fails. Before, only
  the journal had it.

**Going back to 0.11.1:** nothing to take out. A file that `init` changed still loads there.

## From 0.10.0 to 0.11.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml`.

- **New, and on: your agent can fetch pictures and files.** Ask it *"Show me the driveway camera"*. Until now that
  needed a `downloads:` line. `install.sh` names the targets this changes.
  - It can fetch any file the device's key can read: camera pictures, UniFi Access's door videos, and files from backups
    if the key may read those. These are reads, so they're only in the log. A target with no `writes:` line stays
    read-only.
  - **A UniFi Access token with `view:credential` can now fetch a visitor's QR code, which opens doors.** Take that
    scope off the token if you don't need it.
  - **A Home Assistant administrator's token can now fetch its backups**, which hold its secrets. Use [a user that isn't
    an administrator](devices.md#home-assistant).
  - **`writes: open` on UniFi Network now also allows its backup files**, which hold the console's secrets. So does a rule
    that allows a `/proxy/network/dl/` path. `install.sh` names both.
  - **To turn it off** for a target, add `downloads: none` to it. To allow only some files, give it
    [rules](design.md#downloads-which-files-may-be-returned). A `downloads:` line you already have works as before.
- **New, and on: your agent can [listen to a device's events](design.md#listen-a-devices-events-for-a-while)** as they
  happen, for up to 5 minutes at a time, from Home Assistant, UniFi Protect and UniFi Access. `install.sh` names the
  targets.
  - It can see what changes in Home Assistant, rings and detections in Protect, and Access's notifications. These are
    reads, so they need no `writes:` line and are only in the log.
  - Home Assistant's other events and its triggers count as writes. A target with `writes: open` now allows them, and
    so does one with a `ws:` rule for `subscribe_events` or `subscribe_trigger`; `install.sh` names both. Some can hold
    codes, such as an alarm's ([which, and how to keep them out](threat-model.md#residual-risks)).
  - **To turn it off,** put `max_listeners: 0` under `gateway:`.
- **New, if you want it: ready-made `writes:` rules, by name.** `writes: [lights]` lets your agent control the lights in
  Home Assistant and nothing else ([the names](../README.md#example-let-your-agent-control-the-lights)). Nothing changes
  until you put a name in your file. `allow suggest` now offers one where it covers what your agent did, and says when it
  allows more than that.
- **New settings, if you want them:** `refs_file`, `run_dir` and `units` under `gateway:`, for an install that uses other
  names ([configuration](design.md#configuration)), and `wait_for` on a secret source
  ([secret sources](design.md#secret-sources)). Without them everything is where it was.
- **Your agent can now list Home Assistant's notifications** (`persistent_notification/get`) without a `writes:` line.
  `install.sh` names the targets. Creating or dismissing one is still a write.
  - **A notification can hold a code.** HomeKit Bridge shows its pairing code in one until something pairs with it, and
    whoever has that code can control what the bridge exposes, locks included ([more](threat-model.md#residual-risks)).
  - No setting turns this off alone. Before you upgrade, look through your notifications: finish pairing HomeKit, or
    dismiss any that holds a code.
- **Over MCP, a Home Assistant target with only `ws:` rules now has its write tool,** for the message types those rules
  allow, once the plugin or MCP server on your computer is updated too. A target with only REST rules no longer has a `ws`
  or `listen` write tool, which could do nothing.
- **A plugin's own command** now has a `status=start` line in the log before it runs, beside any the plugin writes.
- **With Slack:** `--actions` tried with a key that may not run it is now posted. Before, only the log had it.
- **`allow suggest` on a machine with no `labgate` user** now reads the log lines of a user called `hl`, the older name, if
  there is one. Before, it asked for `--uid`, which still works.
- **If a script reads errors:** a failed `--jq`'s error is now cut at `--max` (20,000 characters unless you set it, and never
  under 1,000). `--max 0` gives all of it. A secrets file that can't be opened gives one plain line.
- **If you wrote a plugin:** it works as it is, and can now add a command, `--help` lines and more
  ([extending](extending.md#a-command-that-isnt-a-call-to-a-device)).
- **If your plugin has its own secret** (a copy of the TrueNAS example too), add a `SECRET_KEYS` line to it, so
  `labgate.yaml` can't give that secret to another device by mistake
  ([how](extending.md#keep-the-plugins-secret-its-own)). A plugin that already uses that name for something else is left
  out until you rename it.
- A target may now be called `git`.

**Going back to 0.10.0:** first take out every `downloads: none`, and `max_listeners`, `max_listen_seconds`,
`max_listen_events`, `refs_file`, `run_dir`, `units` and `wait_for`, if you used them. An older version refuses every
call when it finds a line it doesn't know. Also replace every ready-made name under `writes:`, such as `lights`, with rules
of your own: 0.10.0 has none, and refuses every call when it finds one. Without a `downloads:` line it returns
no files anyway.

Also first take out any plugin that uses the new calls (`api.command`, `api.usage`,
`api.timer_posts`, `api.secret_key`), which 0.10.0 leaves out, and rename a target called `git`, with which 0.10.0 refuses
every call. A plugin with only a `SECRET_KEYS` line still loads there, but the line does nothing.

## From 0.9.0 to 0.10.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml` unless your agent uploads JSON under a
rule with `files: raw`.

- **A rule with `files: raw` refuses a few more JSON content types** in `--upload-type`: `x-json`, `ndjson` and
  `x-ndjson`, each under both `application/` and `text/`. `install.sh` names the targets with such a rule. If your
  agent sends one of these types, what to do instead is the same as [from 0.8.0](#from-080-to-090).
- **`check`'s line about `writes: open`** now says that file uploads are included, if a script reads it.

**Going back to 0.9.0:** there's nothing to take out of `labgate.yaml` first.

## From 0.8.0 to 0.9.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml` unless you have a rule with `files: raw`.

- **A rule with `files: raw` now refuses JSON and form content types** in `--upload-type`, such as `application/json`,
  because it can't check what's in them. `install.sh` names the targets this affects. Other types still go, and so does
  any type with `writes: open` or your admin key. If your agent needs one of them, use another rule
  ([uploads](design.md#uploads-sending-a-file)): for JSON, one with `body:`; for a form with a file, one with its file
  fields in `files:` and its text fields in `body:`.
- **Home Assistant's `render_template`**, sent with `ws`, now gives the text, where it gave `null`. A template that fails
  is now an error.
- **If you read the log with a script:** when a `writes:` rule allows a write with a query string, the log and the
  Slack post now name its parameters, never their values. Where both had `?…`, the log now has `?purge_…`, for example,
  and Slack `?purge=…`.

**Going back to 0.8.0:** there's nothing to take out of `labgate.yaml` first.

## From 0.7.0 to 0.8.0

Run the new release's `install.sh`. There's nothing to change in `labgate.yaml`.

- **`writes: open` now also allows sending files** to that device, from your agent and from your admin key. Rules allow
  none until you add one with `files:`. If you'd rather your agent didn't send files, replace `open` with rules
  ([uploads](design.md#uploads-sending-a-file)).
  If you skip 0.8.0 for a later release, `install.sh` names the targets this affects:

  ```text
  labgate-install: note: `writes: open` now also allows sending files: proxmox-ve (docs/upgrading.md)
  ```

- **If you wrote a plugin:** `--upload`, `--upload-type`, `--form-file` and `--form-field` are labgate's own options now,
  so a plugin that adds one of those names is left out. On a target that takes its own words, such as an AWS gateway's,
  put a word like that after `--`.

**Going back to 0.7.0:** first take out every rule with `files:`, and `max_upload_mib`, if you used them. An older version
refuses every call when it finds a line it doesn't know.

## From 0.6.0 or older to 0.7.0 or later

**Run the new release's `install.sh`, and that's it.** Your agent may do what it could do before, and your keys and
settings stay. You only need the rest of this page if:

- `install.sh` said it commented something out, and you want that line to work;
- `install.sh` stopped and named a line to change by hand;
- you give `install.sh` a file with `--config`: it's installed as it is, and you get a warning about such lines; or
- you update your gateway some other way than with `install.sh`. (A new [Docker](docker.md) image runs it at its start,
  so there you read `docker logs labgate` instead.)

### What install.sh may comment out

Two kinds of line did nothing in older versions and would start to matter. `install.sh` puts `# 0.7.0:` in front of
them, and keeps your old file beside it. For example, this:

```text
    writes:
      rules:
        - POST /services/light/turn_on
        - POST /webhook/{id}
```

becomes this:

```text
    writes:
      rules:
        - POST /services/light/turn_on
        # 0.7.0: - POST /webhook/{id}
```

### To let your agent call a webhook

A webhook's ID decides what happens, so a rule has to name it. A placeholder such as `{id}` isn't allowed there. Replace
the line that was commented out with one for each webhook:

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes:
      rules:
        - POST /webhook/porch-light
```

### To let your agent change something in UniFi Access

Older versions ignored a `writes:` line here. It works now, and can let your agent unlock doors if the token has an
`edit:` scope. This rule allows one door and nothing else:

```yaml
targets:
  unifi-access:
    url: https://unifi.home.arpa:12445
    cert_sha256: <64 hex digits>
    writes:
      rules:
        - PUT /doors/11111111-2222-3333-4444-555555555555/unlock
```

[What to think about before you allow it](devices.md#6-writes-unlocking-a-door).

### If you don't upgrade with install.sh

A gateway updated another way refuses **every call** if a rule has a placeholder after `webhook`, and the other old lines
start to work. Prepare the file first, with the script `install.sh` uses. It needs Python's YAML package (`python3-yaml`
on Debian and Ubuntu). In the unpacked new release:

```sh
HOME=/var/lib/labgate python3 tools/upgrade-config.py --from 0.6.0 /etc/labgate/labgate.yaml > labgate-new.yaml
```

`--from` is the version you have now. (In 0.7.0 and 0.8.0 the script is `tools/upgrade-to-0.7.py`, without `--from`.)
It prints what it commented out and never changes your own file. Use `labgate-new.yaml` in its place. Run it once,
before the upgrade: later it would also comment out lines you added on purpose.

### New options, if you want them

A rule can now list the options a call may have after a `?`. This one lets the agent delete the test guests 900 to 999,
with `?purge=1` if it likes:

```yaml
targets:
  proxmox-ve:
    url: https://pve-a.home.arpa:8006
    writes:
      rules:
        - method: DELETE
          path: /nodes/{node}/qemu/{vmid}
          match: {vmid: '9[0-9]{2}'}
          query: [purge]
```

If you set `writes: open` only because a call needed such an option, you can now replace it with a rule. To let your
agent fetch files, such as a camera's picture, which is on without a line from 0.11.0, see
[`downloads:`](design.md#downloads-which-files-may-be-returned).

### Going back to 0.6.0

First take out what 0.7.0 added, if you used it: `query:` under `writes:`, every `downloads:` line and
`max_download_mib`. An older version refuses every call when it finds a line it doesn't know.
