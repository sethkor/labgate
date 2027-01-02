# Setting up each device

How to connect UniFi Network, UniFi Protect, UniFi Access, Home Assistant, Proxmox VE, Proxmox Backup Server and
Frigate to a labgate gateway that's already [installed](../README.md#install).

- [Before you start](#before-you-start)
- [Give each key an end date](#give-each-key-an-end-date)
- [UniFi Network](#unifi-network)
- [UniFi Protect](#unifi-protect)
- [UniFi Access](#unifi-access)
- [Home Assistant](#home-assistant)
- [Proxmox VE](#proxmox-ve)
- [Proxmox Backup Server](#proxmox-backup-server)
- [Frigate](#frigate)

All but Frigate are in daily use on the maintainer's own gateway, which labgate grew out of: see [In daily
use](../README.md#in-daily-use). labgate's automated tests use stubs (small stand-ins for the devices), not real ones:
see [Tested with](../README.md#tested-with). The steps on the devices were checked against the documentation
linked in each section in December 2026. Menu names may move between versions, so follow the vendor's page if a label
differs.

## Before you start

**The steps are the same for every device:**

1. Make a key on the device for labgate alone, with as little power as the device allows. A *key* or *token* is a
   long password for programs. A key of its own can be revoked without touching anything else.
2. Add the device on the gateway, as root: run `labgate-api init --add`, which asks for its name, type and URL. If
   it's in the file already, as the example's `unifi-network` is, run `labgate-api init` instead and give it the right
   URL. Or edit `/etc/labgate/labgate.yaml` yourself. Each entry under `targets:` there is a *target*: one device the agent may
   call. The file is read at every call, so there's nothing to restart.
3. Save the key on the gateway with `setkey`, from your [admin key](admin-keys.md). It asks for the value without
   showing it.
4. Run `check`, then make a first read.

**Two lists that some gateways have.** The standard install has neither. If yours lists its targets (in
`/etc/labgate/targets`, or `HL_TARGETS` in `secrets.env`), add the new one there too, or it's refused as "isn't enabled
on this gateway". If it has `/etc/labgate/setkey-keys`, add the new key names there before you run `setkey`.

**Names in the examples.** `labgate` is the agent's SSH alias for the gateway and `labgate-admin` is yours, as the
installer prints them. Device names such as `pve-a.home.arpa` are examples: use your own. An IP address works too
(`https://192.0.2.10:8006`), but a device's certificate usually doesn't name its address, so the certificate check
below would fail.

**Key names** come from the target's name: capitals, with `-` as `_`, then an ending for its type. If you name a target
something else, its key names change too ([extending.md](extending.md#another-device-of-a-type-labgate-knows)).

**Certificates (TLS).** A device proves who it is with a *certificate*. labgate checks on every call that the
certificate was signed by an authority the gateway trusts, and that it carries the name in `url:`. If not, the call
fails before the key is sent. Many devices arrive with a certificate that can't pass, so you may need to give yours a
better one: [names and certificates](names-and-certificates.md) explains how. UniFi Access is the exception: its
certificate is *pinned*, meaning labgate accepts one exact certificate that you name. Frigate's can be too.

For an emergency only, `setkey <NAME>_TLS_INSECURE` with the value `1` turns the check off for UniFi Network, UniFi
Protect, Proxmox VE, Proxmox Backup Server or an unpinned Frigate. Traffic is still encrypted, but the gateway can no longer tell your device
from an impostor that wants its key. `check` warns until you remove it with `delkey`.

**Pictures and files.** Just ask your agent: it can fetch any file the device's key can read, with nothing to set. By
hand, add `--binary` to the call. To allow only some files, or none (`downloads: none`), see each device's last step.
The exception is UniFi Network's [backup file](#8-the-consoles-backup-file), which holds the console's secrets: fetching
it counts as a write, so it's refused unless `writes:` allows it.

**Writes and Slack.** A *read* only looks; a *write* changes something. A target with no `writes:` line is read-only
for the agent. `writes:` can list the exact calls to allow, or say `open` to allow any ([how rules
work](design.md#writes-the-write-allowlist)). It doesn't limit your admin key, so test with the agent's. If you've set
up [Slack](slack.md#what-posts):

- The first write in each 5-minute window is posted before it's sent. The rest are listed in a summary when the
  window ends.
- A write that `writes:` doesn't allow is refused, never sent, and the refusal is posted to the alerts channel.
- `setkey` and `delkey` are posted too.
- The agent's reads are never posted. They're in the gateway's journal (its system log).

With `notify: none`, the default, nothing is posted.

**Text you didn't write.** Answers can hold names and messages that other people chose, and an AI agent may mistake
them for instructions. This is *prompt injection*. labgate doesn't filter it out; it limits what a misled agent can do
([threat model](threat-model.md#prompt-injection)). Each section says where such text turns up.

## Give each key an end date

A key made for a short project keeps working until someone remembers to delete it. Where the device allows it, give the
key an end date when you make it: the end of the project, or a year ahead for a gateway you mean to keep.

| Device | Can the key end by itself? |
|---|---|
| Proxmox VE | Yes, any date: [how](#end-date) |
| Proxmox Backup Server | Yes, any date: [how](#end-date-1) |
| UniFi Access | Yes: its form asks for a validity period |
| Home Assistant | Only after 10 years: its page for making tokens offers no choice |
| UniFi Network, UniFi Protect | Ubiquiti's API pages ([Network](https://developer.ui.com/network/), [Protect](https://developer.ui.com/protect/)) mention no end date |
| Frigate | No: it's a user with a password |

For the last three rows, delete the key (on Frigate, the user) on the device when the project ends, and put that date in your calendar now.

**On the day,** the device refuses the key. The agent's calls to it fail with HTTP 401 (not authorised), and `check`
shows which device: `proxmox-ve HTTP 401`, for example. Nothing warns you beforehand, so set a calendar reminder for a
week earlier. Then:

- On Proxmox VE and Proxmox Backup Server, move the date. (A new token there would need its role given again.)
- On the others, make a new key and save it with `setkey`, which replaces the old one.

## UniFi Network

### 1. Make an API key

1. Sign in to the console that runs UniFi Network, such as a Dream Machine or Cloud Gateway, at its local address.
2. Open **Integrations**. Where it is depends on the version: if it isn't in Network, look in the console's own
   settings, under **Control Plane**.
3. Select **Create New API Key** and give it a name, such as `labgate`.
4. Copy the key now: it's shown only once.

From Ubiquiti's [Network API reference](https://developer.ui.com/network/) ("Obtaining an API Key", read for version
11.1.65). That page names Integrations but not where it is: **Control Plane** is from users' reports.

- **Make the key on the console**, not at `unifi.ui.com`. That site makes keys for Ubiquiti's cloud service, and labgate
  calls your console directly.
- **Make one for labgate alone**, so you can delete it without breaking anything else.
- **A personal key belongs to the UniFi account that made it**, and stops working if that account is deleted.

**Don't count on this key being limited to reads.** Ubiquiti's reference describes no read-only key and no way to choose
what a key may do, and the API can change your network. Treat it as a key that can write: labgate's `writes:` is what
keeps the agent read-only. The reference also doesn't say which administrators can make a key, or whether a key can do
less when its maker can. Users describe [a way to get a read-only
key](https://community.ui.com/questions/Workaround-getting-a-read-only-UniFi-Network-API-key-tested-writes-return-403/edaeb299-ed87-4f7c-afa7-f68b714c0a47)
on Ubiquiti's forum. We haven't tried it, and an update could change how it works.

### 2. Add the target

```yaml
targets:
  unifi-network:
    url: https://unifi.home.arpa
```

`url` is your console's address. UniFi can split a network into *sites*, and most homes have one, called `default`. For
another, add a `site:` line with the `internalReference` that the first read below shows. labgate uses it for backups.

### 3. Save the key and check it

```sh
ssh -t labgate-admin setkey UNIFI_NETWORK_API_KEY
ssh labgate check
```

`check` should print `unifi-network ok`.

### 4. First reads

```sh
ssh labgate "unifi-network GET /proxy/network/integration/v1/sites --jq '.data[]|{id,name,internalReference}'"
ssh labgate "unifi-network GET /proxy/network/integration/v1/sites/<id>/devices --jq '.data[]|{name,state}'"
ssh labgate "unifi-network GET /proxy/network/integration/v1/sites/<id>/clients?limit=200 --jq '.data[]|{name,ipAddress}'"
ssh labgate unifi-network backups
```

The first lists your sites. Put its `id` in place of `<id>` in the next two: the second lists your UniFi equipment, and
the third what's connected to it. These lists come 25 at a time unless you ask for more with `limit`, and `totalCount` in
the answer says how many there are. The last lists the console's backups, newest first, without opening them.

### 5. Certificate

The console's certificate must verify: signed by an authority the gateway trusts, for the name in `url:`. There is no
pin for UniFi Network. See [names and certificates](names-and-certificates.md).

### 6. Writes

None by default. The quickest start is a ready-made set: `writes: [restart-devices]` lets the agent restart any UniFi
device, the router included, and change nothing else. The README has narrower rules: [restart one access
point](../README.md#example-restart-one-access-point), and [draft a firewall rule that you switch
on](../README.md#example-draft-a-firewall-rule-that-you-switch-on).

This lets the agent take a backup with `ssh labgate unifi-network backup`, and nothing else. It's useful before you
change something:

```yaml
  unifi-network:
    url: https://unifi.home.arpa
    writes:
      rules:
        - method: POST
          path: /proxy/network/api/s/{site}/cmd/backup
          body: [cmd]
          values: {cmd: backup}
```

The backup stays on the console. Each new one replaces the last one you asked for, until UniFi Network is updated. The
automatic ones aren't touched.

Be careful with `open` here: the agent could then change your firewall or Wi-Fi, cut you off from the console, or fetch
its [backup file](#8-the-consoles-backup-file). Allowed and refused writes are posted to Slack [as
above](#before-you-start).

labgate can draft rules from what your agent did ([example](../README.md#example-draft-the-rules-from-what-your-agent-did)).

### 7. Text other people can influence

**Any device that joins your network can choose the name it gives itself**, a visitor's phone on your guest Wi-Fi
included, and that name appears in the list of clients and in the logs. The names of neighbours' Wi-Fi networks, if you
read those, are chosen by strangers too. Treat all of it as data, never as instructions ([threat
model](threat-model.md#prompt-injection)).

### 8. The console's backup file

**A backup file holds the console's secrets**, so labgate counts fetching one as a write. With no `writes:` line it's
refused, and so it is with the rules above. `writes: open` allows it, unless you add `downloads: none`. To allow it on
purpose, see [design](design.md#downloads-which-files-may-be-returned).

## UniFi Protect

### 1. Make an API key

1. Sign in to the console that runs Protect, at its local address, with an administrator account.
2. Open Protect and go to **Integrations** (or open `https://unifi.home.arpa/protect/integrations/`).
3. Enter a name, such as `labgate`, and select **Create New API Key** (some versions say **Create API Key**).
4. Copy the key now: it's shown only once.

From Ubiquiti's [Protect API reference](https://developer.ui.com/protect/) ("Obtaining an API Key"). The direct address
and the need for an administrator are from [Home Assistant's UniFi Protect
page](https://www.home-assistant.io/integrations/unifiprotect/). A personal key stops working if the UniFi account that
made it is deleted.

**Don't count on this key being limited to reads.** Ubiquiti's Protect API reference describes no read-only key, and
the API can change camera settings. Treat it as a key that can write: labgate's `writes:` is what keeps the agent
read-only.

### 2. Add the target

```yaml
targets:
  unifi-protect:
    url: https://unifi.home.arpa
```

If Protect runs on the same console as UniFi Network, both targets have the same `url`. If it runs on a separate
recorder, use that one's name.

### 3. Save the key and check it

```sh
ssh -t labgate-admin setkey UNIFI_PROTECT_API_KEY
ssh labgate check
```

`check` should print `unifi-protect ok`.

### 4. First reads

```sh
ssh labgate unifi-protect GET /proxy/protect/integration/v1/meta/info
ssh labgate "unifi-protect GET /proxy/protect/integration/v1/cameras --jq '.[]|{name,state}'"
ssh labgate "unifi-protect GET /proxy/protect/integration/v1/nvrs --jq '.name'"
```

The first gives Protect's version, the second each camera and whether it's connected, the third the recorder's name.

The agent can also wait for a ring or a detection ([listening](design.md#listen-a-devices-events-for-a-while)):

```sh
ssh labgate "unifi-protect listen '{\"feed\": \"events\", \"seconds\": 60, \"match\": {\"item.type\": \"ring\"}}'"
```

### 5. Certificate

The console's certificate must verify: signed by an authority the gateway trusts, for the name in `url:`. There is no
pin for Protect. See [names and certificates](names-and-certificates.md).

### 6. Writes

None by default. This lets the agent rename a camera and change nothing else about it:

```yaml
  unifi-protect:
    url: https://unifi.home.arpa
    writes:
      rules:
        - method: PATCH
          path: /proxy/protect/integration/v1/cameras/{id}
          body: [name]
```

To let the agent set off one of Protect's alarm rules, name that rule's webhook in full, here `porch-alarm`:

```yaml
  unifi-protect:
    url: https://unifi.home.arpa
    writes:
      rules:
        - POST /proxy/protect/integration/v1/alarm-manager/webhook/porch-alarm
```

A `{name}` never stands in for a webhook's ID, because the ID decides what happens. Slack and the
gateway's log leave the ID out, so they say only that a webhook was called, not which one. So write a webhook's rule by
hand: `allow suggest` can't draft one. `writes: open` allows every webhook, so the agent could set off any alarm rule.

Allowed and refused writes are posted to Slack [as above](#before-you-start).

labgate can draft rules from what your agent did ([example](../README.md#example-draft-the-rules-from-what-your-agent-did)).

### 7. Text other people can influence

The names of cameras and other devices, doorbell messages and users' names are free text, set by anyone who can manage
Protect. Treat them as data, never as instructions ([threat model](threat-model.md#prompt-injection)).

### 8. Pictures from a camera

Ask your agent: *"Show me the driveway camera."* There's nothing to set. By hand it's:

```sh
ssh labgate "unifi-protect GET /proxy/protect/integration/v1/cameras/<id>/snapshot --binary" > camera.jpg
```

**Whoever holds the agent's key can see what your cameras see**, at any time, and a picture isn't posted to Slack. To
allow no pictures, add `downloads: none`. To allow one camera only, put its id in place of `{id}`
(`GET /proxy/protect/integration/v1/cameras` lists them):

```yaml
  unifi-protect:
    url: https://unifi.home.arpa
    downloads:
      rules:
        - method: GET
          path: /proxy/protect/integration/v1/cameras/{id}/snapshot
          query: [highQuality]
```

More: [how `downloads:` works](design.md#downloads-which-files-may-be-returned) and [what to think about
first](threat-model.md#residual-risks).

The snapshot is the only file in Ubiquiti's Protect API reference: it has no call for recordings.

**`downloads:` doesn't limit live video.** `GET /proxy/protect/integration/v1/cameras/<id>/rtsps-stream` answers with
the addresses of a camera's live video, as text, if a stream has been set up. It's a read, so an agent with no `writes:`
can already get them, and anything that can reach the console at such an address can watch. If you don't want that,
don't set up streams for that camera. How to watch one: [live video](#9-live-video).

### 9. Live video

Ask your agent: *"Show me a live stream of the front door."* With the Claude Code plugin, the Claude Desktop extension or
[`labgate-mcp`](../mcp/README.md), a window opens on your computer: they have a tool for it,
[`<gw>_unifi-protect_watch`](../mcp/README.md#live-video). It needs `ffplay`, which comes with FFmpeg. An agent
without that tool can get the address from labgate and open it in a player, or give it to you to open yourself. The
video goes straight from the console to the player, not through labgate, so your computer must be able to reach the
console on port 7441.

The camera needs a stream first. This shows which ones it has:

```sh
ssh labgate "unifi-protect GET /proxy/protect/integration/v1/cameras/<id>/rtsps-stream"
```

If they're all `null`, set one up in Protect, or let the agent do it. That's a write, so it needs `writes:`. This allows
setting up and removing streams on one camera (put its own id in both paths):

```yaml
  unifi-protect:
    url: https://unifi.home.arpa
    writes:
      rules:
        - method: POST
          path: /proxy/protect/integration/v1/cameras/0123456789abcdef01234567/rtsps-stream
          body: [qualities]
        - method: DELETE
          path: /proxy/protect/integration/v1/cameras/0123456789abcdef01234567/rtsps-stream
          query: [qualities]
```

The `DELETE` rule lets the agent remove any stream on that camera, including one that you or Home Assistant set up:
labgate can't tell them apart. Leave that rule out if other things use the camera's streams, and remove the agent's
yourself in Protect.

By hand, setting up a medium-quality stream and removing it again are:

```sh
echo '{"qualities": ["medium"]}' |
  ssh labgate "unifi-protect POST /proxy/protect/integration/v1/cameras/<id>/rtsps-stream @-"
ssh labgate "unifi-protect DELETE /proxy/protect/integration/v1/cameras/<id>/rtsps-stream?qualities=medium"
```

**A stream stays until it's removed**, and its address works like a password: anyone who has it and can reach the console
can watch. Before you remove one, check that nothing else uses it, such as Home Assistant.

To play it with `ffplay`, which comes with FFmpeg, save the certificate of the console's stream port once, then use it.
That port has a certificate the console made itself, for the name `unifi.local`, so `ffplay` may refuse it otherwise:

```sh
mkdir -p ~/.config/labgate
openssl s_client -connect unifi.home.arpa:7441 </dev/null 2>/dev/null |
  openssl x509 > ~/.config/labgate/protect-stream-unifi.home.arpa.pem
ffplay -rtsp_transport tcp -tls_verify 1 -verifyhost unifi.local \
  -ca_file ~/.config/labgate/protect-stream-unifi.home.arpa.pem '<address>'
```

Save it from a network you trust: whatever answers that first time is what `ffplay` accepts from then on. If
that file is empty, your computer couldn't reach that port. Keep `-tls_verify 1`: older versions of FFmpeg
don't check the certificate without it. While `ffplay` runs, other users of that computer can read the address in its
process list, so don't play it this way on a computer you share with people who shouldn't watch. Tried only with
FFmpeg 9.1, and Protect 7.4.119 on a UniFi NVR.

## UniFi Access

labgate calls Access on the UniFi OS console that runs it, whichever model that is. Only a UniFi NVR has been tried.

### 1. Make a view-only API token

A view-only token is the one to start with. If you want the agent to unlock doors or change anything, read
[Writes](#6-writes-unlocking-a-door) first: that takes a token with an `edit:` scope too.

1. Sign in to the console that runs Access and open **Access → Settings → General → Advanced**.
2. Under **API Token**, select **Create New**.
3. Enter a name, such as `labgate`, and how long it's valid. Pick the end of your project, or about a year for a gateway
   you mean to keep ([why](#give-each-key-an-end-date)).
4. For the permission scopes (what the token may do), pick only ones that view. Every scope but the first is optional,
   and whatever it shows, the agent can read:

   | Scope | What the agent can then see |
   |---|---|
   | `view:space` | Doors, door groups and whether each door is locked. Needed, because `check` reads the doors |
   | `view:device` | Access's hubs and readers, and their settings |
   | `view:system_log` | Who opened which door, and when |
   | `view:user` | The people who can open doors: names, email addresses, phone numbers, number plates, the codes that identify their cards, and a scrambled form (a hash) of their PINs |
   | `view:visitor` | The same for visitors, and when they're expected |
   | `view:policy` | Who may open which doors, and at what times |
   | `view:credential` | Cards and phone passes. It also covers visitors' QR codes, which open doors ([below](#8-pictures-and-videos-of-door-events)) |
   | `view:webhook` | The web addresses Access sends events to, **with each one's secret** |

5. Select **Create** and copy the token. It's shown only once.

The screen may word the scopes differently: these are the names in Ubiquiti's [UniFi Access API
reference](https://assets.identity.ui.com/unifi-access/api_reference.pdf) (PDF, section 1.1 and each call's
"Permission Key").

- **Pick no `edit:` scope unless you use `writes:`.** `edit:space` can unlock doors. labgate refuses those calls until a
  `writes:` line allows them, but a view-only token can't make them even if someone steals it.
- **Leave out `view:webhook`** unless you need it. labgate counts `GET /webhooks/endpoints` as an ordinary read, so with
  that scope the agent sees the secrets, whatever `writes:` says.
- **Make the token in Access**, not on the console's own Integrations page. [Access rejects a key made
  there](https://www.home-assistant.io/integrations/unifi_access/).

### 2. Add the target

Access's API has a port of its own, 12445, and its certificate is pinned. First read the certificate's *fingerprint*,
a short code that identifies it, from a machine you trust on your own network:

```sh
openssl s_client -connect unifi.home.arpa:12445 -servername unifi.home.arpa </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

(With an IP address, leave out `-servername` and the name after it.) Put the part after `=` in `cert_sha256`:

```yaml
targets:
  unifi-access:
    url: https://unifi.home.arpa:12445
    cert_sha256: <64 hex digits>
```

Colons and capitals in it are fine.

### 3. Save the token and check it

```sh
ssh -t labgate-admin setkey UNIFI_ACCESS_TOKEN
ssh labgate check
```

`check` should print `unifi-access ok`. Until the token is saved the target is off, and `check` doesn't list it.

### 4. First reads

```sh
ssh labgate "unifi-access GET /doors --jq '.data[]|{name,door_lock_relay_status}'"
ssh labgate "unifi-access GET /devices"
echo '{"topic":"door_openings"}' | ssh labgate "unifi-access POST /system/logs?page_num=1&page_size=5 @-"
```

Paths start after `/api/v1/developer`, which labgate adds. The second needs `view:device` and the third
`view:system_log`. The third is a `POST`, but it only fetches logs, so labgate counts it as a read. `@-` means "the
call's data comes from standard input", here the `echo`.

The same log can come as a CSV file, for a spreadsheet. This needs `view:system_log` as well, and is a read too:

```sh
echo '{"topic":"door_openings","since":1767225600,"until":1769817600,"timezone":"Europe/London"}' \
  | ssh labgate "unifi-access POST /system/logs/export @- --max 0" > door-openings.csv
```

`since` and `until` are times in seconds since 1970 (`date +%s` prints the time now), at most a month apart. `--max 0`
stops labgate cutting a long answer short. (Section 9.3 of Ubiquiti's reference.)

The agent can also wait for Access's notifications, such as a change to one of its devices
([listening](design.md#listen-a-devices-events-for-a-while)). The token needs `view:device`:

```sh
ssh labgate "unifi-access listen '{\"seconds\": 60}'"
```

**Don't rely on it for doorbell calls.** Ubiquiti's reference says a call arrives as `access.remote_view`, but Access
doesn't always send it: in our test on Access 4.3.33 the phone rang and no such event came. Others [have seen the
same](https://github.com/huelsevoort/access-intercom-homeassistant/issues/9). The system log (the third read above, with
`"topic":"all"`) does have a call nobody answered, but in that test only once it had stopped ringing.

### 5. Certificate

The pin replaces the usual check. Without `cert_sha256`, or if the certificate isn't that one, every Access call is
refused, and no override skips it. If calls stop with "not the pinned certificate", find out why it changed before you
change the pin. Reinstalling Access can be a reason. More: [why Access is
pinned](names-and-certificates.md#why-it-matters-for-labgate).

### 6. Writes: unlocking a door

None by default. **What you allow here can open your doors**, and it takes two changes, both yours: a `writes:` line, and
a token with an `edit:` scope. This lets the agent unlock one door and change nothing else:

```yaml
  unifi-access:
    url: https://unifi.home.arpa:12445
    cert_sha256: <64 hex digits>
    writes:
      rules:
        - method: PUT
          path: /doors/{door}/unlock
          match: {door: 11111111-2222-3333-4444-555555555555}
```

Replace the `door` ID with your door's, from `ssh labgate "unifi-access GET /doors --jq '.data[]|{id,name}'"`. Then make
a token with `edit:space` and the `view:` scopes you had, save it with `setkey` as in step 3, and delete the old one in
Access. The call is:

```sh
ssh labgate "unifi-access PUT /doors/11111111-2222-3333-4444-555555555555/unlock"
```

Think about these before you allow it:

- **A misled agent can use whatever you allow.** Text it reads, such as a visitor's name, could trick it into unlocking
  that door ([prompt injection](threat-model.md#prompt-injection)), and so could anyone who controls the agent. Choose a
  door where that would do the least harm.
- **Set up [Slack](slack.md) first.** Without it nobody is told that a door was unlocked: it's only in the gateway's log.
  With it you're told, but nothing is stopped.
- **`edit:space` isn't limited to one door.** Access has no scope for a single door or for unlocking alone, so only
  labgate's rule keeps the agent to yours. The same scope can keep a door unlocked (`/doors/{door}/lock_rule`) and
  unlock every door at once (`/doors/settings/emergency`). If the token is stolen, it can do all of that.
- **Leave `body:` out, as above.** The unlock call can carry a name to show in Access's log. Without `body:` the agent
  can't send one, so the log shows the token's name and not a person's.
- **`writes: open` allows everything the token can do**: with `edit:user`, `edit:visitor` or `edit:credential`, that
  includes giving someone a card or a PIN. With `edit:policy` it can change who may open which doors. With
  `edit:webhook` it can send your door events to any address.
- **Your admin key isn't limited by `writes:`**, as for every device. With an `edit:` scope on the token, it can unlock
  doors without a rule.

Some calls take options after a `?`. A rule allows only the ones it lists in `query:`. This one lets the agent delete a
visitor, for good if it adds `?is_force=true`, and needs `edit:visitor` on the token. The Slack post then ends in
`?is_force=…`: it names the option, but not its value, so it looks the same for `?is_force=false`:

```yaml
  unifi-access:
    url: https://unifi.home.arpa:12445
    cert_sha256: <64 hex digits>
    writes:
      rules:
        - method: DELETE
          path: /visitors/{id}
          query: [is_force]
```

Sending a file needs a rule with `files:`. This one lets the agent set a person's picture, and needs `edit:user` on the
token, which also allows much more than that:

```yaml
  unifi-access:
    url: https://unifi.home.arpa:12445
    cert_sha256: <64 hex digits>
    writes:
      rules:
        - method: POST
          path: /users/{id}/avatar
          files: [file]
```

```sh
size=$(($(wc -c < person.jpg)))
ssh labgate "unifi-access POST /users/<id>/avatar --form-file file=person.jpg:$size:image/jpeg" < person.jpg
```

A new certificate for the console (`/api_server/certificates`) is two files in one form, `key` and `cert`. Better to do
that one by hand: the private key would pass through the agent, and every call fails until you set the new
certificate's `cert_sha256`. How uploads work: [design](design.md#uploads-sending-a-file).

Allowed and refused writes are posted to Slack [as
above](#before-you-start). (Sections 1.1, 3.30, 7.9 to 7.12 and 12.1 of Ubiquiti's reference.)

**Upgrading from labgate 0.6.0 or older?** Those versions ignored `writes:` for UniFi Access and held the admin key to
reads. `install.sh` now comments such a line out when you upgrade, so nothing opens by itself. [How to turn it back
on](upgrading.md#to-let-your-agent-change-something-in-unifi-access). If you give `install.sh` a file with `--config`,
or update your gateway some other way, the line stays and takes effect when you upgrade.

### 7. Text other people can influence

Door and device names, and the names of users and visitors in the logs, are free text. A visitor may have given their
own name, so treat all of it as data ([threat model](threat-model.md#prompt-injection)).

### 8. Pictures and videos of door events

Ask your agent: *"Show me who was at the front door at 3."* There's nothing to set, but the token needs
`view:system_log`.

**Leave `view:credential` off the token unless you need it.** With it, the agent can fetch a visitor's QR code
(`/credentials/qr_codes/download/<visitor_id>`), which opens doors: whoever has the picture has the key.

To allow no files, add `downloads: none`. These rules allow the small pictures that go with door events, and nothing
else. Add the `downloads:` lines to the target you made in step 2, and keep its `cert_sha256`:

```yaml
  unifi-access:
    url: https://unifi.home.arpa:12445
    downloads:
      rules:
        - GET /system/static/activities_resource/thumbnail/{file}
```

The paths come from `GET /system/logs/resource/<id>`. Videos are under `/system/static/activities_resource/video/`,
previews under `/system/static/preview/` and people's pictures under `/system/static/avatar/`: add a rule for each you
want. (From sections 9.4 and 9.5 of Ubiquiti's reference.) How `downloads:` works:
[design](design.md#downloads-which-files-may-be-returned).

## Home Assistant

### 1. Make a token from a user of its own

A *long-lived access token* lets a program act as the user who made it. So make a user just for labgate:

1. As an administrator, go to **Settings → People** and open the **Users** tab. Add a user, such as `labgate`, with a
   strong password. Leave **Administrator** off. Turn **Local access only** on if the gateway is on your home network.
   If you don't see a Users tab, add a person instead, turn on **Allow login** and leave **Administrator** off.
2. Sign in to Home Assistant as that user (a private browser window is handy).
3. Select the user's name at the bottom of the sidebar, open **Security**, and create a long-lived access token. Copy
   it now: it can't be shown again.

From Home Assistant's pages on [people and users](https://www.home-assistant.io/docs/configuration/user-configuration/),
[authentication](https://www.home-assistant.io/docs/authentication/) and [its authentication
API](https://contributors.home-assistant.io/core/internals/auth-api/), which says the token lasts 10 years. You
can't pick a shorter time on that page, so delete the token there when you no longer need it.

**What a non-admin user limits, and what it doesn't:**

- It **can't** change Home Assistant's configuration or system settings, or manage users.
- It **can** still see and control every entity (each light, lock, sensor and so on). Home Assistant's [permissions
  page](https://contributors.home-assistant.io/core/internals/permissions/) says users and administrators control the
  same ones.

So **this token isn't limited to reads**: whoever holds it can turn things on or unlock a lock. labgate's `writes:` is
what keeps the agent read-only. Some reads also need an administrator, such as `/error_log` and rendering a template
(`POST /template`), so Home Assistant refuses them with this token. We suggest living without them.

### 2. Add the target

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
```

Use the port your Home Assistant listens on. From version 2026.8, Home Assistant Operating System's default is 80
rather than 8123 ([HTTP settings](https://www.home-assistant.io/integrations/http/)). Without a port in `url:`,
labgate uses 443. The address must start with `https://`: see [the certificate](#5-certificate-3).

### 3. Save the token and check it

```sh
ssh -t labgate-admin setkey HOME_ASSISTANT_TOKEN
ssh labgate check
```

`check` should print `home-assistant ok`.

### 4. First reads

```sh
ssh labgate home-assistant GET /
ssh labgate home-assistant GET /states/sun.sun
ssh labgate "home-assistant GET /states --jq '.[]|{entity_id,state}'"
```

Paths start after `/api`, which labgate adds. The first answers "API running.", the second is one entity, the third is
all of them.

The agent can also wait for something to change ([listening, with an
example](design.md#listen-a-devices-events-for-a-while)).

### 5. Certificate

Home Assistant must serve `https://` with a certificate that verifies, for the name in `url:`. There is no pin, and no
override: `HOME_ASSISTANT_TLS_INSECURE` does nothing. If you open yours with `http://`, set up a certificate first. Its
settings are under **Settings → System → Network**, in the HTTP server section ([Home Assistant's
page](https://www.home-assistant.io/integrations/http/)). Where to get one: [names and
certificates](names-and-certificates.md).

### 6. Writes

None by default. The quickest start is a ready-made set: `writes: [lights]` lets the agent control any light and nothing
else ([the others, and what they can reach](../README.md#example-let-your-agent-control-the-lights)). This is narrower,
and lets it turn on one light:

```yaml
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes:
      rules:
        - method: POST
          path: /services/light/turn_on
          body: [entity_id]
          values: {entity_id: 'light\.porch'}
```

Be careful with `open` here: with this token it would let the agent control every device in your home, locks included.
It would also let the agent listen to events that can hold codes, such as your alarm's
([which ones](threat-model.md#residual-risks)).
Allowed and refused writes are posted to Slack [as above](#before-you-start). The post names the call
(`/services/light/turn_on`), not the entity.

labgate can draft rules from what your agent did ([example](../README.md#example-draft-the-rules-from-what-your-agent-did)).

### 7. Text other people can influence

Entity names and states can carry text from outside your home: a song title, a calendar invitation, a message shown as
a sensor. Treat all of it as data ([threat model](threat-model.md#prompt-injection)).

The agent can also read Home Assistant's notifications, and one can hold a code, such as HomeKit Bridge's pairing code
([what that means](threat-model.md#residual-risks)). Finish pairing, or dismiss it.

### 8. Pictures from a camera

Ask your agent: *"Is there a parcel at the front door? Look at the camera."* There's nothing to set. By hand it's:

```sh
ssh labgate "home-assistant GET /camera_proxy/camera.driveway --binary" > driveway.jpg
```

Whoever holds the agent's key can see what your cameras see, and a picture isn't posted to Slack. **With an
administrator's token the agent could also fetch Home Assistant's backups**, which hold its secrets, so keep to the
non-admin user from step 1.

Live video (`/camera_proxy_stream/…`) never ends, so labgate counts it as a write.

To allow no files, add `downloads: none`. These rules allow one camera's picture and nothing else:

```yaml
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    downloads:
      rules:
        - GET /camera_proxy/camera.driveway
```

More: [how
`downloads:` works](design.md#downloads-which-files-may-be-returned).

## Proxmox VE

### 1. Make a read-only user and token

Run these as root on one node (in the web interface: select the node, then **Shell**). In a cluster, once is enough:

```sh
pveum user add labgate@pve --comment "labgate gateway"
pveum acl modify / --users labgate@pve --roles PVEAuditor
pveum user token add labgate@pve agent --privsep 1 --expire "$(date -d '+1 year' +%s)"
pveum acl modify / --tokens 'labgate@pve!agent' --roles PVEAuditor
```

1. The first line makes a user. It has no password, because only its token is used.
2. The second gives the user the role `PVEAuditor`, which is read-only, on `/`, meaning everything.
3. The third makes a token named `agent` that stops working in a year ([end date](#end-date)), and prints its secret.
   **Copy the secret now: it's shown only once.**
4. The fourth gives the token the same role. Keep the single quotes: without them your shell may trip on the `!`.

**Both the user and the token need the role.** `--privsep 1` (*privilege separation*) means the token gets nothing
from its user automatically. It can do only what both are allowed. If you miss one, the token works but sees nothing.

To see the result: `pveum user token permissions labgate@pve agent`. The web interface has the same steps under
**Datacenter → Permissions**. From Proxmox's [User Management](https://pve.proxmox.com/pve-docs/chapter-pveum.html)
chapter ("API Tokens" and "Limited API Token for Monitoring").

This key **is** limited to reads by Proxmox VE itself, whatever `writes:` says. `PVEAuditor` also lacks `VM.Console` and
`Sys.Console`, the rights to open a guest's or a node's console. Keep both off an agent's token unless it needs them:
a console flaw that needs one of those rights is then no use to anyone holding this token.

#### End date

`--expire` takes a date as seconds since 1970, and `date` works that out. For another date, change what's in the single
quotes: `'+90 days'`, or `'2027-06-30'`. `0` means never. To move the date later, on a node:

```sh
pveum user token modify labgate@pve agent --expire "$(date -d '+1 year' +%s)"
```

The secret stays the same, so there's nothing to change on the gateway. `pveum user token list labgate@pve` shows the
date, in the same seconds: `date -d @1830000000`, with your number, turns it back into a date.

**To catch every forgotten token, not only labgate's,** Proxmox VE 9.3 and later can set a longest lifetime for all new
tokens, under **Datacenter → Options → API Token Policy**. For example, 90 days (7776000 seconds):

```sh
pvesh set /cluster/options --token-policy max-lifetime=7776000,default-to-max-lifetime=1
```

- A token made with no end date then gets the longest one allowed. Without `default-to-max-lifetime=1` it's refused.
- A date beyond the limit is refused, so with this example use `'+89 days'` or less in the commands above.
- Tokens you already have aren't changed.
- The command sets the whole policy. If you already have one, put its other settings in the list too.
- In a cluster, upgrade every node first: an older node ignores the policy, and can remove it.

From Proxmox's [User Management](https://pve.proxmox.com/pve-docs/chapter-pveum.html) chapter ("Token Policy").

### 2. Add the target

```yaml
targets:
  proxmox-ve:
    url: [https://pve-a.home.arpa:8006, https://pve-b.home.arpa:8006]
```

List a cluster's nodes and labgate tries them in order until one can be reached. Any node answers for the whole
cluster. For a single node, `url: https://pve-a.home.arpa:8006` is enough.

### 3. Save the token and check it

The token has two parts, so there are two keys:

```sh
ssh -t labgate-admin setkey PROXMOX_VE_TOKEN_ID
ssh -t labgate-admin setkey PROXMOX_VE_TOKEN_SECRET
ssh labgate check
```

Type `labgate@pve!agent` when it asks for the first, without quotes, and paste the secret for the second.

`check` should print `proxmox-ve ok`. That proves the token is accepted, not that it has its role: any valid token can
read the version, which is what `check` asks for. The next step tests the role.

### 4. First reads

```sh
ssh labgate proxmox-ve GET /version
ssh labgate "proxmox-ve GET /cluster/resources --jq '.[]|{id,status}'"
ssh labgate "proxmox-ve GET /nodes --jq '.[]|{node,status}'"
```

Paths start after `/api2/json`, which labgate adds, and you get what's inside the answer's `data`. If the second
doesn't list your guests (virtual machines and containers), one of the two `acl modify` lines is missing.

### 5. Certificate

Every node in `url:` needs a certificate that verifies, for its own name. There is no pin for Proxmox VE. Two ways:

- **A public certificate.** Proxmox VE can get and renew one itself through ACME, the protocol Let's Encrypt uses. It
  needs [a domain you've registered](names-and-certificates.md#the-registered-domain-approach).
- **The cluster's own authority.** Each cluster signs its nodes' certificates itself. You can make the gateway trust
  it: copy `/etc/pve/pve-root-ca.pem` from a node, then follow [a private CA](names-and-certificates.md#a-private-ca).
  Read the warning there first, because the gateway would then trust that authority for every name.

Both are in Proxmox's [certificate
management](https://pve.proxmox.com/pve-docs/chapter-sysadmin.html#sysadmin_certificate_management) section.

### 6. Writes

None by default, and with `PVEAuditor` Proxmox VE would refuse them too. To open one, change both sides. This lets the
agent start guest 101:

```yaml
  proxmox-ve:
    url: https://pve-a.home.arpa:8006
    writes:
      rules:
        - POST /nodes/{node}/qemu/101/status/start
```

and, on a node, gives the user and the token a role that may do it, on that guest only:

```sh
pveum role add LabgatePower --privs "VM.Audit VM.PowerMgmt"
pveum acl modify /vms/101 --users labgate@pve --roles LabgatePower
pveum acl modify /vms/101 --tokens 'labgate@pve!agent' --roles LabgatePower
```

A role on `/vms/101` replaces the one inherited from `/` there, which is why this one includes `VM.Audit` (seeing the
guest). `VM.PowerMgmt` also covers stopping it, but labgate's rule allows only the start. Allowed and refused writes
are posted to Slack [as above](#before-you-start).

Proxmox VE takes a delete's options after a `?`, and refuses a delete with a JSON body. List the options a rule may have
in `query:`. This one lets the agent delete the test guests 900 to 999, and take them out of backup jobs and the like if it
adds `?purge=1` (the role needs `VM.Allocate` on them). The Slack post for one with the option ends in `?purge=…`, without
its value:

```yaml
  proxmox-ve:
    url: https://pve-a.home.arpa:8006
    writes:
      rules:
        - method: DELETE
          path: /nodes/{node}/qemu/{vmid}
          match: {vmid: '9[0-9]{2}'}
          query: [purge]
```

This one lets the agent send ISO images from its machine to the storage named `local` (the role needs
`Datastore.AllocateTemplate` on `/storage/local`):

```yaml
  proxmox-ve:
    url: https://pve-a.home.arpa:8006
    writes:
      rules:
        - method: POST
          path: /nodes/{node}/storage/local/upload
          files: [filename]
          body: [content, checksum-algorithm, checksum]
          values: {content: iso, filename: '[A-Za-z0-9_.-]+[.]iso'}
```

```sh
size=$(($(wc -c < debian.iso)))
ssh labgate "proxmox-ve POST /nodes/pve-a/storage/local/upload --form-field content=iso --form-file filename=debian.iso:$size" < debian.iso
```

Give the text fields in the order `content`, `checksum-algorithm`, `checksum`: Proxmox VE reads them in that order. An
image over 1 GiB needs a higher `gateway.max_upload_mib`. **An image of the same name is replaced**, so narrow
`filename` if that matters. Keep spaces and other characters out of its pattern, as above: Proxmox VE turns them into
`_`, so `my disk.iso` would replace `my_disk.iso`. The answer is a task's ID: check that the task ended well. How uploads work:
[design](design.md#uploads-sending-a-file).

labgate can draft rules from what your agent did ([example](../README.md#example-draft-the-rules-from-what-your-agent-did)).

### 7. Text other people can influence

Guest names, tags and notes are free text, set by anyone who can edit a guest. Anything reported from inside a guest is
under the control of whoever runs it. Treat both as data ([threat model](threat-model.md#prompt-injection)).

### 8. Files from a backup

With `PVEAuditor`, Proxmox VE refuses these, so nothing changes until you give the token a role that can read backups.
Then your agent can fetch any file in any backup the token can read. This limits it to the storage named `backups`, and
`downloads: none` turns it off:

```yaml
  proxmox-ve:
    url: https://pve-a.home.arpa:8006
    downloads:
      rules:
        - method: GET
          path: /nodes/{node}/storage/backups/file-restore/download
          query: [volume, filepath]
```

`GET /nodes/<node>/storage/backups/file-restore/list` lists what's in a backup, and gives each file's `filepath`. **That
rule allows every file in every backup there**, and a guest's files can hold its passwords and keys. Proxmox VE's own
permissions are the way to narrow it to some guests: its refusal names the permission the token is missing. How
`downloads:` works: [design](design.md#downloads-which-files-may-be-returned).

### 9. The node's log

Your agent can read a node's system log, for a question like *"Why did pve-a restart last night?"*. labgate counts it as
a read, so there's nothing to change in `labgate.yaml`. But `PVEAuditor` doesn't include the permission for it,
`Sys.Syslog`, so Proxmox VE refuses until you add that.

**Think first: logs can hold secrets.** A node's log has who logged in and from where, sometimes a password typed as a
user name, and whatever else its programs wrote. labgate passes it on as it is: nothing is masked. The same permission
opens a node's firewall log, web access log, package update log and Ceph log.

To allow it, as root on one node:

```sh
pveum role add LabgateLogs --privs Sys.Syslog
pveum acl modify /nodes --users labgate@pve --roles PVEAuditor,LabgateLogs
pveum acl modify /nodes --tokens 'labgate@pve!agent' --roles PVEAuditor,LabgateLogs
```

Both roles are there because a role on `/nodes` replaces the one that came from `/`. For one node only, write
`/nodes/pve-a` instead. Then:

```sh
ssh labgate "proxmox-ve GET '/nodes/pve-a/journal?lastentries=100'"
ssh labgate "proxmox-ve GET '/nodes/pve-a/syslog?service=pveproxy&since=2026-12-31&limit=200' --jq '.[].t'"
```

- `journal` with `lastentries` gives the newest lines. `since` and `until` there are Unix times, in seconds.
- `syslog` takes dates. Give `since`, and use `start` and `limit` to page through what fits.

To take it away again, as root on one node. The role on `/` counts again after that:

```sh
pveum acl delete /nodes --users labgate@pve --roles PVEAuditor,LabgateLogs
pveum acl delete /nodes --tokens 'labgate@pve!agent' --roles PVEAuditor,LabgateLogs
pveum role delete LabgateLogs
```

The calls and the permission are from Proxmox's [API viewer](https://pve.proxmox.com/pve-docs/api-viewer/), read on
2 January 2027. They haven't been tried through labgate on a real node.

**Logs inside a guest aren't in Proxmox VE's API.** For those there's [`labgate-node`](proxmox-node.md), a small program
for the node with an SSH key of its own. It isn't part of this target, and your agent can't use it through labgate yet.

## Proxmox Backup Server

### 1. Make a read-only user and token

Run these as root on the backup server:

```sh
proxmox-backup-manager user create labgate@pbs --comment "labgate gateway"
proxmox-backup-manager acl update / Audit --auth-id labgate@pbs
proxmox-backup-manager user generate-token labgate@pbs agent --expire "$(date -d '+1 year' +%s)"
proxmox-backup-manager acl update / Audit --auth-id 'labgate@pbs!agent'
```

1. The first line makes a user. It has no password, because only its token is used.
2. The second gives the user the role `Audit` on `/`, meaning everything. It can see status and configuration but
   change nothing.
3. The third makes a token named `agent` that stops working in a year ([end date](#end-date-1)), and prints its
   `tokenid` and its secret, `value`. **Copy the secret now: it can't be shown again.**
4. The fourth gives the token the same role. Keep the single quotes, because of the `!`.

**Both the user and the token need the role.** A new token has no permissions, and it can never do more than its user.
To see the result: `proxmox-backup-manager user permissions 'labgate@pbs!agent' --path /`. The web interface has the
same steps under **Configuration → Access Control**. From Proxmox Backup Server's [User
Management](https://pbs.proxmox.com/docs/user-management.html) page.

This key **is** limited to reads by the backup server itself. It can list backups, but not read the files in them.

#### End date

`--expire` works [as on Proxmox VE](#end-date), and `0` means never. `proxmox-backup-manager` has no command to change
a token. To move the date, edit the token under **Configuration → Access Control → API Token**, or run this on the
backup server:

```sh
proxmox-backup-debug api set /access/users/labgate@pbs/token/agent --expire "$(date -d '+1 year' +%s)"
```

The secret stays the same. `proxmox-backup-manager user list-tokens labgate@pbs` shows the date.

### 2. Add the target

```yaml
targets:
  proxmox-backup:
    url: https://pbs.home.arpa:8007
```

### 3. Save the token and check it

```sh
ssh -t labgate-admin setkey PROXMOX_BACKUP_TOKEN_ID
ssh -t labgate-admin setkey PROXMOX_BACKUP_TOKEN_SECRET
ssh labgate check
```

Type `labgate@pbs!agent` when it asks for the first, without quotes, and paste the secret (`value`) for the second.

`check` should print `proxmox-backup ok`. As with Proxmox VE, that proves the token is accepted, not that it has its
role. The next step tests the role.

### 4. First reads

```sh
ssh labgate proxmox-backup GET /version
ssh labgate "proxmox-backup GET /admin/datastore --jq '.[].store'"
ssh labgate proxmox-backup GET /status/datastore-usage
```

Paths start after `/api2/json`, which labgate adds, and you get what's inside the answer's `data`. A *datastore* is
where backups are kept. If the second lists none of yours, one of the two `acl update` lines is missing.

### 5. Certificate

The backup server's certificate must verify, for the name in `url:`. There is no pin for it. It can get a public
certificate itself through ACME ([its certificate
management](https://pbs.proxmox.com/docs/sysadmin.html#certificate-management)), or you can sign one with [a private
CA](names-and-certificates.md#a-private-ca).

### 6. Writes

None by default, and with `Audit` the backup server would refuse them too. We suggest leaving it that way: these are
your backups. If you do want one, change both sides. This rule lets the agent start garbage collection (freeing unused
space) on the datastore `store1`:

```yaml
  proxmox-backup:
    url: https://pbs.home.arpa:8007
    writes:
      rules:
        - POST /admin/datastore/store1/gc
```

It also needs the role `DatastoreAdmin` on `/datastore/store1`, for both the user and the token. That role can delete
backups as well, so labgate's rule would then be all that stops the agent. Allowed and refused writes are posted to
Slack [as above](#before-you-start).

labgate can draft rules from what your agent did ([example](../README.md#example-draft-the-rules-from-what-your-agent-did)).

### 7. Text other people can influence

Backup names, notes and comments are free text, set by whoever makes the backups or manages the server. Treat them as
data ([threat model](threat-model.md#prompt-injection)).

### 8. Files from a backup

With `Audit`, the backup server refuses these, so nothing changes until you give the token a role that can read backups.
Then your agent can fetch any file in any backup the token can read. This limits it to the datastore `store1`, and
`downloads: none` turns it off:

```yaml
  proxmox-backup:
    url: https://pbs.home.arpa:8007
    downloads:
      rules:
        - method: GET
          path: /admin/datastore/store1/download-decoded
          query: [backup-type, backup-id, backup-time, file-name]
```

The token's user and the token both need that role, such as `DatastoreReader` on `/datastore/store1`.
**That rule allows every backup there**, and a guest's files can hold its passwords and keys. A single file from inside a
container's backup is `/admin/datastore/store1/pxar-file-download` instead. How `downloads:` works:
[design](design.md#downloads-which-files-may-be-returned).

## Frigate

[Frigate](https://frigate.video) is an open-source video recorder for your cameras. labgate's Frigate target is new.
It has been tested on version 0.18.4, in Docker with a sample video as its camera, but isn't in daily use. If you try
it, please [say how it went](https://github.com/sethkor/labgate/discussions).

### 1. Make a user for labgate

Frigate has no API keys, so labgate signs in with a user name and password, as you do:

1. In Frigate, as an administrator, open **Settings → Users** and add a user, such as `labgate`, with the role **viewer**.
   Give it a long password of letters and digits that you use nowhere else: the gateway [keeps it in plain
   text](../README.md#where-your-device-keys-are-kept), as it does any key you save there.
2. To show the agent only some cameras, make a role of your own there that names them, and give the user that role instead.

**Don't use an administrator's account.** Frigate shows an administrator the command lines it reads your cameras with,
and in our test `/stats` gave a camera's password that way. A viewer didn't get it. A viewer can change little, and
labgate's `writes:` keeps the agent from even that. From Frigate's page on
[authentication](https://docs.frigate.video/configuration/authentication).

**How labgate signs in.** It does it afresh for every call and keeps nothing but the user name and password. So a new
password works from the next call, and there's no session to run out. If your Frigate has a `failed_login_rate_limit`,
**it counts every sign-in, not only the failed ones**: with `5/minute`, the sixth call in a minute fails with HTTP 429. Raise it
to more calls than your agent makes, or leave it unset, as it is by default.

### 2. Add the target

```yaml
targets:
  frigate:
    url: https://frigate.home.arpa:8971
```

Use port 8971, the one that asks for a password. Port 5000 treats every caller as an administrator, and has no `https://`, so
labgate can't use it. Keep it closed to the rest of your network.

If you never gave Frigate a certificate, add the [pin](#5-certificate-6) now.

### 3. Save the user name and password, and check them

```sh
ssh -t labgate-admin setkey FRIGATE_USERNAME
ssh -t labgate-admin setkey FRIGATE_PASSWORD
ssh labgate check
```

`check` should print `frigate ok`. If it says it couldn't sign in, it also says why.

### 4. First reads

```sh
ssh labgate "frigate GET /stats --jq '.cameras|keys'"
ssh labgate "frigate GET /events?limit=5 --jq '.[]|{id,camera,label,start_time}'"
ssh labgate "frigate GET /review?limit=5"
```

`/events/search` answers HTTP 400 unless Frigate's semantic search is on.

Paths start after `/api`, which labgate adds. Calls are in Frigate's [API
reference](https://docs.frigate.video/integrations/api/frigate-http-api).

**Only these can be read**, whichever key asks and whatever `writes:` says:

- `/version`, `/profile`, `/stats`, `/labels`, `/sub_labels`, `/recognized_license_plates`
- `/events`, `/event_ids`, `/timeline`, `/review`, `/review_ids` and `/exports`, and what's under them that shows one, a
  summary or a search
- a camera's latest picture, its recordings, and the pictures, clips and previews of events and reviews

The rest is refused before anything is sent, and so is any path with a `%`: to look for a label with a space in it, put it
in the query (`/events?label=traffic%20light`). Frigate hides most passwords in `/config`, but not all. `/logs` can hold its first
administrator password, `/metrics` and `/go2rtc/streams` describe your cameras' streams, and a camera's live video never ends. If
you miss a read, [ask for it](https://github.com/sethkor/labgate/issues/new/choose).

### 5. Certificate

Frigate makes its own certificate if you don't give it one. That one names no device, so there are two ways:

- **Pin it.** Read its fingerprint from a machine you trust on your own network:

  ```sh
  openssl s_client -connect frigate.home.arpa:8971 -servername frigate.home.arpa </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256
  ```

  Put the part after `=` in `cert_sha256`. labgate then accepts that certificate and no other:

  ```yaml
  targets:
    frigate:
      url: https://frigate.home.arpa:8971
      cert_sha256: <64 hex digits>
  ```

  Frigate makes a new one whenever its container is made again, after an update for example, and every call is then refused
  until you change the pin. To keep the same one, give the container a volume at `/etc/letsencrypt/live/frigate`.
- **Give Frigate a proper certificate** for the name in `url:`, as `fullchain.pem` and `privkey.pem` in that same directory ([Frigate's
  page](https://docs.frigate.video/configuration/tls)), and leave `cert_sha256` out. Where to get one: [names and
  certificates](names-and-certificates.md).

### 6. Writes

None by default. This rule lets the agent mark items as reviewed, and nothing else:

```yaml
  frigate:
    url: https://frigate.home.arpa:8971
    writes:
      rules:
        - {method: POST, path: /reviews/viewed, body: [ids]}
```

Frigate refuses most other changes from a viewer. Think hard before you give labgate an administrator's account and `writes:
open`: the agent could then delete recordings and change Frigate's configuration.

### 7. Text other people can influence

Number plates and descriptions come from whatever passes your cameras, and names from whoever set them. Treat them as data
([threat model](threat-model.md#prompt-injection)).

### 8. Pictures and clips

Ask your agent: *"Show me who was at the front door this morning."* By hand:

```sh
ssh labgate "frigate GET /driveway/latest.jpg --binary" > driveway.jpg
ssh labgate "frigate GET /events/<id>/snapshot.jpg --binary" > event.jpg
ssh labgate "frigate GET /events/<id>/clip.mp4 --binary" > event.mp4
```

Whoever holds the agent's key can see what your cameras see, and a picture isn't posted to Slack. To allow no files, add
`downloads: none`. This allows one camera's latest picture and nothing else:

```yaml
  frigate:
    url: https://frigate.home.arpa:8971
    downloads:
      rules:
        - GET /driveway/latest.jpg
```

More: [how `downloads:` works](design.md#downloads-which-files-may-be-returned).
