# Extending labgate for your own gear

labgate talks to the devices it knows through **targets**: one per device, each with a name the agent calls it by
(`ssh labgate@<gateway> <target> GET /some/path`). This page covers three cases:

1. [Another device of a type labgate already knows](#another-device-of-a-type-labgate-knows): a few lines of
   `labgate.yaml`, no code.
2. [A device type labgate doesn't know](#a-device-type-labgate-doesnt-know-a-plugin): a small Python file, a
   **plugin**, with a complete worked example for TrueNAS SCALE.
3. [Getting it built in](#getting-it-built-in), so you don't have to look after the plugin yourself.

The examples use DNS names such as `truenas.example.com`; use your device's own name. An IP address
(`https://192.0.2.10`) works too, but then the device's certificate usually won't match the address, and labgate
refuses a certificate that doesn't match: see [TLS](#tls-the-devices-certificate) below.

## Another device of a type labgate knows

The built-in types are `unifi-network`, `unifi-protect`, `unifi-access`, `home-assistant`, `proxmox-ve`,
`proxmox-backup` and `frigate` (README's [Supported devices](../README.md#supported-devices)). A target's type is its name unless it
has a `type:` line, so a second device of the same type just takes a second name:

```yaml
targets:
  proxmox-backup:                     # the first one, under its type's name
    url: https://pbs.example.com:8007
  pbs-offsite:                        # a second one: any name, with type: saying which kind of device it is
    type: proxmox-backup
    url: https://pbs-offsite.example.com:8007
```

A name is 2 to 31 lower-case letters, digits and `-`, starting with a letter. Each target has its own URL, its own keys,
its own `writes:` (read-only until you add one: [design.md](design.md#writes-the-write-allowlist)) and its own lines in
the audit log.

**Its keys** are named after the target: the name in capitals, `-` becoming `_`, then the type's suffix.

| Type | Key names (a target called `<name>`) |
|---|---|
| `unifi-network`, `unifi-protect` | `<NAME>_API_KEY` |
| `unifi-access`, `home-assistant` | `<NAME>_TOKEN` |
| `proxmox-ve`, `proxmox-backup` | `<NAME>_TOKEN_ID` and `<NAME>_TOKEN_SECRET` |
| `frigate` | `<NAME>_USERNAME` and `<NAME>_PASSWORD` |

So `pbs-offsite` above takes `PBS_OFFSITE_TOKEN_ID` and `PBS_OFFSITE_TOKEN_SECRET`, set from your admin key:

```sh
ssh -t labgate@<gateway> setkey PBS_OFFSITE_TOKEN_ID
ssh -t labgate@<gateway> setkey PBS_OFFSITE_TOKEN_SECRET
```

To use other names (a key you already keep under another name in your secrets manager), add a `keys:` line:
`keys: {token_id: OFFSITE_ID, token_secret: OFFSITE_SECRET}`. Then `ssh labgate@<gateway> check` should print
`pbs-offsite ok`, and the agent can call it: `ssh labgate@<gateway> pbs-offsite GET /version`.

## A device type labgate doesn't know: a plugin

A plugin is one Python file in `/etc/labgate/lib/plugins/` that adds a target to the gateway. labgate loads it at
every call, after its own targets. Most device APIs a homelab has work the same way: an HTTPS address, an API key
sent in a header with every request, and JSON back. For those a plugin is about 100 lines, and the one below can be
copied and changed.

### What a plugin can and can't do

A plugin's target is not a new `type:` for `labgate.yaml`'s `targets:` section: that list is fixed in the core
(`lib/labgate/config.py`'s `TYPES`). Instead the plugin adds a target under a fixed name (`truenas` below), and keeps
its settings, such as the device's URL and its write rules, under `plugins: <plugin's name>:` in `labgate.yaml`.
For a second device of the same kind, copy the file under another name (`truenas2.py`), set `NAME` in it to the new
file's name (lower-case letters and digits only), and `KEY` and `SECRET_KEYS` to its own key name (`TRUENAS2_API_KEY`).

### The worked example: TrueNAS SCALE

TrueNAS SCALE's REST API is at `https://<host>/api/v2.0`, takes an API key as `Authorization: Bearer <key>`, and
`GET /system/info` answers with the system's version and hostname, which makes a good health check. (TrueNAS has
announced that it's moving from this REST API to a WebSocket one; your NAS serves the API docs for its own version at
`https://truenas.example.com/api/docs`.)

**1. Make an API key in TrueNAS.** In its web interface, open API Keys (under your user's menu or Credentials,
depending on the version) and add one. The key acts with its user's rights: if your version lets you, make it for a
user that can only read. Even a read-only key can read secrets the NAS keeps: many of its API's reads answer
with SSH host keys, certificates' private keys, or cloud and mail passwords. So the plugin below lets the agent read
only the paths in its `READS` list, and refuses every other read before anything is sent. Add a path to `READS` only
once you've checked that its answer holds no secret. A read's query may only page and sort (`limit`, `offset`,
`count`, `sort`), and a read may not have a body: other TrueNAS query options can add fields to the answer.

**2. The plugin.** This is `docs/examples/plugins/truenas.py` in the repository, and in the release tarball from the
next release on:

```python
"""TrueNAS SCALE for labgate: a plugin that adds one target, truenas (docs/extending.md walks through it).

Install it as root at /etc/labgate/lib/plugins/truenas.py, owned by root, mode 0644. Its settings go under
plugins.truenas in labgate.yaml (url, and optionally writes); its API key is TRUENAS_API_KEY in secrets.env:
ssh -t labgate@<gateway> setkey TRUENAS_API_KEY. The target stays off until that key is set.
Standard library and labgate's own modules only.
"""
import re
import sys

from labgate import config, gateway, help, http, policy, writes
from labgate.targets import Target

PLUGIN_API = 1            # the plugin contract this file was written for (labgate.PLUGIN_API)
NAME = "truenas"          # the target's name, and the plugins.<name> section of labgate.yaml (the file's name)
KEY = "TRUENAS_API_KEY"   # its API key in secrets.env
SECRET_KEYS = ("TRUENAS_API_KEY",)   # no device in labgate.yaml may be given it as its key (a plain list: KEY won't do)

# The only paths the agent may read (GET or HEAD). Many TrueNAS GETs answer with secrets (SSH host keys,
# certificates' private keys, cloud and mail passwords), so reads are an allowlist: add a path only once you've seen
# that its answer holds no secret.
READS = ("/system/info", "/system/version", "/pool", "/pool/dataset", "/disk", "/alert/list")
# The query a read may have: paging and sorting only (other options can make TrueNAS include more, secrets too)
_PARAM = r"(?:limit|offset|count|sort)=[A-Za-z0-9_.,-]*"
QUERY = _PARAM + "(?:&" + _PARAM + ")*"


def _base(env):
    """The API's root: plugins.truenas.url, then /api/v2.0."""
    url = gateway.CFG.plugins.get(NAME, {}).get("url")
    if not url:
        # every call stops here, not only truenas's: labgate works out every enabled target's URL first
        sys.exit(f"{gateway.PROG}: {NAME}: no plugins.{NAME}.url in {gateway.CONFIG_FILE}")
    return url + "/api/v2.0"


def _allowed(method, path, body):
    """None when the call may go on (a listed read; any other call goes on to writes:), else why not. It runs before
    the key is read or anything is sent."""
    if method not in ("GET", "HEAD"):
        return None
    if body is not None and body is not writes.UNKNOWN_BODY:   # TrueNAS can read a GET's body as query options
        return f"{method} {policy.path_only(path)}: no body on a read"
    p, _, q = path.partition("?")
    if q and not re.fullmatch(QUERY, q):
        return f"{method} {policy.path_only(path)}: only limit, offset, count and sort in a read's query"
    if "%" in p or "\\" in p or "//" in p or ".." in p.split("/"):
        return f"{method} {policy.path_only(path)}: no encoded characters, .., // or \\ in a path"
    if p not in READS:
        return f"{method} {policy.path_only(path)}: not a read this gateway allows on {NAME} (the plugin's READS)"
    return None


def _access(role):
    """help --json's access entry: the listed reads, and what writes: allows this role. Its path guards hold because
    only READS' exact paths are read, and write rules check them on every write (but for a rule that spells out a
    webhook path: none is expected here, and an MCP client would refuse it). With writes: open the gateway checks no
    guard on a write; an MCP client still does."""
    return {"methods": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
            "path_guards": ["no-percent", "no-webhook-segment", "no-dotdot-or-double-slash"],
            "reads": [{"methods": ["GET", "HEAD"], "path": re.escape(p) + "(?:\\?" + QUERY + ")?"} for p in READS],
            "writes": help.writes_doc(TARGET.writes, role)}


TARGET = Target(
    base=_base,
    auth=lambda env: {"Authorization": f"Bearer {env.get(KEY, '')}"},
    ctx=lambda env: http.tls(env, NAME.upper()),   # verified; TRUENAS_TLS_INSECURE=1 is the emergency override
    probe=("GET", "/system/info"),                 # what `check` calls
    allowed=_allowed,                              # reads only from READS
    needs=KEY,                                     # off until the key is in secrets.env
    writes=writes.READ_ONLY,                       # every write refused until plugins.truenas.writes allows it
    title="TrueNAS SCALE",
    help={"call": "REST call under /api/v2.0, reads from a fixed list, e.g. GET /system/info", "access": _access})


def _line(node):
    return node.start_mark.line + 1


def _url(path, node, key):
    """plugins.truenas.url: https:// and a host name or address, as a device's url in labgate.yaml."""
    if not isinstance(node.value, str) or not config.url_ok(node.value):
        raise config.ConfigError(f"{path}:{_line(node)}: {key}: https:// and a host name or address, with an "
                                 "optional :port and nothing after it (https://truenas.example.com)")
    return node.value


def _writes(path, node, key):
    """plugins.truenas.writes: open, or a list of one-line rules (METHOD /path, {name} for one path segment), checked
    as a device target's writes: rules are. Set on the target here: labgate reads a plugin's settings after
    register(). Absent: read-only."""
    if node.value == "open":
        TARGET.writes = writes.OPEN
        return "open"
    items = node.value if isinstance(node.value, list) else []
    if not items or not all(isinstance(getattr(n, "value", None), str) for n in items):
        raise config.ConfigError(f"{path}:{_line(node)}: {key}: open, or a list of METHOD /path lines")
    try:
        spec = writes.Spec(rules=[writes.rule(n.value, _line(n), key) for n in items])
        TARGET.writes = writes.resolve(spec, {}, policy.ROLES - {"admin"}, gateway.CALLER_ROLE, key)
    except writes.RuleError as e:
        raise config.ConfigError(f"{path}:{e.line}: {e}") from None
    return [n.value for n in items]


def register(api):
    api.target(NAME, TARGET)
    api.config_key("url", _url, None)
    api.config_key("writes", _writes, None)
```

What each part does:

- `PLUGIN_API = 1`: the plugin contract it was written for. A labgate release that changes the contract bumps the
  number, and a plugin with the old one is left out (below) until it's updated: the release notes say what changed.
- `SECRET_KEYS`: the plugin's own keys, so a slip in `labgate.yaml` can't send one to another device
  ([below](#keep-the-plugins-secret-its-own)).
- `TARGET`: where the device is (`base`), how to sign in (`auth`, from the key in secrets.env), how to check its
  certificate (`ctx`), what `check` calls (`probe`), which calls may go on (`allowed`: the reads in `READS`,
  every other read refused; writes go on to `writes:`), and `needs`: the target is off until its key is set.
  `allowed` is also asked without knowing the body (by `classify`, before a body on stdin is read, and for a body that
  isn't JSON), with `labgate.writes.UNKNOWN_BODY` as the body: judge the method and path then, and return None for
  anything the body decides, or a call with a good body is refused.
  `lib/labgate/targets/__init__.py`'s `Target` lists everything else a target can have (extra verbs, more reads,
  `downloads` for `--binary`: a plugin's target returns no files unless it sets that, whatever labgate.yaml's targets
  do; `uploads=True` to take them: its `allowed` and `owner` then get a `labgate.uploads.Upload` as the
  body, so they must check it; `redirects=True` to let a `GET` follow a redirect to another host, over https and
  without your credentials, where without it any redirect is an error.
  Unless its `writes` is labgate's kind, as in this example, its own `help` must list them. The options' names,
  `--upload` and the rest, are labgate's: a plugin can't take them).
  An extra verb's function returns a status and an answer. One that answers with text, not JSON, returns it as
  `labgate.http.PlainText(text)`: then `--jq` leaves it as it is and says so. A plain string is taken for a JSON string.
- `_access`: what `help --json` tells the agent it may read and write, so it matches `_allowed` and `writes:`.
- `_url` and `_writes`: the checks for its two settings. A bad value stops every call and names the file and line,
  as a bad `labgate.yaml` does.
- `register(api)`: what labgate calls to load it. `api.target` adds the target; `api.config_key` the settings.
  `lib/labgate/plugins.py` lists the rest a plugin can add (roles, [lines in `check`](#a-line-of-your-own-in-check), timed
  actions, [commands and `--help` lines](#a-command-that-isnt-a-call-to-a-device)).

**3. Put it on the gateway**, as root, owned by root and not writable by anyone else (from the unpacked
release or a clone; or save the file above):

```sh
install -o root -g root -m 0644 docs/examples/plugins/truenas.py /etc/labgate/lib/plugins/truenas.py
```

`install.sh` makes `/etc/labgate/lib/plugins/` (root, mode 0755) and never touches what's in it on an upgrade.

**4. Tell it where the device is**, in `/etc/labgate/labgate.yaml`:

```yaml
plugins:
  truenas:
    url: https://truenas.example.com      # https only; an IP address works too (https://192.0.2.10)
```

The section's name is the plugin file's name. **Set the `url:` before the key** (next step): once the key is set and
`truenas` is enabled, a missing `url:` stops every call to every target on the gateway, not only TrueNAS's, with a
message naming `plugins.truenas.url`, until you add it or `delkey TRUENAS_API_KEY`. (A built-in target with no URL is
simply off; a plugin can't do that, because labgate reads a plugin's settings only after its target is in.)

**5. Set the API key** from your admin key (it asks for the value without showing it):

```sh
ssh -t labgate@<gateway> setkey TRUENAS_API_KEY
```

If your gateway has a `setkey-keys` file (`/etc/labgate/setkey-keys`, the only key names `setkey` takes there), add
`TRUENAS_API_KEY` to it first. A key fetched from a secrets manager goes in the `secret-refs` file instead, as any
other ([design.md](design.md#plug-in-any-secret-manager)).

### TLS: the device's certificate

labgate checks the device's certificate the same way for a plugin's target as for a built-in one: it must be
signed by a CA the gateway trusts and name the host in the URL. TrueNAS ships with a self-signed certificate,
which won't pass. Give it one that will, from your own CA or a public one through your domain:
[names-and-certificates.md](names-and-certificates.md). Until then, `setkey TRUENAS_TLS_INSECURE` with the value `1`
skips the check (the connection is still encrypted, but anything that can sit between the gateway and the NAS
could read the key); `check` warns while it's set, and `delkey TRUENAS_TLS_INSECURE` ends it.

### Writes

The target is **read-only** until you allow writes: `GET` and `HEAD` of the paths in `READS` go, and every other
call is refused before anything is sent (and posted, when Slack is set up). To allow some writes, list them under
the plugin's settings:

```yaml
plugins:
  truenas:
    url: https://truenas.example.com
    writes:
      - POST /replication/id/{id}/run     # run a replication task: any task, by its number
```

Each line is a method and a path under `/api/v2.0`, where `{id}` stands for any one path segment, as in a built-in
target's `writes:` rules ([design.md](design.md#writes-the-write-allowlist)). This example takes one-line rules only,
so an allowed call may not have a body; `writes: open` allows every write (posted first, when Slack is set up). A
refused write's message points at `targets.truenas.writes`: for this plugin the rules are under
`plugins.truenas.writes`. Your admin key isn't limited by `writes:`, as for every target.

### Try it

If your gateway lists its targets (an instance `targets` file, `/etc/labgate/targets`, or `HL_TARGETS` in
secrets.env), add `truenas` there too; otherwise it's refused as "isn't enabled on this gateway".

```sh
ssh labgate@<gateway> check                    # a line "truenas ok"; "plugin truenas: left out, …" says why not
ssh labgate@<gateway> help                     # truenas among the targets (help --json: the same, for programs)
ssh labgate@<gateway> "truenas GET /system/info --jq '{version, hostname}'"
```

`--jq` narrows the answer on the gateway, so the agent only sees what it asked for. The repository's
`tests/test_extending.py` runs this same file against a stand-in HTTPS server on every change.

### Timed actions: jobs the gateway runs by itself

A plugin can also give the gateway a job to run on a schedule, such as a nightly replication or a daily check.
This is for one kind of job only: **fixed code that needs the keys the gateway holds**. Running it on the gateway
means the key never has to leave it. Any other scheduled job belongs on an ordinary machine with cron, not here.

An action is fixed code: no model, nothing a client sends, no free-form arguments. It is one of your target's own
commands (`truenas nightly` below). The gateway always runs it as the caller role, never as admin. The gateway
calls your command directly, though, so the command itself must make two calls for each write, as the example
does: `policy.check_write` before it (refused unless `writes:` allows it) and `policy.announce_call` just before
sending it (counted in the write budget, logged and posted to Slack, like a client's). A write without them is
neither checked nor recorded.

If an action is refused or fails, only that action stops; the others still run. It isn't retried at the next
tick: it waits its full interval, so a failed nightly job next runs tomorrow.

**1. Add the action in your plugin.** `api.action(target, word, every)` names one of your target's commands and how
often it may run, in seconds:

```python
def nightly(word, ts):
    """truenas nightly: start replication task 1. Timer only: no arguments, nothing from a client."""
    if os.environ.get("SSH_CONNECTION"):   # a client could call the command too: refuse it
        policy.refuse("actions-timer", f"{gateway.PROG}: truenas nightly is for the actions timer only", NAME)
    path = "/replication/id/1/run"
    policy.check_write(NAME, "POST", path)     # refused unless plugins.truenas.writes allows it
    base, headers, unwrap, ctx = targets.connect(ts, NAME)
    policy.announce_call(NAME, "POST", path)   # counted and posted, like a client's write
    return http.rest(base, headers, unwrap, ctx, "POST", path, None)

TARGET.commands["nightly"] = nightly          # or commands={"nightly": nightly} in Target(...)
TARGET.help["hidden"] = {"nightly": "the actions timer's"}   # why help doesn't list it (no verbs entry)

def register(api):
    ...
    api.action(NAME, "nightly", 24 * 3600)    # at most once a day
```

Add `import os` and `from labgate import targets` to the imports, and allow the write in `labgate.yaml`:

```yaml
plugins:
  truenas:
    url: https://truenas.example.com    # an IP address works too
    writes:
      - POST /replication/id/1/run
```

This rule lets the agent make the same write too (`truenas POST /replication/id/1/run`), since actions
run as the caller role: refusing a client in `nightly` hides only the command, not the write. Add only writes
you'd let the agent make.

If the action makes writes, also add `api.timer_posts("write")` to `register`. When several writes come close together,
Slack gets one summary of them, and with this line the summary also says where the timer's log is. It takes labgate's own
kinds of post: `write`, `admin` and `refused`. (For a kind of your own, use `api.group_kind(kind, icon, timer=True)`.)

**2. Add the timer** (not in Docker, below). labgate's core ships no actions and installs no timer: a gateway runs actions only once
it has one. It's two small systemd files, and the AWS add-on installs a pair you can copy:
[`labgate-actions.service`](../packaging/aws/labgate-actions.service) runs `labgate-api --actions` as the gateway
user, and [`labgate-actions.timer`](../packaging/aws/labgate-actions.timer) starts it every 15 minutes. Without
the AWS add-on, copy both from `packaging/aws/` in the release into `/etc/systemd/system/`. Then, as root, turn
the timer on:

```sh
systemctl enable --now labgate-actions.timer
```

The service is locked down: an action can use the network and write to labgate's own directory
(`/var/lib/labgate`), but it can't reach the machine's hardware (a USB or serial device, say), change kernel settings
or use Bluetooth. If yours needs hardware or Bluetooth, run `systemctl edit labgate-actions.service` and add only the
line it needs under `[Service]`: `PrivateDevices=no` for hardware, `RestrictAddressFamilies=AF_BLUETOOTH` for
Bluetooth (it adds to the list that's there). An upgrade doesn't overwrite this.

Each run's results go to the journal: `journalctl -u labgate-actions`.

**In [Docker](docker.md)** there's no timer to add: the container runs the actions every 15 minutes by itself, so
installing a plugin turns its actions on, and the results go to `docker logs labgate`. That service's lockdown doesn't
apply there. The container is the limit instead: an action runs as the gateway user, can't gain more rights, and sees
only the container's own files and devices, but `/tmp` is shared with the rest of the container.

**How often an action runs.** The timer is only a tick. At each tick the gateway runs every action whose target is
enabled and whose `every` has passed since it last ran (up to 30 seconds early, so the timer's own small delays
don't skip a run). An action can't run more often than the tick, so make the tick at least as frequent as your
shortest `every`. A run started while another is still going (say, one by hand during the timer's) runs nothing.
The last run of each action is kept in `actions-last.json` in the state directory (`gateway.state_dir`). If that
file is lost or can't be read, every action is due: you get one extra run, never a missed one.

**Sizing.** Actions run one at a time, so adding more doesn't need more memory. A gateway's memory is set by
its client calls or its heaviest action, whichever needs more: the AWS gateway's 512 MB is for two AWS CLI calls
from clients at once, not for its action, which only reads a certificate. What grows is how long a run takes. A
run is stopped after 5 minutes (`TimeoutStartSec=300` in the example unit). Any action it didn't reach runs next
time. The one it stopped already has its start recorded, so it waits its full interval, as a failed one does: an
interrupted nightly job runs tomorrow. If your actions together take longer than that, give them a longer
interval, or move some to a gateway of their own.

**Once a day from a set hour.** Instead of a number, `every` can be a function the gateway calls at each tick. It
returns a list of rows, each `(name, seconds, prepare)`: a name for the last-run record, the interval, and a
function to run first (or `None`). For "once a day, from 7 in the morning", return no row before 07:00, and after
it an interval that makes the row due only if it last ran before today's 07:00:

```python
DAILY_HOUR = 7

def nightly_rows():
    now = time.time()
    today = datetime.fromtimestamp(now, gateway.LOCAL_TZ)   # the hour in labgate.yaml's gateway.timezone
    start = today.replace(hour=DAILY_HOUR, minute=0, second=0, microsecond=0).timestamp()
    if now < start:
        return []                                         # not yet today
    return [("truenas nightly", now - start + 60, None)]  # due unless it already ran since today's start

def register(api):
    ...
    api.action(NAME, "nightly", nightly_rows)            # in place of the 24 * 3600 line
```

Add `import time` and `from datetime import datetime` too. The `+ 60` covers the up to 30 seconds early a row may run;
keep it over 30, or the job can run twice. The hour is in `gateway.timezone` (UTC unless you set it). A gateway
that's down at 07:00 runs the job at its first tick after, the same day; if it's down until after midnight, that
day's run is skipped.

### A command that isn't a call to a device

Some jobs aren't a method and a path on a device, such as taking a `git push` from the agent with a bundle on stdin.
For those a plugin can add a command, a first word of its own: `ssh labgate@<gateway> 'backup-note "before the upgrade"'`
(the outer quotes are for your own shell, the inner ones for the gateway).
This whole plugin, `/etc/labgate/lib/plugins/notes.py`, writes a line to the gateway's log:

```python
from labgate import gateway, policy

PLUGIN_API = 1


def backup_note(args, argv, env, ts):
    """backup-note <text>: one line in the gateway's log. Returns the exit code."""
    if gateway.role(gateway.CALLER_ROLE) != gateway.CALLER_ROLE:   # who may run it is up to you: here, the agent alone
        policy.refuse("backup-note-role", f"{gateway.PROG}: backup-note is for the {gateway.CALLER_ROLE} key only",
                      "backup-note")
    if len(args) != 2:
        policy.refuse("usage", f"{gateway.PROG}: backup-note takes one text, in quotes", "backup-note")
    policy.audit("call", target="backup-note", path=policy.path_only("/" + args[1][:100]), status="done")
    print("noted")
    return 0


def register(api):
    api.command("backup-note", backup_note)
    api.usage("backup-note <text>", "write a line to the gateway's log")
```

- **`api.command(word, fn)`** runs `fn(args, argv, env, ts)` when a call starts with that word, and its return value is
  the call's exit code. `args` are the words left once labgate has taken its own options out, the command first; `argv`
  is everything as it was sent; `env` is secrets.env; `ts` the enabled targets. What came on stdin is `sys.stdin`.
- **labgate checks the role first.** A key with a role that a plugin added can't run it: such a role runs only the
  commands in its own `Role(commands=…)`. The agent's key and **your admin key both can**, so refuse the one that shouldn't.
- **labgate logs that it ran:** one line before your function starts, with the word as `target` and `status=start`, and
  never the other words. What it did, and how it ended, is for your own line.
- **Everything else is yours:** refusals (`policy.refuse`), log lines (`policy.audit`), Slack posts and output.
  `--jq`, `--max` and `--raw` are checked as for any call, then ignored; `--binary` and the upload options are refused. `writes:` rules don't cover a command. If it changes something,
  call `policy.announce_call` just before, as [timed actions](#timed-actions-jobs-the-gateway-runs-by-itself) do: that logs
  and posts it, with a second `status=start` line, and counts it in the agent's write budget.
- **The word** can't be one of labgate's own (`check`, `setkey`, …), a target's name, or one another plugin has. The
  later plugin is left out.
- While the plugin is left out, a call of its command is refused, naming the plugin and why.
- **`api.usage(call, note)`** adds a line to `labgate-api --help`, after labgate's own: up to 20 lines a plugin, 60
  characters for the call and 100 for the note, on one line each. `help` and `help --json` don't list
  a plugin's commands.

### A line of your own in `check`

`ssh labgate check` prints a line for each device. A plugin can add its own after them with `api.check_line(fn)`, to say
whether what it needs is there. This whole plugin, `/etc/labgate/lib/plugins/notesbox.py`, does only that:

```python
PLUGIN_API = 1


def notes_line(env, ts):
    return "notesbox: " + ("its token is set" if env.get("NOTES_BOX_TOKEN") else "no NOTES_BOX_TOKEN yet")


def register(api):
    api.check_line(notes_line)
```

- `env` is secrets.env, with the keys that come from a [secret source](design.md#secret-sources) too, and `ts` the
  enabled targets. Return one line, or a list of them.
- For a key from a secret source that the last fetch didn't get, `env.get` raises an error rather than returning nothing.
- **Your agent can run `check` too**, so never put a secret in the line.
- If the function fails, `check` prints `plugin check line error:` and why in its place, and goes on.

### Keep the plugin's secret its own

A target's `keys:` line in `labgate.yaml` says which secret goes to that device. If it named your plugin's secret by
mistake, labgate would send that secret to the wrong device. So name the plugin's keys in its file, on a line of its own:

```python
SECRET_KEYS = ("NOTES_TOKEN", "NOTES_BOX_")   # a name ending in _ covers every key that starts with it
```

A device target that would use one of them then refuses **every** call, naming the line to fix.

- **It has to be a plain list** of names in quotes, starting at the beginning of the line, with a comma after a single
  name. labgate reads the line without running the file. So it holds even when the plugin is left out because it fails
  to load, has a mistake in its code or is for another `PLUGIN_API`. A plugin whose line isn't like that is left out.
  The names in quotes that labgate can still read there hold; one it can't, such as a name built by code, doesn't.
- **It doesn't hold** for a file labgate can't read or doesn't trust (not root's, writable by others, a link), or once you
  remove the file. Then take the secret out too: `delkey NOTES_TOKEN`.
- If the names are only known once the plugin runs, call `api.secret_key("NOTES_TOKEN")` in `register`. Those hold only
  if `register` gets that far.
- `GITHUB_TOKEN` and names starting `MAIL_` or `MAILBOX_` are always covered.

## Rules for plugins

- **A plugin runs with the gateway's own trust.** It runs inside labgate, as the gateway user, and could read every
  key in secrets.env. The protection is that only root can put one there, so review a plugin as you would labgate
  itself before installing it.
- **Never let the agent, or anything it controls, write that directory.** Not the gateway user either: an agent that
  could add a plugin could take every key the gateway holds.
- **Standard library and labgate's own modules only** (`from labgate import http, writes, …`), never `labgate.cli`.
- **A plugin that can't be used is left out**, alone: its file or directory isn't owned by root or is writable by
  group or others, it isn't a plain file (a link isn't followed), it fails when loaded, its `PLUGIN_API` isn't the
  running labgate's, or it adds a name labgate or another plugin already has. labgate and the other plugins keep
  working; a call to the left-out plugin's target is refused, naming it and why; `check` prints
  `plugin <name>: left out, <why>`; and it's posted once to Slack, when set up. Leaving a plugin out only ever takes
  access away.

## Getting it built in

A built-in type gets a `type:` of its own in `labgate.yaml`'s `targets:`, its keys named as above, write presets,
and tests and fixes with every release, so you don't have to keep a plugin up to date.

- **Ask for it:** the [integration request
  form](https://github.com/sethkor/labgate/issues/new?template=integration-request.yml) asks for the API docs, how it
  signs in and what an agent should and shouldn't be able to do. Say if you've a plugin that works: it's most of the
  work.
- **Or send a pull request**, when they're open ([CONTRIBUTING.md](../CONTRIBUTING.md#pull-requests)): one module in
  `lib/labgate/targets/` (`unifi_protect.py` and `proxmox_backup.py` are the smallest), its entry in
  `lib/labgate/config.py`'s `TYPES` (its key names) and `lib/labgate/targets/typemap.py`, a run against the stub HTTPS
  server in `tests/test-labgate-targets.sh`, and its rows in the README and the example `labgate.yaml`.
