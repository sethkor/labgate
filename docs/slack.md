# Slack alerts

A gateway can post what it does to Slack through **incoming webhooks** of its own, in two channels:

- the **alerts channel**, for what is wrong or needs you: key changes, security refusals, certificate and
  credential problems;
- an optional **routine channel**, for normal operation: agent writes and admin calls, each still posted before it
  acts. Without one, these go to the alerts channel too.

Slack is optional. Without it the gateway runs with `notify: none` and tells nobody ([below](#notify-none)). Slack
doesn't let a webhook be made without a person approving it, so setting one up is a manual job, once per gateway
and channel.

The steps were checked against Slack's documentation ("Sending messages using incoming webhooks", docs.slack.dev) in
November 2026. Slack moves its UI now and then, so follow their page if a label differs.

## What posts

| Event | Channel | When | If Slack doesn't take it |
|---|---|---|---|
| 🔑 `setkey` / `delkey` | Alerts | "starting" before it prompts, then the outcome | **Refused** if "starting" can't post (fail closed). A lost outcome is spooled |
| 👤 admin call | Routine | Before it acts, grouped | Goes ahead, spooled, posted late |
| ✏️ caller-role write | Routine | Before it is sent, grouped | Goes ahead, spooled, posted late |
| ⛔ security refusal | Alerts | `setkey`/`delkey` from a non-admin key, a reserved key name, an unknown role, a client trying the Slack flush or the secrets fetch, setup run over SSH, a credential a secret source couldn't give, a write outside a target's `writes:`, a write past the caller's write budget (`write-budget`), a `--jq` filter naming a module, file or environment word, or starting with `-` (`bad-jq`), `--binary` where it can't be used (`bad-binary`), an upload option that can't be used (`bad-upload`) | Spooled |
| 🔒 certificates, credential and plugin warnings | Alerts | Certificates daily while there's a problem, then once when it's fixed; the others when they happen | Spooled |

Reads (unless a plugin posts one), typos and usage errors other than `bad-jq`, `bad-binary` and `bad-upload` stay in the journal only. Every post ends with the id of its journal line.

- **Routine posts fail loud, never quiet.** The routine channel is used only when `notify.slack.routine_webhook_file`
  is set and the file exists. Without it, writes and admin calls post to the alerts channel. A routine post the
  routine webhook doesn't take (a file holding no webhook, a revoked one, Slack refusing it) goes to the alerts
  channel instead, marked "(⚠️ *the routine channel* didn't take this post; its webhook on *gateway*?)". Only when
  neither webhook takes it is it spooled, with its channel. The choice is made at each send, late posts included,
  so a stale routine webhook never holds up the spool.
- **Security refusals never take the routine path,** `write-budget` among them: a burst of writes past the budget
  is what alerts.

- **Grouping:** the first event of a kind in a 5-minute window posts at once. The rest are counted, and the timer
  posts one summary when the window ends. A burst can't flood the channel or bury the first event. The summary
  gives the count and lists each distinct event (`who: target method path` for writes and admin calls, up to 20;
  the journal has every one). Writes after the first in a window go ahead without a post of their own. The window
  is shared by every caller and restarts while events keep coming ([threat model](threat-model.md#residual-risks)).
- **Write budget:** each caller (role and client address) may make at most `gateway.max_writes_per_window` writes
  (default 30, 0 to 999, 0 for none) in 5 minutes from its first. Past it a write is refused `write-budget`: ⛔
  posted to the alerts channel, exit 3, nothing sent, until that window ends. The admin key and runs on the
  gateway's console are exempt. If the budget's state file can't be used, it fails open (writes aren't counted;
  each then posts on its own). One gateway can have its own budget without its own `labgate.yaml` (several
  gateways sharing one file): a root-owned file `max-writes-per-window` beside `labgate.yaml` holding one number,
  0 to 999, takes the place of the setting. A file that's there but isn't one such line is ignored, so a bad file
  never lifts the budget.
- **Escaping:** `&`, `<` and `>` in client-supplied text are escaped and backticks are replaced, so a path can't
  mention a channel or a user. Every character that isn't printable but a space (CR and LF included) becomes
  U+FFFD, so a path can't end its code span.

## 1. Channels

Create a channel for the alerts, for example `#labgate-alerts`. Make it **private** and keep its members to the
people who should see what the gateway does, because the posts name paths, sources and roles. Turn on
notifications for it on your phone: the point is to see a refusal or a key change when it happens.

Optionally, create a second private channel for the routine posts, for example `#labgate`, with the same members.
The writes and admin calls then stay out of the alerts channel, which is left for what needs you. Read it now and
then: a surprise write shows there, before it is sent. Without a routine channel every post goes to the alerts
channel, as one stream.

To post to a private channel, the person creating the webhook must be a member of it.

## 2. A Slack app

1. Go to **api.slack.com/apps** and choose **Create New App**.
2. Choose to build it yourself (**From scratch**), name it after the gateway (for example `labgate gw`) and pick
   your workspace.
3. Under **Incoming Webhooks**, turn on **Activate Incoming Webhooks**.
4. Choose **Add New Webhook to Workspace**, pick the alerts channel, then **Allow**.
5. Copy the URL under **Webhook URLs for Your Workspace**. It looks like
   `https://hooks.slack.com/services/T…/B…/…`.
6. For a routine channel, add a second webhook the same way, to that channel. Each webhook posts to one channel
   only.

Give the app no other features or scopes. With one app per gateway (or at least one webhook per gateway), you can
revoke one without silencing the others. Keep it separate from any other system's webhooks, so the gateway's posts
can't be mistaken for theirs.

Notes:

- The webhook is tied to the person who made it and to that channel. If that person leaves the workspace or the
  channel is archived, the webhook stops working, so make it from an account that will stay.
- The gateway uses only a URL of the form `https://hooks.slack.com/services/…`. Anything else in the file counts as
  no webhook, and every post fails ([When Slack is down](#when-slack-is-down)).

## 3. Install the URL on the gateway

The webhook URL is a secret: anyone with it can post to the channel as the gateway. It never goes into the secrets
file, and `setkey` and `delkey` refuse any key name containing `SLACK`, so nothing that reaches the gateway over SSH
can change it.

Install it from the gateway's own console, as root, without putting it on a command line (where shell history and
`ps` would see it):

```sh
umask 077
cat > /etc/labgate/slack-webhook        # paste the URL, then press Ctrl-D
chown root:labgate /etc/labgate/slack-webhook
chmod 0640 /etc/labgate/slack-webhook
```

The file must hold the URL and nothing else, on one line. `/etc/labgate/slack-webhook` and the group `labgate` are
the defaults these docs use. The installer sets the real ones (`install.sh --slack-webhook FILE` installs the alerts
webhook this way). A routine webhook goes in its own file the same way, for example
`/etc/labgate/slack-webhook-routine`. Then point `labgate.yaml` at the files. `labgate-api init`, as root,
sets the first one; the rest you add by hand:

```yaml
notify:
  slack:
    webhook_file: /etc/labgate/slack-webhook                   # the alerts channel (required)
    routine_webhook_file: /etc/labgate/slack-webhook-routine   # optional: writes and admin calls
    alerts_label: "#labgate-alerts"     # how messages name each channel
    routine_label: "#labgate"
```

## 4. Test it

From the admin host, run something that posts:

```sh
ssh -t gw-admin check
```

A 👤 admin-call post should appear within a few seconds, ending with the journal id of the call: in the routine
channel if you set one up, else in the alerts channel. If it lands in the alerts channel marked "didn't take this
post", the routine webhook is the one to fix. If nothing appears, check each file's content, owner and mode, the
`webhook_file` and `routine_webhook_file` paths, and that the gateway can reach Slack over HTTPS 443 (DNS
included). To test the alerts webhook on its own, try something a non-admin key may not do, such as
`ssh gw setkey X` from the agent's key: its ⛔ refusal posts to the alerts channel.

## When Slack is down

The gateway gives each post 4 seconds, DNS included, so a Slack or internet outage never holds up a call for long.
A routine post tries the routine webhook and then the alerts one, so with Slack down a write starts up to 8 seconds
later.

| Event | Slack unreachable |
|---|---|
| `setkey` / `delkey` | **Refused** before it prompts: a key change nobody hears about is exactly what this prevents. Try again once Slack is back |
| `--import-keys` | Goes ahead. Its post isn't spooled: it's said on stderr, and the outcome is a `notice: …` line in the journal anyway ([admin-keys](admin-keys.md#keys-from-a-secret-source)) |
| Writes, admin calls | Go ahead. The post is spooled and sent later, marked ":hourglass: (late)" |
| Security refusals, certificate warnings | Spooled the same way |
| Reads | Unaffected (they never post) |

The spool holds at most 200 posts, each with its channel. Past that, the oldest are dropped. A timer flushes it every minute. While Slack
is unreachable, it keeps everything and tries again. When Slack answers but refuses a post (a malformed or
too-long message), it skips that one and drops it after 10 refusals, logging an `unreported` journal line. A post
that can't even be spooled is logged `unreported` too. The journal has every call regardless, and each post's id
points at its journal line, so after an outage you can compare the two.

A revoked webhook, a missing file or a malformed URL looks to the gateway the same as an outage: posts pile up in the
spool and `setkey` is refused. Fix the webhook and the spool drains within the next minute.

## Rotating the webhook

1. In the app's **Incoming Webhooks** page, add a new webhook to the same channel.
2. Install the new URL (step 3) and test it (step 4). The routine webhook rotates the same way; while it's
   missing or stale, its posts go to the alerts channel, marked.
3. Only then remove the old webhook in the app's settings. If you remove it first, `setkey` and `delkey` refuse
   until the new one is in.

Rotate at once if the URL may have leaked (it was pasted somewhere, or a backup holding it went missing). A leaked
webhook can forge alerts or drown them out, but it can't read the channel or reach the gateway.

## `notify: none`

`notify: none` is the default: a gateway with no `notify:` setting posts nothing. Use it only to try labgate, or
where you read the journal some other way:

- Writes and admin calls go ahead as they would with Slack. Their journal start lines are marked
  `reason=unnotified`.
- `setkey` and `delkey` go ahead too, instead of refusing for want of a post, and their start lines are marked the
  same way.
- Security refusals are in the journal only. The write budget still applies.
- What would have been posted on its own (the certificate, secret-source and plugin warnings, and the end of a
  `setkey` or `delkey`, and `--import-keys`'s outcome) goes to the journal instead: one `notice: …` line at NOTICE, facility
  `user`, under the gateway's identifier. Nobody is told; read the journal or run `check`.
- Nothing is spooled, so switching Slack on later sends nothing from before.
- `check` says first that nobody is alerted, and warns for any target with `writes: open`, which
  includes sending files.

With `notify: none`, keep `writes:` read-only or narrow, because nobody is told what gets through.

## Limits

Slack rate-limits webhooks to about one message per second, with short bursts allowed. The gateway's grouping (one
post per kind per 5 minutes, then a summary) keeps well under that.
