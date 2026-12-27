"""labgate.policy: who may do what, and what's said about it: the audit log, the notifier's posts, refusals, the read
allowlist (is_read), announcements before a write, the enabled targets and the left-out plugins.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import json, os, re, signal, sys, syslog
from urllib.parse import unquote

from labgate import common, gateway, uploads

# The registry (filled by labgate.cli at startup): every target this run knows, the core's then the plugins', and
# the plugins loaded (labgate.plugins.Loaded). is_read, enabled_targets and the plugin refusals read them.
TARGETS = {}
PLUGINS = None
# {target: role names}: roles a writes: rule names that nothing has, loaded only while a plugin that may add them is
# left out (labgate.targets.writes_for); check warns about them
UNKNOWN_RULE_ROLES = {}
UNKNOWN_DOWNLOAD_ROLES = {}   # the same for downloads: (labgate.targets.downloads_for)

POST_TIMEOUT = 4                             # s, DNS included: a WAN outage must not hang a call
GROUP_FILE = os.path.join(gateway.STATE_DIR, "slack-group.json")   # grouping windows, flocked
SPOOL_DIR = os.path.join(gateway.STATE_DIR, "slack-spool")         # posts Slack didn't take, retried by the timer
# failed sends per spooled post: one that never goes is dropped
TRIES_DIR = os.path.join(gateway.STATE_DIR, "slack-spool-tries")
GROUP_WINDOW = 300                                         # s: one post per kind, then one summary per window
SPOOL_MAX = 200

GROUP_ICONS = {"admin": ":bust_in_silhouette:", "refused": ":no_entry:", "write": ":pencil2:"}   # + plugins'
# Kinds the actions timer (--actions) posts too, so their summary names the timer's log: none in the core, which
# ships no actions and no actions timer; + plugins'
TIMER_KINDS = set()
# The kinds posted to the routine channel (the alerts channel is for what's bad, wrong or needs you, not normal
# operation): writes (✏️) and admin calls (👤), still before each one, their summaries too. Every other kind
# (refused ⛔; a plugin's) and every other post (setkey/delkey 🔑, the certificate, secret-source and left-out-plugin
# warnings) go to the alerts channel. The routine channel
# is the Notifier's channel ROUTINE; without its webhook, or when that doesn't take a post, the alerts channel
# instead (_post_result).
ROUTINE = "routine"
ROUTINE_KINDS = {"write", "admin"}

SECURITY_REFUSALS = {"setkey-not-admin", "delkey-not-admin", "setkey-reserved", "delkey-reserved",
                     "slack-flush-restricted",   # posted; a plugin's role adds its own
                     "actions-role",   # --actions under another role: the timer's, as the caller role
                     "secret-unavailable",   # a credential its secret source didn't give
                     "fetch-secrets-restricted",   # labgate-api --fetch-secrets from a client: the boot fetch's
                     "import-keys-restricted",   # labgate-api --import-keys from a client: the deploy's, as root
                     "setkey-from-source", "delkey-from-source",   # a key the source-keys file names
                     "setkey-not-allowed",   # a name the setkey-keys file doesn't list
                     "not-allowed",   # a call outside a target's own allowlist
                     "unknown-role",   # a role labgate-api doesn't know
                     "git-role",   # reserved: a git push plugin's
                     "git-key-cap",   # reserved: a git push plugin's
                     "setup-not-local",   # init or allow from an SSH key: the gateway's own admin only
                     "write-budget",   # a caller's writes past gateway.max_writes_per_window
                     "bad-binary",   # --binary where it means nothing: exit 2 (cli.refuse_bad_binary)
                     "bad-upload",   # an upload option that can't be used, or on a read: exit 2 (cli.upload_of)
                     "bad-jq"}   # a --jq filter naming a module, file or environment word: exit 2

# The roles labgate-ssh may pass: the core's two (the caller role, agent by default, and admin), then the plugins'
# (labgate.cli adds them once lib/plugins/ has loaded; PLUGINS.roles holds each Role)
ROLES = {gateway.CALLER_ROLE, "admin"}

# Audit log: through labgate-ssh (gateway.restricted(): it sets HL_ and LABGATE_RESTRICTED) every call
# and refusal is one journal line, identifier the instance's name (GW), facility auth:
#   event=call|refused|setkey|delkey|unreported id=<gateway>-<boot>-<seq> from=<client> role=<role> [target= method=
# path=] [reason=] [status=] [size= type=, a download's; file= size=, an upload's] [events= seconds=, a listen's]
# (unreported: a Slack post that should have gone out didn't; the id in a Slack post is its
# journal line's id.) Never bodies, --jq filters, responses, query strings (but for the parameter names a writes: rule
# lists: logged_path) or key values. The id's sequence numbers show gaps.
def _clean(v):
    """One token for a key=value field (common.clean: no spaces, quotes, =, \\ or control characters; 200 at most)."""
    return common.clean(v, 200)


def _next_id():
    return common.next_id(gateway.GW, gateway.SEQ_FILE)


_LOGGED = False   # set once this run has written an audit line (see labgate.cli.run)


def audit(event, target="", method="", path="", status="", reason="", size="", ctype="", fname="", events="",
          seconds=""):
    """Log one audit line through labgate-ssh; a no-op elsewhere. Returns the line's id ("" if none). Never raises."""
    global _LOGGED
    conn = os.environ.get("SSH_CONNECTION", "").split()
    a = common.Audit(gateway.GW, gateway.SEQ_FILE, role=gateway.role("?"),
                     client=conn[0] if conn else "local",
                     enabled=bool(gateway.restricted()),
                     sink=gateway.audit_file())   # tests only; labgate-ssh removes it from the environment
    line_id = a(event, target=target, method=method, path=path, reason=reason, status=status,
                size=size, ctype=ctype, fname=fname, events=events, seconds=seconds)
    _LOGGED = _LOGGED or a.logged
    return line_id


# Slack: the gateway posts its security events to the alerts channel itself, with its own webhook, never one from
# secrets.env (no bootstrap path: setkey can't add or replace it); its routine posts (writes, admin calls:
# ROUTINE_KINDS) to the routine channel, through the routine webhook, where labgate.yaml names one.
SLACK_MAX = 2000   # characters of a client's text in a post: a call's path fits, and Slack takes the post whole


def slack_text(v):
    """Text from a client in a Slack line: no mentions, links or formatting breakouts, cut at SLACK_MAX."""
    v = str(v)
    return common.slack_escape(v[:SLACK_MAX] + ("…" if len(v) > SLACK_MAX else ""))


_post_refused = [False]   # set by post(): Slack answered and refused that post (HTTP 400), it isn't down


def post(text, webhook=None):
    """Post one line to the alerts channel (or webhook's channel); True only if Slack took it. At most POST_TIMEOUT
    seconds, DNS included (common.Slack). Never raises; never prints the webhook.
    On False, _post_refused[0] says whether Slack refused this post (up, but won't take it) or couldn't be reached."""
    webhook = webhook or gateway.WEBHOOK_FILE
    r = common.Slack(webhook, POST_TIMEOUT).post(text) if webhook else "none"
    _post_refused[0] = r == "refused"
    return r == "ok"


def routine_webhook():
    """The routine channel's webhook file (gateway.ROUTINE_WEBHOOK_FILE, notify.slack.routine_webhook_file) when
    it's there, else None. Read at each post, a late one too."""
    f = gateway.ROUTINE_WEBHOOK_FILE
    return f if f and os.path.isfile(f) else None


def _post_result(text, channel=None):
    """post() as common.Slack.post's result, for common.Notifier (so a test's policy.post = fake still applies): to the
    alerts channel, or with channel ROUTINE to the routine webhook. Fails loud, never quiet:
    with no routine webhook (none set, or the file missing) the alerts channel instead, and a routine post the
    routine webhook didn't take (a file holding no webhook, a revoked one, the routine channel down) goes to the alerts channel
    too, marked so; only when neither takes it is it spooled, for its own channel. Decided at each send, so a spooled
    routine post sent late follows the webhooks as they are then, and a stale routine webhook can't hold the spool
    up while the alerts one works. With Slack down a routine post waits for both, so up to 2 × POST_TIMEOUT."""
    hook = routine_webhook() if channel == ROUTINE else None
    if hook:
        if post(text, hook):
            return "ok"
        text += (f" (:warning: {slack_text(gateway.ROUTINE_LABEL)} didn't take this post; "
                 f"its webhook on {gateway.GW}?)")
    return "ok" if post(text) else ("refused" if _post_refused[0] else "failed")


def notifying():
    """True with a notifier (notify: slack); with notify: none nothing is posted and each write's audit line says
    reason=unnotified."""
    return gateway.NOTIFIER != "none"


def unnotified():
    """The reason a write's own audit line carries when nobody is told of it: "unnotified" with notify: none."""
    return "" if notifying() else "unnotified"


def _notifier():
    """common.Notifier on this module's paths and limits, read at each call (tests point them elsewhere); one that
    posts nothing with notify: none."""
    if not notifying():
        return common.Notifier(None)
    return common.Notifier(_post_result, common.Spool(SPOOL_DIR, TRIES_DIR, SPOOL_MAX),
                           common.Grouper(GROUP_FILE, GROUP_WINDOW), _group_summary, kinds=tuple(GROUP_ICONS),
                           channels={k: ROUTINE for k in ROUTINE_KINDS},
                           on_drop=lambda name: audit("unreported", target="spool", reason="dropped-after-10-refusals"))


def who():
    conn = os.environ.get("SSH_CONNECTION", "").split()
    return f"{gateway.role('?')}@{conn[0] if conn else 'local'}"


NOTICE_SINK = None   # tests only: a file the notify: none notices go to instead of the journal
NOTICE_MAX = 2000    # characters of one notice


def journal_notice(text):
    """With notify: none, a post's text into the journal instead (and every --import-keys outcome, which runs
    unrestricted, so no audit line: labgate.keys._post): one line, at NOTICE, under the
    instance's identifier (gateway.GW) and facility user, so it's outside the LOG_AUTH audit lines and their format.
    The text is already Slack-escaped by its caller; newlines become " | ", and it's cut at NOTICE_MAX. Never
    raises."""
    line = "notice: " + " | ".join(x.strip() for x in str(text).splitlines() if x.strip())
    line = "".join(c if c.isprintable() else "_" for c in line)[:NOTICE_MAX]
    try:
        if NOTICE_SINK:
            with open(NOTICE_SINK, "a") as f:
                f.write(line + "\n")
        else:
            syslog.openlog(gateway.GW, 0, syslog.LOG_USER)
            syslog.syslog(syslog.LOG_NOTICE, line)
    except Exception:
        pass


def post_or_spool(text):
    """Fail-open posting: post now, else keep it in SPOOL_DIR for the timer (labgate-api --slack-flush) to
    send marked late. "posted", "spooled" or "lost" (the spool itself failed); "unnotified" with notify: none, the
    text then written to the journal at NOTICE (journal_notice: the certificate, secret-source and plugin
    warnings that exist only as posts). Never raises."""
    r = _notifier().send(text)
    if r == "unnotified":
        journal_notice(text)
    return r


def _group_summary(kind, n, late=False, items=()):
    """The summary of a window's n counted events; with items (Grouper's [(item, count)]:) one
    line each, escaped, "× k" for a repeat, and how many weren't listed (past Grouper.ITEMS distinct)."""
    text = (f"{GROUP_ICONS[kind]} {gateway.GW}: {n} more {kind} event(s) in {GROUP_WINDOW // 60} min"
            f"{' (summary late)' if late else ''}: {gateway.GW}'s journal has each one "
            f"(`{gateway.hint('log')}`"
            + (f"; the timer's: `{gateway.hint('log_unit', unit=gateway.CFG.units['actions'])}`" if kind in TIMER_KINDS
               else "") + ")")
    if not items:
        return text
    lines = [f"• `{slack_text(t)}`" + (f" × {c}" if c > 1 else "") for t, c in items]
    rest = n - sum(c for _, c in items)
    return "\n".join([text] + lines + ([f"• … and {rest} more not listed"] if rest > 0 else []))


def grouped(kind, text, item=None):
    """Post an event so a burst can't flood the channel: the first of a kind in a window posts at once,
    the rest are counted (item, a short unescaped text, kept for the summary's list) and the timer posts one summary
    when the window ends. To the routine channel for ROUTINE_KINDS, else the alerts channel. If
    the grouping state can't be used, it posts anyway. Returns post_or_spool's result, or "grouped"."""
    return _notifier().grouped(kind, text, item)


def spend_write():
    """One of this caller's gateway.max_writes_per_window writes: counted per role and key
    source (who(): role@client address, which each key's from= pins), in a window of GROUP_WINDOW from its first
    write, in GROUP_FILE whatever the notifier (notify: none too). False past the budget; 0 is no budget. The state
    unusable: True (fails open, as grouping does: every write then posts on its own)."""
    limit = gateway.MAX_WRITES
    return not limit or common.Grouper(GROUP_FILE, GROUP_WINDOW).spend(who(), limit)


def post_refusal(reason, line_id, target="", force=False):
    """Post a security refusal (SECURITY_REFUSALS, or force: decided per call, a role's plugin-* refusal), grouped;
    others stay in the journal. Fail open: a post that can't even be spooled is logged as unreported."""
    if (reason not in SECURITY_REFUSALS and not force) or not gateway.restricted():
        return
    detail = f" {slack_text(target)}" if target else ""
    if grouped("refused", f":no_entry: {gateway.GW}: {slack_text(who())}: refused `{slack_text(reason)}`{detail} "
                          f"({line_id})", item=f"{who()}: {reason} {target}".strip()) == "lost":
        audit("unreported", target=target, reason=reason)


ODD = ";\\#"   # no device's API has them in a path: a call with one is never a read (labgate.help's READ_PATH too)
MAX_PATH = 1000   # characters of a path without its query string: all of it is in the audit line (Audit's path_limit)


def path_problem(path):
    """Why a REST call with this path is never sent, for any role, or None: what the journal and Slack show must be
    what the device gets. A # and all after it never leave the gateway (urllib drops them)."""
    if "#" in path:
        return "no # in a path: what follows it is never sent (in a query value, send it as %23)"
    if len(path.split("?", 1)[0]) > MAX_PATH:
        return f"the path is over {MAX_PATH} characters"
    return None


def is_read(target, method, path, msg=None):
    """True for calls on the read allowlist: GET/HEAD (any case) anywhere but a GET with a get_denied segment (a
    UDM's dl/ download, hass's streams), hass POST /template and its services that only return data, UniFi queries
    (POST …/stat/report/…, …/stat/ips/event, …/v2/…/system-log/all), hass WS read types (incl. config/*/list and
    supervisor/api with method get). Anything else, or anything odd (a ;, a backslash or a # in the path, a . or
    .. segment, //, a webhook segment, a % outside read_encoded, an unknown WS type, other methods), is a write, a GET
    or HEAD too. The generic rules are here; what differs per device is its Target's get_denied, read_posts,
    read_encoded and ws_read."""
    m = str(method).upper()
    t = TARGETS.get(target)   # an unknown name gets only the generic rules (never more reads)
    if t and t.reads and (str(method).lower() in t.methods or str(method).lower() in t.commands):
        return True   # a reads-only target (a plugin's): its verbs can't write
    if m == "WS" and t and t.ws_read:
        return t.ws_read(msg)
    if m == "LISTEN" and t and t.listen:   # labgate.listen's message, its options taken out
        return t.listen.read(msg)
    p = str(path).split("?", 1)[0]
    # encoded characters can hide a webhook or traversal from the checks below: never a read, but for a GET or HEAD
    # whose whole path is one of its target's read_encoded (Proxmox Backup Server's task IDs)
    if "%" in p and not (m in ("GET", "HEAD") and t and any(re.fullmatch(r, p) for r in t.read_encoded)):
        return False
    segs = p.split("/")
    # a device may read the path differently from the checks below
    if any(c in p for c in ODD) or "//" in p or "." in segs or ".." in segs:
        return False
    if "webhook" in (seg.lower() for seg in segs):   # a hass webhook can take GET and run an automation
        return False
    if m == "GET" and t and any(seg.lower() in t.get_denied for seg in segs):
        return False   # e.g. a UDM download (/dl/backup/*.unf holds the UDM's secrets): posts like a write
    if m in ("GET", "HEAD"):
        return True
    return m == "POST" and t is not None and any(re.fullmatch(r, p) for r in t.read_posts)


def check_write(target, method, path, body=None, msg=None):
    """Refuse a device write its target's writes: doesn't allow: absent is read-only, open
    takes any write, rules what they list (labgate.writes). Before credentials are read or anything sent; posted ⛔
    not-allowed. Reads (is_read), role admin (not limited) and a target writes: doesn't govern (a plugin's: Target.writes
    None, its rules in allowed) pass; a run outside labgate-ssh is the caller role. method WS or LISTEN: msg is the
    WebSocket message."""
    why = write_refusal(target, method, path, body, msg)
    if why:
        m = str(method).upper()
        what = (f"{m} " + _clean(msg.get("type", "?") if isinstance(msg, dict) else "?") if m in ("WS", "LISTEN") else
                f"{m} {path_only(str(path))}")
        if m == "LISTEN":
            why += f". {TARGETS[target].listen.doc['instead']}"
        refuse("not-allowed", f"{gateway.PROG}: {target}: {what}: {why} (refused, nothing sent; "
                              f"{gateway.CONFIG_FILE}'s targets.{target}.writes)", target)


def write_refusal(target, method, path, body=None, msg=None):
    """check_write's verdict without refusing (labgate.help's classify too): None when the call may go as far
    as writes: is concerned (a read, role admin, a target writes: doesn't govern, a write it allows), else why not.
    Admin may send a file only to a target whose writes: is open or has a files: rule (then any file, anywhere on it),
    so an upgrade opens no upload to a read-only target."""
    t = TARGETS.get(target)
    admin = gateway.restricted() and gateway.role() == "admin"   # labgate-ssh's admin key only
    if admin and t is not None and t.writes is not None and isinstance(body, uploads.Upload) and not t.writes.uploads:
        return "the target takes no files, from the admin key too: its writes: isn't open and has no files: rule"
    if t is None or t.writes is None or admin or is_read(target, method, path, msg):
        return None
    # a run outside labgate-ssh (on the gateway itself: a timer, a console) counts as the caller role, as git push does
    role = gateway.role("") if gateway.restricted() else gateway.CALLER_ROLE
    if str(method).upper() in ("WS", "LISTEN"):   # a listen that writes is a WebSocket message: the ws: rules'
        return t.writes.ws_refusal(msg, role)
    return t.writes.refusal(str(method).upper(), str(path), body, role)


def check_download(target, method, path):
    """Refuse a --binary call its target's downloads: doesn't allow, as check_write does a write: after it (a download that
    counts as a write needs both), before credentials are read or anything sent; posted not-allowed."""
    why = download_refusal(target, method, path)
    if why:
        refuse("not-allowed", f"{gateway.PROG}: {target}: {str(method).upper()} {path_only(str(path))}: {why} (refused, "
                              f"nothing sent; {gateway.CONFIG_FILE}'s targets.{target}.downloads)", target)


def download_refusal(target, method, path):
    """check_download's verdict without refusing (labgate.help's classify too): None when the call may return a file,
    else why not. With downloads off (downloads: none) nobody can, role admin included; otherwise admin isn't
    limited, as by writes:."""
    t = TARGETS.get(target)
    if t is None or t.downloads is None:
        return "this target has no downloads"
    if gateway.restricted() and gateway.role() == "admin" and not t.downloads.off:
        return None
    role = gateway.role("") if gateway.restricted() else gateway.CALLER_ROLE
    return t.downloads.refusal(str(method).upper(), str(path), role)


def announce_call(target, method="", path="", msg=None):
    """Before a call acts: every admin-role call, and every other role's call that isn't a read, posts grouped,
    with a status=start line for the id, to the routine channel (the write budget's ⛔ to the alerts channel). Their
    reads stay in the journal."""
    if not gateway.restricted():
        return
    if gateway.role() == "admin":
        return announce_admin(target, method, path)
    if is_read(target, method, path, msg):
        return
    what = " ".join(x for x in (target, method, path) if x)
    if not spend_write():   # before its start line: refused, nothing sent
        refuse("write-budget", f"{gateway.PROG}: more than {gateway.MAX_WRITES} writes from {who()} in "
                               f"{GROUP_WINDOW // 60} min (gateway.max_writes_per_window): refused, nothing sent; "
                               f"the window ends {GROUP_WINDOW // 60} minutes after its first write", target)
    line_id = audit("call", target=target, method=method, path=path, reason=unnotified(), status="start")
    if grouped("write", f":pencil2: {gateway.GW}: {slack_text(who())}: `{slack_text(what)}` ({line_id})",
               item=f"{who()}: {what}") == "lost":
        audit("unreported", target=target, reason="write")


def announce_admin(target, method="", path=""):
    """An admin-role call posts before it acts, grouped, fail open, to the routine channel; its start line carries
    the id."""
    if not gateway.restricted() or gateway.role() != "admin":
        return
    line_id = audit("call", target=target, method=method, path=path, reason=unnotified(), status="start")
    what = " ".join(x for x in (target, method, path) if x)
    if grouped("admin", f":bust_in_silhouette: {gateway.GW}: {slack_text(who())}: `{slack_text(what)}` "
                        f"({line_id})", item=f"{who()}: {what}") == "lost":
        audit("unreported", target=target, reason="admin-call")


# Exit codes: 0 done (HTTP status below 400),
# 1 HTTP 400 or more, a device that couldn't be reached or a failed read, 2 usage (bad words, a body or WebSocket
# message that isn't JSON, a key name that isn't one), 3 refused by the gateway, nothing sent (its journal
# event=refused line; posted when it's a security refusal), 5 the call was made but --jq failed on its
# answer, or the answer isn't JSON (cli.EXIT_JQ). A client tells a refusal from an HTTP error by the code.
EXIT_USAGE, EXIT_REFUSED = 2, 3
# The refusals that are usage (exit 2): labgate-ssh reads this set too (through the entry), with its own fallback
USAGE_REASONS = frozenset({"usage", "bad-body", "bad-ws-message", "setkey-bad-name", "delkey-bad-name",
                           "unparsable", "bad-jq", "bad-binary", "bad-upload", "bad-listen"})


class Refused(SystemExit):
    """A refusal's exit: code 3, or 2 for USAGE_REASONS, carrying the message (str() is the message). It's
    printed to stderr once, by cli.main, when it ends the run; a caller that catches it (a check line, an actions row)
    reads the text with exit_text, so a refusal there prints nothing of its own (as sys.exit(<message>) didn't)."""
    def __init__(self, reason, message):
        super().__init__(EXIT_USAGE if reason in USAGE_REASONS else EXIT_REFUSED)
        self.reason, self.message = reason, str(message)

    def __str__(self):
        return self.message


def exit_text(e):
    """A SystemExit's text for a message or an answer: a refusal's message, else its code (sys.exit(<message>)'s
    message, or the number). By attribute, not class: tests load a fresh copy of the modules."""
    m = getattr(e, "message", None)
    return m if isinstance(m, str) else str(e.code)


def refuse(reason, message, target="", post=False):
    """Log a refusal (posting it if it's a security one, or post), then end the run: Refused, exit 3 (2 for a usage
    reason), the message on stderr (sys.exit(<message>), exit 1, before)."""
    post_refusal(reason, audit("refused", target=target, reason=reason), target, force=post)
    raise Refused(reason, message)


def refuse_disabled(name, env=None):
    """A known target this gateway doesn't enable (HL_TARGETS), or one whose key isn't in secrets.env yet
    (Target.needs): refused before anything is sent, journal only."""
    needs = TARGETS[name].needs
    # the key is the reason only where the target would be on with it: elsewhere setkey wouldn't help
    if needs and env is not None and needs not in env and name in enabled_targets({**env, needs: "set"}):
        refuse("target-disabled", f"{gateway.PROG}: {name} isn't set up on this gateway: no {needs} in secrets.env "
                                  f"(an admin: {gateway.hint('admin_ssh')} setkey {needs})", name)
    where = f"{gateway.TARGETS_KEY} in secrets.env" + (
        f", or {gateway.TARGETS_FILE}" if os.path.exists(gateway.TARGETS_FILE) else "")
    refuse("target-disabled", f"{gateway.PROG}: {name} isn't enabled on this gateway ({where})", name)


NAMES_MAX = 900   # characters of a query's names in the audit line: with MAX_PATH's, under Audit's path_limit


def path_only(path, names=()):
    """A request path without its query string (it could carry values), and with secrets that live in the
    path redacted (Home Assistant webhook ids work as credentials). names: the query parameters to name all the same,
    without their values (logged_path)."""
    p = path.split("?", 1)[0]
    d = p
    for _ in range(3):   # the server decodes: /%77ebhook/<id> (or double-encoded) is still a webhook id
        if unquote(d) == d:
            break
        d = unquote(d)
    m = re.search(r"/webhook(/|$)", d, re.IGNORECASE)
    if m:
        p = d[:m.start()] + "/webhook/…"
    if names:
        shown = "&".join(f"{n}=…" for n in names)
        if len(shown) > NAMES_MAX:   # whole names only, then &…: said, where the log's own cut could look like a name
            shown = shown[:NAMES_MAX].rpartition("&")[0] + "&…"
        return p + "?" + shown
    return p + ("?…" if "?" in path else "")


def logged_path(target, method, path, body=None):
    """The path a call's audit lines and post show, once it's allowed: path_only's, and for a write that one of its
    target's writes: rules allows, the names of its query parameters (?purge=…), which that rule lists. Anything else
    (writes: open, role admin, a read, a target writes: doesn't govern) keeps ?…: the names are the caller's text."""
    t = TARGETS.get(target)
    if (t is None or t.writes is None or (gateway.restricted() and gateway.role() == "admin")
            or is_read(target, method, path)):
        return path_only(path)
    role = gateway.role("") if gateway.restricted() else gateway.CALLER_ROLE   # as write_refusal's
    return path_only(path, t.writes.named_query(str(method).upper(), path, body, role))


class no_hangup:
    """Ignore hang-up and Ctrl-C while a request is in flight, so a dropped client can't kill labgate-api between
    the request reaching the device and its audit line being written. A request that never finishes (a `hass ws`
    whose result doesn't come) then outlives its client, bounded by home_assistant.WS_WAIT (`udm backup`:
    UDM_BACKUP_TIMEOUT)."""
    def __enter__(self):
        self.saved = [(sig, signal.signal(sig, signal.SIG_IGN)) for sig in (signal.SIGHUP, signal.SIGINT)]
    def __exit__(self, *exc):
        for sig, handler in self.saved:
            signal.signal(sig, handler)


def default_targets():
    """The instance's default from TARGETS_FILE: None when there's no file (every target), else the line ("none" is
    no target). A file that's there but can't be read, or isn't one line, fails every call closed (an exit)."""
    try:
        with open(gateway.TARGETS_FILE) as f:
            text = f.read(1024)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as e:
        sys.exit(f"{gateway.PROG}: {gateway.TARGETS_FILE} can't be read ({type(e).__name__})")
    if text.count("\n") > 1 or not text.strip():
        sys.exit(f"{gateway.PROG}: {gateway.TARGETS_FILE} must be one line: none, or target names")
    return text.strip()


def enabled_targets(env):
    """The enabled target names, in TARGETS order (whatever order HL_TARGETS lists them in): secrets.env's
    HL_TARGETS, else the instance's default (default_targets), else every target that isn't opt_in. A target with
    needs (access) only once that key is in secrets.env: until an admin's setkey, check, the certificate check and its
    calls leave it alone (a call is refused at once, never a 30 s wait on a port the firewall doesn't open yet)."""
    raw, where = env.get(gateway.TARGETS_KEY), f"{gateway.TARGETS_KEY} in secrets.env"
    if raw is None:
        raw, where = default_targets(), gateway.TARGETS_FILE
        if raw is None:
            return [n for n, t in TARGETS.items() if not t.opt_in and (not t.needs or t.needs in env)
                    # a labgate.yaml target only with a url (one without is off)
                    and (n not in gateway.CFG.targets or gateway.CFG.targets[n].urls)]
        if raw == "none":
            return []
    names = raw.replace(",", " ").split()
    unknown = [n for n in names if n not in TARGETS and not plugin_claim(n)]   # maybe a left-out plugin's: skipped
    if unknown:
        sys.exit(f"{gateway.PROG}: {where} names no target {gateway.PROG} knows: "
                 f"{' '.join(_clean(n) for n in unknown)} (known: {' '.join(TARGETS)})")
    return [n for n in TARGETS if n in names and (not TARGETS[n].needs or TARGETS[n].needs in env)]

PLUGINS_FILE = os.path.join(gateway.STATE_DIR, "plugins-left-out.json")   # the left-out plugins already posted, and why

def plugin_claim(name):
    """The left-out plugin a target or role name is (or may be) from, or None. Its own name and what it added before
    it failed are known (PLUGINS.claims); any other name the core and the loaded plugins don't have may be one a
    plugin left out before register would have added (a github.py adding github, an unreadable directory: "*"), so while
    any plugin is left out it's taken as theirs: a call to it is refused naming them (fail closed), and a targets file
    naming it skips it rather than failing every call. With none left out, an unknown name stays unknown."""
    return PLUGINS.claims.get(name) or (" ".join(PLUGINS.left_out) if PLUGINS.left_out else None)


def plugin_refused(name, post=False):
    """A call that needs (or may need) a left-out plugin's target or role: refused before any credential is read or
    anything sent, naming the plugin(s) and why (journal only: their being left out is posted once, by
    plugins_report; post: posted too, as every role refusal is). A name no plugin is known to have is logged
    only as a short word (else ?), as a usage refusal is: a token pasted in the wrong place mustn't land in the
    journal."""
    ps = plugin_claim(name).split()
    logged = name if name in PLUGINS.claims or re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", name) else "?"
    whys = "; ".join(f"{p}: {PLUGINS.left_out[p]}" for p in ps)
    refuse(f"plugin-{ps[0]}" if len(ps) == 1 else "plugin-left-out",
           f"{gateway.PROG}: {_clean(name)} needs plugin {ps[0]}, which is left out: {PLUGINS.left_out[ps[0]]} "
           "(refused, nothing sent)" if name in PLUGINS.claims and len(ps) == 1 else
           f"{gateway.PROG}: {_clean(name)} isn't a target or role {gateway.PROG} has, and plugins are left out, "
           f"so it may be one of theirs ({whys}; refused, nothing sent)", logged, post=post)


def other_targets(own, own_roles=()):
    """What this gateway has besides own (a plugin's target) and own_roles (its roles): labgate.yaml's device targets
    (with a url), every other loaded plugin's target, and every other plugin role (its commands could hold their own
    credentials), as "role <name>". A plugin that must have a gateway to itself (gh: a bot account's token, a trust
    domain of its own) refuses its calls while this isn't empty."""
    devices = [n for n, t in gateway.CFG.targets.items() if t.urls]
    return (devices + [n for n in PLUGINS.targets if n != own]
            + [f"role {n}" for n in PLUGINS.roles if n not in own_roles])


def plugins_report():
    """Post each left-out plugin once (and again if why changes), from whichever run first sees it; a plugin that
    loads again is dropped from the record silently. Best effort: a record that can't be read or written means at
    worst one more post, never a call refused for it."""
    try:
        with open(PLUGINS_FILE) as f:
            seen = json.load(f)
        seen = seen if isinstance(seen, dict) else {}
    except (OSError, ValueError):
        seen = {}
    # what's compared and recorded: why with its numbers and paths blanked, so an exception whose text varies from
    # run to run (a temp path, an address) doesn't post again each time; two first runs at once may both post
    now = {n: re.sub(r"0x[0-9a-fA-F]+|/\S*|[0-9]+", "…", w) for n, w in PLUGINS.left_out.items()}
    if now == seen:
        return
    for name, why in now.items():
        if seen.get(name) != why:
            text = (f":warning: {gateway.GW}: plugin `{slack_text(name)}` is left out: "
                    f"{slack_text(PLUGINS.left_out[name])}. The core and the other plugins keep working; calls that "
                    f"need it are refused (`{gateway.hint('log')}`)")
            if post_or_spool(text) == "lost":
                audit("unreported", target=name, reason="plugin-left-out")
    try:
        os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
        with open(os.open(PLUGINS_FILE + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(now, f)
        os.replace(PLUGINS_FILE + ".new", PLUGINS_FILE)
    except OSError:
        pass
