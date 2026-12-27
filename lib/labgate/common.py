"""labgate.common: what every gateway entry shares. Stdlib only.

Audit lines, sequence ids, Slack posts, the spool of posts Slack didn't take, and grouping of bursts. Each piece is
given its paths and limits by the caller (labgate-api today), so nothing here names a site. None of it
raises to the caller: an audit line or a post that fails must never stop or change the call it reports.
"""

# Every import here, at start: install.sh swaps lib/ under running calls (docs/design.md "The modules").
import fcntl, json, os, re, ssl, syslog, threading, time, urllib.error, urllib.request

BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"


def clean(v, limit=200):
    """One token for a key=value field: spaces, quotes, =, \\ and control characters become "_"; at most limit
    characters (then "…"); "-" if empty."""
    v = "".join(c if c.isprintable() and not c.isspace() and c not in "\"'=\\" else "_" for c in str(v))
    return (v[:limit] + "…") if len(v) > limit else (v or "-")


def load_json(text):
    """json.loads for text from outside: whatever it can't read is a json.JSONDecodeError, too deeply nested
    (RecursionError) or with a number too long (a plain ValueError) included."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise
    except (RecursionError, ValueError) as e:
        raise json.JSONDecodeError(f"can't be read ({type(e).__name__})", "", 0) from None


def next_id(prefix, seq_file, boot_file=BOOT_ID_FILE):
    """"<prefix>-<boot id's first 8>-<seq>": seq counts from 1 each boot, flocked in seq_file (made 0600, its directory
    0700). The boot id unreadable: "noboot"; the file unusable: seq "?" (an id is still returned, gaps show in the
    journal)."""
    try:
        with open(boot_file) as f:
            boot = f.read().strip()[:8]
    except OSError:
        boot = "noboot"
    try:
        os.makedirs(os.path.dirname(seq_file), mode=0o700, exist_ok=True)
        with open(os.open(seq_file, os.O_RDWR | os.O_CREAT, 0o600), "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            old = f.read().split()
            seq = int(old[1]) + 1 if len(old) == 2 and old[0] == boot and old[1].isdigit() else 1
            f.seek(0); f.truncate(); f.write(f"{boot} {seq}\n")
    except (OSError, ValueError):
        seq = "?"
    return f"{prefix}-{boot}-{seq}"


class Audit:
    """One logfmt line per event: event id from role [target method path] [reason] [status] [file size type events
    seconds], each field clean()ed, at most limit characters (path: path_limit) (size and type: a downloaded file's;
    file and size: an uploaded one's name; events and seconds: a listen's count and length; never any content).
    To syslog (facility auth, identifier ident) or, given sink, appended to that file (tests). enabled=False: a no-op
    returning "". Never raises; logged is set once a line was attempted (the entry's "nothing unrecorded" rule)."""

    def __init__(self, ident, seq_file, *, role, client, enabled=True, sink=None, limit=200, path_limit=2000,
                 boot_file=BOOT_ID_FILE):
        self.path_limit = path_limit
        self.ident, self.seq_file, self.role, self.client = ident, seq_file, role, client
        self.enabled, self.sink, self.limit, self.boot_file = enabled, sink, limit, boot_file
        self.logged = False

    def __call__(self, event, *, target="", method="", path="", reason="", status="", size="", ctype="",
                 fname="", events="", seconds="", prio=syslog.LOG_NOTICE):
        if not self.enabled:
            return ""
        self.logged = True
        line_id = ""
        try:
            c = lambda v: clean(v, self.limit)
            line_id = next_id(self.ident, self.seq_file, self.boot_file)
            fields = [f"event={c(event)}", f"id={line_id}", f"from={c(self.client)}", f"role={c(self.role)}"]
            for k, v in (("target", target), ("method", method), ("path", path)):
                if v:
                    fields.append(f"{k}={clean(v, self.path_limit) if k == 'path' else c(v)}")
            if reason:
                fields.append(f"reason={c(reason)}")
            if status != "":
                fields.append(f"status={c(status)}")
            for k, v in (("file", fname), ("size", size), ("type", ctype), ("events", events),
                         ("seconds", seconds)):
                if v != "":
                    fields.append(f"{k}={c(v)}")
            line = " ".join(fields)
            if self.sink:
                with open(self.sink, "a") as f:
                    f.write(line + "\n")
            else:
                syslog.openlog(self.ident, 0, syslog.LOG_AUTH)
                syslog.syslog(prio, line)
        except Exception:
            pass
        return line_id


def slack_escape(text):
    """Text from a client in a Slack line: no mentions, links or formatting breakouts (& < > escaped, ` to '), and
    one line: every character that isn't printable but a plain space (CR, LF, tab, other controls, U+2028/2029,
    format characters such as U+202E) becomes U+FFFD, so a client's text can't end a code span.
    That includes U+200D (the joiner inside family and flag emoji), U+00AD and U+00A0: safe, only shown as U+FFFD."""
    text = "".join(c if c == " " or c.isprintable() else "\ufffd" for c in str(text))
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


class Slack:
    """One incoming webhook, read from webhook_file (one hooks.slack.com URL line) at each post, never printed."""

    def __init__(self, webhook_file, timeout=4):
        self.webhook_file, self.timeout = webhook_file, timeout

    def post(self, text):
        """"ok" (Slack took it), "none" (no valid webhook in the file), "refused" (HTTP 400: Slack is up but won't take
        this post) or "failed" (unreachable, timed out, any other answer). At most timeout seconds, DNS included (in
        a thread: urllib's timeout doesn't cover name lookups). Never raises."""
        try:
            with open(self.webhook_file) as f:
                m = re.fullmatch(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)\n?", f.read())
        except OSError:
            return "none"
        if not m:
            return "none"
        out = []

        def send():
            try:
                # Both S310s: the URL matched https://hooks.slack.com/ above
                req = urllib.request.Request(m.group(1), data=json.dumps({"text": text}).encode(),  # noqa: S310
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(  # noqa: S310
                        req, timeout=self.timeout, context=ssl.create_default_context()) as r:
                    out.append("ok" if r.status == 200 and r.read(100).strip() == b"ok" else "failed")
            except urllib.error.HTTPError as e:
                out.append("refused" if e.code == 400 else "failed")   # 403/404/410 are the webhook itself
            except Exception:
                out.append("failed")

        t = threading.Thread(target=send, daemon=True)
        t.start()
        t.join(self.timeout)
        return out[0] if out else "failed"


def _bump(path):
    """Count one more refusal of a spooled post (its tries file); the new count. Never raises."""
    try:
        with open(path) as f:
            n = int(f.read() or 0) + 1
    except (OSError, ValueError):
        n = 1
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "w") as f:
            f.write(str(n))
    except OSError:
        pass
    return n


class Spool:
    """Posts Slack didn't take, one file each in dir (0700), named by time so they go oldest first; tries_dir counts
    each one's refusals. A post for a channel other than the default one (Notifier's channels: the routine channel,
    ) keeps that channel in its file name's ".<channel>" suffix, so it goes there when it's sent
    late; a file without one (every one spooled before) is the default channel's."""

    CHANNEL = re.compile(r"[a-z]{1,16}")

    def __init__(self, dir, tries_dir, max=200, stale=60, refusals=10):
        self.dir, self.tries_dir, self.max, self.stale, self.refusals = dir, tries_dir, max, stale, refusals

    def put(self, text, channel=None):
        """Keep one post (for channel: None the default one): "spooled", or "lost" (the spool itself failed). Past max
        the oldest go first; a temp file a crash left (older than stale seconds) is removed; written whole, then
        renamed. A channel that isn't a short lower-case word is kept as the default channel's (the alerts one, the
        louder way). Never raises."""
        try:
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            for n in os.listdir(self.dir):
                if n.startswith(".") and time.time() - os.lstat(os.path.join(self.dir, n)).st_mtime > self.stale:
                    try:
                        os.unlink(os.path.join(self.dir, n))
                    except FileNotFoundError:
                        pass
            names = sorted(n for n in os.listdir(self.dir) if not n.startswith("."))   # .name: being written
            for old in names[:max(0, len(names) - self.max + 1)]:
                for p in (os.path.join(self.dir, old), os.path.join(self.tries_dir, old)):
                    try:
                        os.unlink(p)
                    except FileNotFoundError:   # flushed meanwhile
                        pass
            name = f"{time.time_ns():020d}-{os.getpid()}"
            if channel and self.CHANNEL.fullmatch(str(channel)):
                name += f".{channel}"
            tmp = os.path.join(self.dir, "." + name)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
            os.rename(tmp, os.path.join(self.dir, name))
            return "spooled"
        except OSError:
            return "lost"

    def flush(self, post, on_drop):
        """Send each kept post, oldest first, marked ":hourglass: (late) ", with post(text) -> Slack.post's result, or
        post(text, channel) for one kept with a channel (put's).
        "failed" or "none" (Slack or the WAN down): stop, keeping it and the rest. "refused": skip it for now, and
        after refusals of them drop it and call on_drop(name). Never raises."""
        try:
            names = sorted(n for n in os.listdir(self.dir) if not n.startswith("."))
        except OSError:
            names = []
        for name in names:
            path = os.path.join(self.dir, name)
            try:
                with open(path) as f:
                    text = f.read()
            except OSError:
                continue
            tries = os.path.join(self.tries_dir, name)
            channel = name.partition(".")[2]
            r = post(":hourglass: (late) " + text, channel) if channel else post(":hourglass: (late) " + text)
            if r != "ok":
                if r != "refused":
                    break
                if _bump(tries) < self.refusals:
                    continue
                on_drop(name)
            for p in (path, tries):
                try:
                    os.unlink(p)
                except FileNotFoundError:   # removed by a writer making room
                    pass


class Grouper:
    """Grouping windows per kind, in one JSON state file (flocked, 0600, its directory 0700): the first event of a
    kind in a window posts, the rest are counted, each counted one's item (a short text, e.g. "who: target method
    path") kept once with its count, at most ITEMS distinct (the rest only counted), and the caller's timer posts a
    summary per ended window (due) that can list them. spend() is a budget per key in the same
    file ("budget:<key>" entries, which due removes once their window ends). late_after: how long after a window's
    start its summary counts as late, when due may run well after the window ends (default: the window)."""

    ITEMS = 20          # distinct items kept per window
    ITEM_LEN = 200      # characters kept of each

    def __init__(self, state_file, window=300, late_after=None):
        self.state_file, self.window = state_file, window
        self.late_after = window if late_after is None else late_after

    @staticmethod
    def _items(g):
        """A window's [[item, count], …], valid ones only (the state file is ours, but never trusted to raise)."""
        items = g.get("items") if isinstance(g, dict) else None
        return [(str(i[0]), int(i[1])) for i in items if isinstance(i, list) and len(i) == 2
                and isinstance(i[1], int)] if isinstance(items, list) else []

    def _update(self, change, make_dir):
        """change(state) under the lock, the state written back; its result. make_dir: the directory made first."""
        if make_dir:
            os.makedirs(os.path.dirname(self.state_file), mode=0o700, exist_ok=True)
        with open(os.open(self.state_file, os.O_RDWR | os.O_CREAT, 0o600), "r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                st = json.loads(f.read() or "{}")
            except ValueError:
                st = {}
            if not isinstance(st, dict):   # valid JSON but not ours: start over, never raise (posts must go out)
                st = {}
            out = change(st)
            f.seek(0); f.truncate(); f.write(json.dumps(st))
        return out

    def claim(self, kind, now=None, item=None):
        """(post now?, late count, late items): False while kind's window is open (counted, item kept: ITEMS), and
        after it ends until late_after while it still holds counted events: due's summary of them is to come, so this
        one joins them. True starting a new window, with the count and items the old window still held if it started
        late_after or more ago, or in the future (a clock set back): its summary never posted. State unusable:
        (True, 0, []), so the event posts anyway."""
        now = time.time() if now is None else now

        def change(st):
            g = st.get(kind)
            age = now - g.get("start", 0) if isinstance(g, dict) else -1
            held = int(g.get("count", 0)) if isinstance(g, dict) else 0
            if 0 <= age < self.window or (held and 0 <= age < self.late_after):
                g["count"] = held + 1
                if item is not None:
                    text, items = str(item)[:self.ITEM_LEN], self._items(g)
                    for i, (t, n) in enumerate(items):
                        if t == text:
                            items[i] = (t, n + 1)
                            break
                    else:
                        if len(items) < self.ITEMS:
                            items.append((text, 1))
                    g["items"] = [list(i) for i in items]
                return False, 0, []
            late, items = (held, self._items(g)) if held else (0, [])   # past late_after, or a clock set back
            st[kind] = {"start": now, "count": 0}
            return True, late, items
        try:
            return self._update(change, make_dir=True)
        except (OSError, ValueError, TypeError):
            return True, 0, []

    def spend(self, key, limit, now=None):
        """One of key's limit events in a window (from its first, fixed: it doesn't restart while they keep coming):
        True and counted while under limit, False past it (not counted) until the window ends. Every budget whose
        window has ended is removed first (due does too). State unusable: True (fails open: the event isn't refused,
        and claim() then posts each one on its own)."""
        now = time.time() if now is None else now

        def change(st):
            for other, v in list(st.items()):   # ended budgets go here too: with notify: none nothing flushes
                live = isinstance(v, dict) and 0 <= now - v.get("start", 0) < self.window
                if other.startswith("budget:") and not live:
                    del st[other]
            k = f"budget:{key}"
            g = st.get(k)
            if not (isinstance(g, dict) and 0 <= now - g.get("start", 0) < self.window):
                g = st[k] = {"start": now, "count": 0}
            if int(g.get("count", 0)) >= limit:
                return False
            g["count"] = int(g.get("count", 0)) + 1
            return True
        try:
            return self._update(change, make_dir=True)
        except (OSError, ValueError, TypeError):
            return True

    def due(self, kinds, now=None):
        """[(kind, count, items)] of the windows that ended with events counted, each restarted (a burst still going
        stays grouped); ended windows with none, and kinds not in kinds (spend's budgets among them), removed. State
        unusable: []."""
        now = time.time() if now is None else now

        def change(st):
            due = []
            for kind, g in list(st.items()):
                if not isinstance(g, dict) or now - g.get("start", 0) >= self.window:
                    if isinstance(g, dict) and kind in kinds and int(g.get("count", 0)) > 0:
                        due.append((kind, int(g["count"]), self._items(g)))
                        st[kind] = {"start": now, "count": 0}
                    else:
                        del st[kind]
            return due
        try:
            return self._update(change, make_dir=False)
        except (OSError, ValueError, TypeError):
            return []


class Notifier:
    """Fail-open posting: post now, else spool. post(text) -> Slack.post's result for the default channel, and
    post(text, channel) for another (channels: {kind: channel},: that kind's posts and summaries
    go there, spooled ones too; a kind it doesn't name, and send() without a channel, the default one, called with
    text alone); summary(kind, n, late, items) -> text (items: Grouper's [(item, count)], possibly empty).
    post=None is notify: none: nothing is posted, spooled or grouped (spool, grouper and summary are unused), and
    every result is "unnotified", which the caller has already marked on its audit line."""

    def __init__(self, post, spool=None, grouper=None, summary=None, kinds=(), on_drop=lambda name: None,
                 channels=None):
        self.post, self.spool, self.grouper, self.summary = post, spool, grouper, summary
        self.kinds, self.on_drop, self.channels = kinds, on_drop, dict(channels or {})

    def send(self, text, channel=None):
        """"posted", "spooled" (with its channel) or "lost" (the spool failed too: the caller logs it unreported);
        "unnotified" with no notifier."""
        if self.post is None:
            return "unnotified"
        r = self.post(text, channel) if channel else self.post(text)
        return "posted" if r == "ok" else self.spool.put(text, channel)

    def grouped(self, kind, text, item=None):
        """send(), or "grouped" while kind's window is open (as Grouper.claim has it; item kept for the
        summary); a window left open past late_after first gets its summary, marked late. "unnotified" with no notifier."""
        if self.post is None:
            return "unnotified"
        now_ok, late, items = self.grouper.claim(kind, item=item)
        if not now_ok:
            return "grouped"
        channel = self.channels.get(kind)
        if late:
            self.send(self.summary(kind, late, True, items), channel)
        return self.send(text, channel)

    def flush(self):
        """The timer's run: a summary per ended window, then the spool. Nothing with no notifier (a spool left from
        an earlier notify: slack stays where it is)."""
        if self.post is None:
            return
        for kind, n, items in self.grouper.due(self.kinds):
            self.send(self.summary(kind, n, False, items), self.channels.get(kind))
        self.spool.flush(self.post, self.on_drop)
