"""labgate.listen: a device's events for a while, then the answer: labgate-api <target> listen '<json>'.

The message is a JSON object: what to listen to, which is the target's own (Home Assistant's subscription, a UniFi
feed's name), and labgate's options, taken out before anything is sent:
- seconds: how long at most (default 30, or the maximum when that's lower);
- events: how many at most (default and maximum gateway.max_listen_events);
- match: {"<dotted path>": value, or a list of values, any of which will do}. Only an event with all of them counts and
  is returned. A number in a path is a list's index; a list at its end matches when one of its items does.
Whichever comes first ends it. The answer: {"events": […], "ended": "events", "time", "size" or "lost", "seconds": how
long it listened, "seen": the events that came, those match left out included, "skipped": the messages that weren't a
JSON object, such as a keep-alive, "skipped_samples": the start of the first few different ones}.

gateway.max_listeners is how many may listen at once (default 2; 0 turns listening off). What's kept is capped by
gateway.max_response_mib. An audit line when it starts, and one when it ends, with events= and seconds=.
Every import at the top (install.sh swaps lib/ under running calls).
"""
import contextlib, fcntl, json, os, re, signal, sys, time
from urllib.parse import urlparse

from labgate import gateway, http, policy, websocket

OPTIONS = ("seconds", "events", "match")
DEFAULT_SECONDS = 30
SETUP_SECONDS = 20    # to connect, sign in and subscribe, before the listening starts
MATCH_MAX = 10        # match's paths, and
VALUES_MAX = 50       # one path's values
SAMPLES_MAX = 5       # skipped messages shown, and
SAMPLE_CHARS = 200    # how much of each
SCALAR = (str, int, float, bool, type(None))


class NotOpened(Exception):
    """The device didn't open the feed. status: an HTTP status of 400 or more; out: its answer."""

    def __init__(self, status, out):
        super().__init__(str(out))
        self.status, self.out = status, out


class Listen:
    """How a target's events are listened to (Target.listen). target: its name; problem(msg): why the
    message, without labgate's options, can't be used, or None; read(msg): whether it only reads (policy.is_read); label(msg): the audit line's path;
    open(env, msg, deadline): (websocket.Socket, event(a received JSON object) -> the event or None), or NotOpened;
    doc: help's words: description, message, and for one that isn't always a read, read_when and instead (what to do
    about a refused write)."""

    def __init__(self, target, problem, read, label, open, doc):
        self.target, self.problem, self.read, self.label = target, problem, read, label
        self.open, self.doc = open, doc


class Answer(dict):
    """The answer. lost: the connection ended first, so the run's exit code is 1 although there's an answer."""
    lost = False


def verb(li):
    """help --json's verb, or None while listening is off."""
    if not gateway.MAX_LISTENERS:
        return None
    effect = {"effect": "depends", "read_when": li.doc["read_when"]} if "read_when" in li.doc else {"effect": "read"}
    return {"name": "listen", "argv": ["listen"], **effect, "output": "json", "jq": True,
            "timeout_s": gateway.MAX_LISTEN_SECONDS + SETUP_SECONDS, "description": li.doc["description"],
            "params": [{"name": "message", "type": "json", "position": 0, "required": True, "encoding": "json-word",
                        "description": f"a JSON object: {li.doc['message']}. seconds: at most "
                                       f"{gateway.MAX_LISTEN_SECONDS}; events: at most {gateway.MAX_LISTEN_EVENTS}; "
                                       "match: {\"dotted.path\": value or [values]}, only events with all of them"}]}


def parse(target, arg):
    """(the message, seconds, events, match) of a listen to target; refused when writes: doesn't allow it or it can't
    be used."""
    def bad(why):
        policy.refuse("bad-listen", f"{gateway.PROG}: {target} listen: {why} (refused, nothing sent)", target)

    def whole(name, default, most, key):
        n = options.get(name, default)
        if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= most:
            bad(f"{name} is a whole number from 1 to {most}; gateway.{key} in {gateway.CONFIG_FILE} sets the most")
        return n
    try:
        msg = json.loads(arg)
    except ValueError:
        msg = None
    if not isinstance(msg, dict):
        bad("one JSON object, e.g. '{\"seconds\": 60, \"events\": 1, …}'")
    options = {k: msg.pop(k) for k in OPTIONS if k in msg}
    # writes: first, so that a bad option can't keep its refusal from being posted
    policy.check_write(target, "LISTEN", "", msg=msg)
    seconds = whole("seconds", min(DEFAULT_SECONDS, gateway.MAX_LISTEN_SECONDS), gateway.MAX_LISTEN_SECONDS,
                    "max_listen_seconds")
    events = whole("events", gateway.MAX_LISTEN_EVENTS, gateway.MAX_LISTEN_EVENTS, "max_listen_events")
    match = options.get("match", {})
    if not isinstance(match, dict) or len(match) > MATCH_MAX:
        bad(f"match is an object of at most {MATCH_MAX} paths")
    for path, want in match.items():
        if not path or not all(isinstance(w, SCALAR) for w in (want if isinstance(want, list) else [want])):
            bad("match gives each path a string, number, true, false or null, or a list of them")
        if isinstance(want, list) and not 1 <= len(want) <= VALUES_MAX:
            bad(f"match takes 1 to {VALUES_MAX} values for a path")
    why = policy.TARGETS[target].listen.problem(msg)
    if why:
        bad(why)
    return msg, seconds, events, match


def check(target, arg):
    """Before any credential is read: off, a message that can't be used, or a write writes: doesn't allow."""
    if not gateway.MAX_LISTENERS:
        policy.refuse("listen-off", f"{gateway.PROG}: {target}: listening is off on this gateway "
                                    "(refused, nothing sent). To turn it on, take gateway.max_listeners: 0 out of "
                                    f"{gateway.CONFIG_FILE}", target)
    parse(target, arg)


def _same(a, b):
    """JSON's equality: true isn't 1."""
    return a == b and isinstance(a, bool) == isinstance(b, bool)


def _at(event, path):
    """The value at a dotted path, or raises LookupError."""
    for k in path.split("."):
        if isinstance(event, dict):
            event = event[k]
        elif isinstance(event, list) and re.fullmatch(r"[0-9]{1,6}", k):
            event = event[int(k)]
        else:
            raise LookupError(k)
    return event


def matches(event, match):
    """Whether an event has every path of match with a value it lists."""
    for path, want in match.items():
        try:
            got = _at(event, path)
        except LookupError:
            return False
        wants = want if isinstance(want, list) else [want]
        if not any(_same(g, w) for g in (got if isinstance(got, list) else [got]) for w in wants):
            return False
    return True


@contextlib.contextmanager
def slot(target):
    """One of gateway.max_listeners places, held while this process listens (a file lock, so it goes with the process
    however that ends). None free, or the state directory can't be used: refused, nothing sent (fail closed)."""
    fd = None
    try:
        os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
        for i in range(gateway.MAX_LISTENERS):
            fd = os.open(os.path.join(gateway.STATE_DIR, f"listen-{i}.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                os.close(fd)
                fd = None
    except OSError as e:
        if fd is not None:
            os.close(fd)
        policy.refuse("listen-busy", f"{gateway.PROG}: {target}: no place to listen ({type(e).__name__} in the state "
                                     "directory; refused, nothing sent)", target)
    if fd is None:
        policy.refuse("listen-busy", f"{gateway.PROG}: {target}: {gateway.MAX_LISTENERS} already listening "
                                     "(gateway.max_listeners): try again when one has ended (refused, nothing sent)",
                      target)
    try:
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def _stoppable():
    """A hang-up, Ctrl-C or stop ends the listening at once, and its audit line is still written."""
    def stop(*_):
        raise websocket.ReaderGone("stopped")
    saved = [(s, signal.signal(s, stop)) for s in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)]
    try:
        yield
    finally:
        for s, handler in saved:
            signal.signal(s, handler)


def _reader():
    """The descriptor the answer goes to, whose other end going away ends the listening; None without one."""
    try:
        return sys.stdout.fileno()
    except (OSError, ValueError):   # a test's StringIO
        return None


def skip(answer, text):
    """Count a message that isn't a JSON object, and keep the start of the first few different ones."""
    answer["skipped"] += 1
    samples = answer["skipped_samples"]
    if len(samples) < SAMPLES_MAX:
        sample = text[:SAMPLE_CHARS * 4].decode("utf-8", "replace")[:SAMPLE_CHARS]   # 4: a character's most bytes
        if sample not in samples:
            samples.append(sample)


def collect(ws, event, seconds, events, match, answer):
    """Fill answer from ws until seconds, events or the size cap: its events, seen, skipped and ended ("lost" when
    the connection ended first). ReaderGone goes through."""
    size, ws.reader = 0, _reader()
    ws.deadline = time.monotonic() + seconds
    answer["ended"] = "time"
    try:
        while True:
            text = ws.recv()
            try:
                obj = json.loads(text)
            except ValueError:   # a keep-alive that isn't JSON
                obj = None
            if not isinstance(obj, dict):
                skip(answer, text)
                continue
            got = event(obj)
            if got is None:
                continue
            answer["seen"] += 1
            if not matches(got, match):
                continue
            size += len(text)
            if size > gateway.MAX_RESPONSE:
                answer["ended"] = "size"
                return
            answer["events"].append(got)
            if len(answer["events"]) >= events:
                answer["ended"] = "events"
                return
    except http.ResponseTooLarge:   # one message over the cap: what came before it is still an answer
        answer["ended"] = "size"
    except TimeoutError as e:
        if e.errno:   # the network's (ETIMEDOUT); the deadline's has none, and ended is time already
            answer["ended"] = "lost"
    except OSError:
        answer["ended"] = "lost"


def call(env, arg, target):
    """labgate-api <target> listen '<json>': (status, Answer), or the device's refusal of the feed."""
    li = policy.TARGETS[target].listen
    msg, seconds, events, match = parse(target, arg)   # writes: too
    logged = (target, "LISTEN", li.label(msg))
    answer = Answer(events=[], ended="", seconds=0.0, seen=0, skipped=0, skipped_samples=[])
    with slot(target):
        policy.announce_call(*logged, msg=msg)
        if gateway.role("") != "admin" and policy.is_read(target, "LISTEN", "", msg):   # else it has its start line
            policy.audit("call", *logged, status="start")   # it may run for long: in the journal from the start
        began = None

        def done(status):
            took = 0.0 if began is None else round(time.monotonic() - began, 1)
            answer["seconds"] = took
            policy.audit("call", *logged, status=status, events=len(answer["events"]), seconds=took)
        with policy.no_hangup():   # after _stoppable, so the line below is always written
            try:
                with _stoppable():
                    ws, event = li.open(env, msg, time.monotonic() + SETUP_SECONDS)
                    with ws:
                        began = time.monotonic()
                        collect(ws, event, seconds, events, match, answer)
            except NotOpened as e:
                done(e.status)
                return e.status, e.out
            except (Exception, SystemExit) as e:
                done(f"error:{type(e).__name__}")
                if isinstance(e, SystemExit):
                    raise
                sys.exit(f"{gateway.PROG}: {type(e).__name__}: {e}")
            answer.lost = answer["ended"] == "lost"
            done("error:lost" if answer.lost else 200)
    if answer.lost:
        print(f"{gateway.PROG}: the connection to {target} was lost after {answer['seconds']} s: later events are "
              "missing", file=sys.stderr)
    return 200, answer


def not_opened(e):
    """NotOpened for a websocket.NotUpgraded, with the device's status."""
    return NotOpened(e.status if e.status >= 400 else 502, f"the device didn't open the feed: {e}")


def feed(url, headers, ctx, deadline):
    """Listen.open's result for a feed that's a WebSocket of its own, signed in with headers, each JSON object it sends
    an event."""
    http.warn_insecure(ctx, urlparse(url).netloc)
    try:
        return websocket.Socket(url, ctx, headers, deadline), lambda obj: obj
    except websocket.NotUpgraded as e:
        raise not_opened(e) from None
    except OSError as e:
        bad = http.not_verified(url, ctx, e)
        if bad:
            raise http.CertNotVerified(bad) from None
        raise
