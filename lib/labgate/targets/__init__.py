"""Targets: each thing labgate-api talks to is one Target, the core's devices one module per type
(targets/<type>.py) and each plugin's through api.target (labgate.plugins). Everything target-specific lives in it:
where it is, how it authenticates, its TLS context, its `check` probe, its part of the read allowlist and its extra
verbs. labgate.cli's main() and check(), policy.is_read() and the certificate check are generic over the enabled
ones. The registry itself is labgate.policy's TARGETS (policy reads it, and this package needs policy). Stdlib only;
every import at the top (install.sh swaps lib/ under running calls).
"""
import sys
from collections.abc import Mapping

from labgate import config, gateway, policy, secrets, writes
from labgate import listen as listening   # Target's own word is listen


class SignInFailed(Exception):
    """A target whose API has no key of its own to send (Frigate, Protect's private API) couldn't be signed in to, so its call isn't sent. Raised
    by its auth; the text is shown to the caller, so it never holds a credential or the device's own words."""


class NoUserName(SignInFailed):
    """No sign-in was tried: secrets.env has no user name for it."""


class Target:
    """One target. base, auth and ctx take the env (secrets.env) and return the base URL (or a list of URLs, tried
    in order), the auth headers (signing in first, if it must: SignInFailed) and the ssl context.
    probe: check's (method, path). unwrap: the answer's "data".
    Read allowlist (is_read): get_denied, path segments whose GET is a write; read_posts, POST paths (fullmatch
    regexes, no query string) that are reads; read_encoded, GET and HEAD paths (fullmatch regexes, no query string)
    that are reads although they hold a %, which makes any other path a write; ws_read(msg), the WS read check for a
    target with a WS method.
    commands: {word: f(word, ts) -> (status, out)} for `labgate-api <target> <word>` (exactly two words); methods:
    {method: f(env, arg) -> (status, out)} for `labgate-api <target> <method> <arg>` (method in any case, not REST).
    allowed(method, path, body): None when a REST call may go, else why not (refused before any credential is read
    or anything sent); None for a target that takes any call (the devices: role claude's writes post instead).
    body is labgate.writes.UNKNOWN_BODY from classify (labgate.help): the body isn't known, so a gate checks
    the method and path only and leaves the body to the call itself (a plugin target's own check).
    opt_in: enabled only where named (HL_TARGETS or the instance's TARGETS), never by "every target".
    owner(conn, method, path, body): the second check, once credentials are read (conn is connect()'s tuple): None
    when the call may go, else why not (refused before the call itself is sent; it may make its own reads).
    probe_fn(env): check's line for a target that isn't REST (a plugin's IMAP target, say), in place of probe; reads: every method in
    methods and word in commands is a read (journal only, never a Slack post), for a target that has no writes.
    pin: the SHA-256 its certificate must have, for one that can't verify by chain and name (access; frigate, if
    set; pinned_tls): None, not pinned; "", pinned but no pin set, so every connection is refused.
    needs: a key it's enabled only with (enabled_targets): a target whose credential arrives after the deploy.
    options: {"--name": f(value, args)}, options of this target's that take a value (--box, say): labgate-api's parser
    knows them, and calls each f once per run, with None when it wasn't given (so f also resets the run's state).
    precheck(args): run on a call to this target before its credentials are read; refuses (exits) or returns.
    words(args, ts) -> (status, out): for a target whose calls are its own words, any number of them (a plugin's aws):
    every `labgate-api <target> …` call but one of its commands goes to it whole (the words once the options are
    parsed, its name first; a -- the parser took is gone, so it checks every word alike), after precheck and before
    any REST handling, which it never gets. It checks every word itself and reads its own credentials; the core's role, allowed
    and writes gates don't run for it, so it checks the caller's role itself too.
    writes: the device write allowlist (labgate.writes.Writes, from labgate.yaml's writes: by writes_for), checked by
    policy.check_write before anything is read or sent; None for a target it doesn't govern (a plugin's
    keep their rules in allowed).
    downloads: which calls may return a file (--binary; labgate.writes.Downloads, from labgate.yaml's downloads: by
    downloads_for, set by labgate.cli), checked by policy.check_download. None: none may (a plugin's target, unless it
    sets one).
    uploads: whether a call may send a file (labgate.uploads): True for labgate.yaml's targets (labgate.cli), whose
    writes: then decides. False for a plugin's unless it sets it, since its allowed and owner then get an
    uploads.Upload as the body, which a check written for JSON wouldn't know. help lists them only where writes: is
    labgate's (Target.writes); another target says so in its own help.
    listen: how its events are listened to (a labgate.listen.Listen), which adds its method listen; None: it has none.
    login: a second way in, for the calls it takes (labgate.session.LocalUser): they go with its session, never with
    auth's key, and every other call with auth's alone. None: it has none.
    title and help: what help --json says of it (labgate.help): title, a few words (its
    type's, never a URL or host); help, {"call": the REST call's description (absent: no REST call),
    "verbs": [the schema's verb entries for its commands and methods, argv after the target's name], "hidden":
    {word: why a command or method isn't listed} (the timer's), "access": the access entry, or f(role) -> it, for a
    target whose allowed gate the default (is_read's rules and writes) doesn't describe}."""
    def __init__(self, base, auth, ctx, probe, unwrap=False, get_denied=(), read_posts=(), ws_read=None,
                 commands=None, methods=None, allowed=None, opt_in=False, owner=None, probe_fn=None, reads=False,
                 pin=None, needs=None, options=None, precheck=None, writes=None, title="", help=None, words=None,
                 read_encoded=(), downloads=None, uploads=False, listen=None, login=None):
        self.base, self.auth, self.ctx, self.probe, self.unwrap, self.pin = base, auth, ctx, probe, unwrap, pin
        self.needs = needs
        self.probe_fn, self.reads = probe_fn, reads
        self.get_denied, self.read_posts, self.ws_read = frozenset(get_denied), tuple(read_posts), ws_read
        self.read_encoded = tuple(read_encoded)
        self.commands, self.methods = dict(commands or {}), dict(methods or {})
        self.allowed, self.opt_in, self.owner = allowed, opt_in, owner
        self.options, self.precheck, self.words = dict(options or {}), precheck, words
        self.writes, self.downloads, self.uploads = writes, downloads, uploads
        self.listen, self.login = listen, login
        if listen is not None:
            self.methods["listen"] = lambda env, arg: listening.call(env, arg, listen.target)
        self.title, self.help = title, dict(help or {})

    def connect(self, env):
        """(base, headers, unwrap, ctx), the arguments rest() takes first."""
        return self.base(env), self.auth(env), self.unwrap, self.ctx(env)


def _known_roles():
    """(the roles a rule may name but admin, whether any other name loads too): writes_for's docstring."""
    p = policy.PLUGINS
    return (policy.ROLES | set(p.role_claims if p else ())) - {"admin"}, p is not None and bool(p.blind)


def downloads_for(t):
    """The Downloads for labgate.yaml's entry t (a config.Target): absent is open, any file; none is off.
    writes.RuleError and the roles as writes_for's."""
    known, blind = _known_roles()
    d = writes.resolve_downloads(t.downloads, None if blind else known, gateway.CALLER_ROLE,
                                 f"targets.{t.name}.downloads")
    unknown = {n for r in d.rules for n in r.roles} - known
    if unknown:
        policy.UNKNOWN_DOWNLOAD_ROLES[t.name] = unknown
    return d


def writes_for(t, presets):
    """The Writes for labgate.yaml's entry t (a config.Target), its type module's PRESETS looked up: absent is
    read-only, open any write. writes.RuleError (with labgate.yaml's line) for a preset the module hasn't or a role
    the gateway hasn't: labgate.cli then refuses every call. The roles are the core's and the loaded plugins' (cli
    makes the targets once lib/plugins/ has loaded), and the role names a left-out plugin claimed (a rule for
    its role grants nothing while it's out, and a left-out plugin never fails every call). While a plugin whose
    register never ran is out (PLUGINS.blind: what it would have added isn't known) any name loads, and the ones
    nothing has are kept in policy.UNKNOWN_RULE_ROLES for check's warning."""
    known, blind = _known_roles()
    w = writes.resolve(t.writes, presets, None if blind else known, gateway.CALLER_ROLE,
                       f"targets.{t.name}.writes", ws="ws" in config.TYPES[t.type])
    unknown = {n for r in w.rules + w.ws for n in r.roles} - known
    if unknown:
        policy.UNKNOWN_RULE_ROLES[t.name] = unknown
    return w


def device_url(name):
    """A device's URL: labgate.yaml's targets.<name>.url (a list joined with spaces: pve's nodes), its only source.
    A <NAME>_URL in secrets.env is ignored, never read (setkey and delkey refuse the
    name), so a URL changes only where labgate.yaml does. Every URL https (checked here as well as by config.URL at load, so no type module can forget). No url, or one that isn't https: the
    call can't go, an exit (every call fails on it: Connections works out every base first), before any credential
    is read."""
    t = gateway.CFG.targets.get(name)
    if t is None or not t.urls:
        sys.exit(f"{gateway.PROG}: {name} has no url in {gateway.CONFIG_FILE}")
    url = " ".join(t.urls)
    for u in url.split() or [""]:
        if not u.startswith("https://"):
            sys.exit(f"{gateway.PROG}: targets.{name}.url must be https:// (got {policy._clean(u)[:80]}); a device's "
                     "credential must not cross the LAN in clear")
    return url


def connections(env):
    """{name: (base, headers, unwrap, ctx)} for every enabled target, in TARGETS order (Connections)."""
    return Connections(env, policy.enabled_targets(env))


class Connections(Mapping):
    """The enabled targets, each connected (Target.connect: its URL, credentials and TLS context) only when it's first
    looked up, then kept. So a call reads only its own target's credentials, and a secret-refs key the boot fetch
    didn't give stops only the targets that use it (SecretUnavailable from the lookup). Iteration and `in` never connect;
    the base URLs are worked out at once, so a URL labgate-api refuses still stops every call."""

    def __init__(self, env, names):
        self.env, self.names, self._done = env, list(names), {}
        for name in self.names:   # each base URL now, as before backend: a target without a usable url
            policy.TARGETS[name].base(env)   # fails every call, not only its own (no credential is read for a URL)

    def __getitem__(self, name):
        if name not in self.names:
            raise KeyError(name)
        if name not in self._done:
            self._done[name] = policy.TARGETS[name].connect(self.env)
        return self._done[name]

    def __contains__(self, name):
        return name in self.names

    def __iter__(self):
        return iter(self.names)

    def __len__(self):
        return len(self.names)


def connect(ts, name, login=None):
    """ts[name] (login: the target's Target.login, for a call it takes, and its session instead), or the call refused
    before anything is sent when a credential the boot fetch should have given isn't there (fail closed; posted as a security refusal, secret-unavailable), or when it can't be signed in to (an
    error, exit 1, in the journal as the sign-in it was)."""
    try:
        return ts[name] if login is None else login.connect(ts.env)
    except secrets.SecretUnavailable as e:
        policy.refuse("secret-unavailable", f"{gateway.PROG}: {name}: {e} (refused, nothing sent)", name)
    except SignInFailed as e:
        policy.audit("call", name, "POST", login.LOGIN if login else "/login", status=f"error:{type(e).__name__}")
        sys.exit(f"{gateway.PROG}: {name}: {e} (the call itself wasn't sent)")
