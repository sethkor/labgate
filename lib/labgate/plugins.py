"""The plugin loader.

Each lib/plugins/<name>.py is a plugin: it sets PLUGIN_API (labgate.PLUGIN_API, which it was written for) and defines
register(api), which adds its targets, roles (a Role each), commands, --help lines, refusal reasons, notification
kinds, actions, check lines and settings through api. They're loaded in name order from that one fixed directory,
never from sys.path.

A plugin with a secret of its own in secrets.env names it on a line of its file, SECRET_KEYS = ("NAME", "PREFIX_"),
so no device target in labgate.yaml can be given it as its key. That line is read from the file's text before the file
is run, so it holds while the plugin is left out too, whether it fails on import, has a syntax error or is for another
PLUGIN_API. A file that can't be read or isn't trusted (its owner or mode, a link) names nothing. api.secret_key adds
names only known once register runs, kept too if register fails after it.

A plugin that can't be used is **left out alone**: its directory or file
isn't owned by the entry's owner (root on a gateway) or is writable by group or other, it isn't a plain file, it
raises (on import or in register), its PLUGIN_API isn't this core's, or it adds a name the core or an earlier plugin
has. Loading is all or nothing per plugin: what register adds is collected and kept only if register returns and every
name is free. The core and the other plugins keep working; a call that needs a left-out plugin's target or role is
refused naming it and why (the entry's job, with left_out). Leaving one out only ever removes access.

Plugins run in-process with the core's trust: the boundary is root-owned, reviewed files, not a sandbox. A plugin
imports the core's modules (labgate.policy, http, secrets, …), never labgate.cli, the entry's. Stdlib
only.
"""
import ast
import os
import re
import stat
import types

from labgate import PLUGIN_API, config
from labgate.targets import Target
from labgate.uploads import OPTIONS as UPLOAD_OPTIONS

NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")   # lib/plugins/<name>.py; install.sh pushes only a-z, 0-9 and _ names
OPTION = re.compile(r"--[a-z][a-z-]{0,30}")   # a target's own option (--box, say)
CORE_OPTIONS = {"--jq", "--max", "--raw", "--binary", "--help", "--slack-flush", "--fetch-secrets", "--actions",
                "--import-keys", *UPLOAD_OPTIONS}
CORE_KINDS = frozenset({"admin", "refused", "write"})   # the core's own group kinds, which timer_posts may name
SECRET_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,63}")        # a secrets.env key, or a prefix of some when it ends in _
# A plugin's SECRET_KEYS line: any that sets the name, then the one form it may have (a tuple or list, over lines too)
SECRET_LINE = re.compile(r"^SECRET_KEYS[ \t]*[^\w\s=:]{0,2}[=:](?!=)", re.MULTILINE)
SECRET_LIST = re.compile(r"^SECRET_KEYS[ \t]*=[ \t]*(\((?:[^()#]|#[^\n]*\n)*\)|\[(?:[^\[\]#]|#[^\n]*\n)*\])[ \t]*(?:#.*)?\r?$",
                         re.MULTILINE)
# What such a line and the lines that go on from it say, and the names in quotes there (declared_secrets)
SECRET_TEXT = re.compile(r"[^\n]*(?:\n(?:[ \t)\]}#\r][^\n]*)?(?=\n|\Z))*")
SECRET_QUOTED = re.compile(r"""["']([A-Z][A-Z0-9_]{0,63})["']""")
USAGE_CALL_MAX, USAGE_NOTE_MAX = 60, 100    # characters of a usage line's call, and of its comment
USAGE_LINES_MAX = 20                        # usage lines a plugin may add
SOURCE_MAX = 1024 * 1024                    # bytes: a plugin is a few hundred lines
WHY_MAX = 200                               # characters of a left-out plugin's reason
ONLY_MAX = 300                              # characters of a role's refusal message


class Refused(Exception):
    """A name a plugin may not add (the core's, or an earlier plugin's)."""


class Role:
    """A role a plugin adds: what a login with it (labgate-ssh <role>, its key's line) may run,
    decided by the core before anything reads secrets.env. A call is refused only[0] with the message only[1] unless
    its first word is one of commands or it's a REST call (three words or more) to one of targets.

    prefix: a word the core puts before the client's words when labgate-ssh forces this role (a role vm with prefix vm:
    `rollback 110` runs as `vm rollback 110`); any other role's call starting with it is refused <name>-role. Its one command
    (commands == {prefix: fn}) then gets every call through labgate-ssh and checks the words itself; only is the refusal
    for the rest (a run outside labgate-ssh without the prefix). commands: {first
    word: fn(args, argv) -> (status, out)}, printed as any call's answer; args are the words left once the options
    are parsed, argv all of them (the prefix included). targets: this plugin's own targets the role may call, through the core's REST path and its allowlists. reads_secrets: whether a command reads
    secrets.env, and help: False keeps the role out of help, help --json and classify (a role whose verbs are fixed:
    refused only); labgate.help lists the instance's default targets without reading secrets.env
    for a role with reads_secrets False. The commands run before the core reads secrets.env either way."""

    def __init__(self, only, prefix=None, commands=None, targets=(), reads_secrets=True, help=True):
        self.only, self.prefix = only, prefix
        self.commands, self.targets = dict(commands or {}), frozenset(targets)
        self.reads_secrets, self.help = bool(reads_secrets), bool(help)


class Api:
    """What register(api) is given. Every add is collected here, and kept only once register returns (Loaded.add)."""

    def __init__(self, name, core, taken):
        self.name, self.core, self._taken = name, core, taken
        self.targets, self.roles, self.refusal_reasons, self.group_kinds = {}, {}, set(), {}
        self.actions, self.check_lines, self.config_keys, self.timer_kinds = [], [], {}, set()
        self.prefixes, self.role_claims = set(), set()
        self.commands, self.usage_lines, self.secret_keys = {}, [], set()

    def _free(self, kind, name, mine, what=None):   # what: what messages call it, kind by default
        what = what or kind
        if not isinstance(name, str) or not NAME.fullmatch(name.replace("-", "_")):
            raise Refused(f"{what} {str(name)[:40]!r} isn't a name (a-z, 0-9, _ and -)")
        if name in self._taken[kind] or name in mine:
            raise Refused(f"{what} {name} is already the core's or another plugin's")

    def target(self, name, target):
        """A target, called as `labgate-api <name> …`: a labgate.targets.Target. Its name follows labgate.yaml's
        rule (config.TARGET_NAME), so help --json and the MCP adapter take it like any other target's."""
        if not isinstance(name, str) or not config.TARGET_NAME.fullmatch(name):
            raise Refused(f"target {str(name)[:40]!r} isn't a target name (a-z, 0-9 and -, 2 to 31 characters, "
                          "starting with a letter, as in labgate.yaml)")
        self._free("target", name, set(self.targets) | self.prefixes | set(self.commands))
        if not isinstance(target, Target):
            raise Refused(f"target {name} isn't a labgate.targets.Target")
        taken = {o for t in self.targets.values() for o in t.options} | self._taken["option"]
        for o in target.options:
            if not isinstance(o, str) or not OPTION.fullmatch(o) or o in CORE_OPTIONS or o in taken \
                    or not callable(target.options[o]):
                raise Refused(f"target {name}'s option {str(o)[:40]!r} isn't --<a-z> with a function, "
                              "or the core or another target has it")
        self.targets[name] = target

    def role(self, name, role):
        """A role labgate-ssh may pass: a Role. Its prefix becomes a word no target may take; its targets must be
        this plugin's own (checked once register returns, so a plugin may add its role first: a role is claimed even
        when register fails later); its refusal reason a short word (posted only if refusals names it). The name is
        claimed as soon as it's asked for, even if the Role is then refused, so a call with it, or a writes: rule
        naming it, is refused naming this plugin rather than failing as unknown. A prefixed role runs its prefix's
        command alone (commands == {prefix: fn}) and calls no targets."""
        if isinstance(name, str) and NAME.fullmatch(name.replace("-", "_")) and name not in self._taken["role"]:
            self.role_claims.add(name)
        self._free("role", name, self.roles)
        if not isinstance(role, Role):
            raise Refused(f"role {name} isn't a labgate.plugins.Role")
        if not (isinstance(role.only, tuple) and len(role.only) == 2 and all(isinstance(x, str) for x in role.only)
                and NAME.fullmatch(role.only[0].replace("-", "_")) and 0 < len(role.only[1].strip()) <= ONLY_MAX):
            raise Refused(f"role {name}'s only isn't (reason, message)")
        if role.prefix is not None:
            # a target or a command by that name could never be called
            self._free("target", role.prefix, set(self.targets) | set(self.commands))
            if role.prefix in self.prefixes:   # another of its own roles (an earlier plugin's is a taken target, above)
                raise Refused(f"role {name}'s prefix {role.prefix} is already another role's")
        if not all(callable(f) and isinstance(w, str) and NAME.fullmatch(w.replace("-", "_"))
                   for w, f in role.commands.items()):
            raise Refused(f"role {name}'s commands aren't {{word: function}}")
        if role.prefix is not None and (set(role.commands) != {role.prefix} or role.targets):
            raise Refused(f"role {name}'s prefix {role.prefix} needs commands {{{role.prefix}: fn}} alone, no targets")
        self.roles[name] = role
        if role.prefix is not None:
            self.prefixes.add(role.prefix)

    def command(self, word, fn):
        """A command of the plugin's own, `labgate-api <word> …`, for what isn't a call to a target (a git push, say):
        fn(args, argv, env, ts) -> the exit code. args are the words left once the options are parsed, argv all of
        them, env secrets.env, ts the enabled targets. The core's role checks and options come first; everything else
        is fn's: which roles may run it, its refusals, audit lines, posts and output. The word is one no target, role
        prefix or other command may take."""
        self._free("target", word, set(self.targets) | self.prefixes | set(self.commands), "command")
        if not callable(fn):
            raise Refused(f"command {word} isn't a function")
        self.commands[word] = fn

    def usage(self, call, note):
        """A line of the usage text (labgate-api --help), after the core's: `labgate-api <call>  # <note>`. Plain
        text: one line each, nothing unprintable, bounded."""
        for what, text, most in (("call", call, USAGE_CALL_MAX), ("note", note, USAGE_NOTE_MAX)):
            if not isinstance(text, str) or not text.strip() or not text.isprintable() or len(text) > most:
                raise Refused(f"a usage line's {what} isn't plain text of 1 to {most} characters on one line")
        if len(self.usage_lines) >= USAGE_LINES_MAX:
            raise Refused(f"it adds over {USAGE_LINES_MAX} usage lines")
        self.usage_lines.append((call, note))

    def secret_key(self, *names):
        """The plugin's own secrets.env keys (a name ending in _ is a prefix). labgate.yaml can't give a device
        target one of them, which would send the plugin's secret to that device: every call is refused until it's
        fixed. For names only known here: a SECRET_KEYS line in the file holds when the plugin fails before this."""
        self.secret_keys.update(_key_names(names))

    def refusals(self, *reasons):
        """Refusal reasons of a security kind: posted, as the core's SECURITY_REFUSALS are."""
        self.refusal_reasons.update(reasons)

    def group_kind(self, kind, icon, timer=False):
        """A notification kind for labgate-api's grouping (one post, then a summary per window), with its icon. timer: its
        events come from the actions timer too (--actions), so the summary also names the timer's log."""
        self._free("group kind", kind, self.group_kinds)
        self.group_kinds[kind] = icon
        if timer:
            self.timer_kinds.add(kind)

    def timer_posts(self, *kinds):
        """Core kinds (write, admin, refused) this plugin's actions post from the actions timer: their summaries name
        the timer's log too. A kind of the plugin's own says so with group_kind's timer."""
        for kind in kinds:
            if kind not in CORE_KINDS:
                raise Refused(f"{str(kind)[:40]!r} isn't one of the core's group kinds")
        self.timer_kinds.update(kinds)

    def action(self, target, word, every):
        """A fixed action for labgate-api --actions: `<target> <word>`, one of the plugin's own targets' commands. every: at
        most every N seconds, or f() -> [(key, seconds, prepare)] for one row per key (prepare() runs before it)."""
        if target not in self.targets or word not in self.targets[target].commands:
            raise Refused(f"action {target} {word} isn't a command of one of this plugin's targets")
        self.actions.append((target, word, every))

    def check_line(self, fn):
        """fn(env, ts) -> a line or a list of lines, printed by `labgate-api check` after the targets."""
        self.check_lines.append(fn)

    def config_key(self, name, check, default):
        """A setting under plugins.<plugin>.<name> in labgate.yaml: check is one of labgate.config's checks."""
        self.config_keys[name] = (check, default)


def _key_names(names):
    """names as a set, each a secrets.env key's name or prefix, else Refused."""
    for n in names:
        if not isinstance(n, str) or not SECRET_KEY.fullmatch(n):
            raise Refused(f"{str(n)[:40]!r} isn't a secrets.env key's name (A-Z, 0-9 and _)")
    return set(names)


def declared_secrets(source):
    """(names, why): the names a plugin's SECRET_KEYS line gives, from its text alone (nothing of it runs, and the rest
    needn't even parse), and None. When a line that sets it isn't a plain list of names (one that's computed, say, or
    has a bad name): why the plugin is left out, with each name in quotes that can still be read there, so a slip in
    the line doesn't leave those secrets unprotected."""
    lists, starts = SECRET_LIST.findall(source), list(SECRET_LINE.finditer(source))
    try:
        if len(lists) != len(starts):
            raise Refused('its SECRET_KEYS isn\'t a plain list of names on a line of its own: ("NAME", "PREFIX_")')
        out = set()
        for text in lists:
            try:
                names = ast.literal_eval(text)
            except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
                names = None
            if not isinstance(names, (tuple, list)):   # ("NAME") without its comma is a str
                raise Refused('its SECRET_KEYS isn\'t a list of names: ("NAME",), with the comma')
            out |= _key_names(names)
        return out, None
    except Refused as e:
        return {n for m in starts for n in SECRET_QUOTED.findall(SECRET_TEXT.match(source, m.start()).group())}, str(e)


class Loaded:
    """The plugins that loaded, and why each other one was left out. modules: {name: module}. left_out: {name: why}.
    claims: {target, command or role name: plugin} for what a left-out plugin is known to provide: its own name, and
    every target, command and role it added before it failed, so a call to one is refused naming the plugin, never as unknown.
    role_claims: {role: plugin}, the role names among them (each api.role a left-out plugin asked for). blind: the
    left-out plugins whose register never ran (and "*", an unreadable directory), so what they'd have added isn't
    known at all (labgate.cli's role refusal, labgate.targets.writes_for). secret_keys: the plugins' own secrets.env
    keys, a left-out plugin's too (they only ever refuse)."""

    def __init__(self):
        self.modules, self.left_out, self.claims, self.blind = {}, {}, {}, set()
        self.role_claims = {}
        self.targets, self.roles, self.refusals, self.group_kinds = {}, {}, set(), {}
        self.actions, self.check_lines, self.config_keys, self.timer_kinds = [], [], {}, set()
        self.commands, self.usage_lines, self.secret_keys = {}, [], set()

    def add(self, name, mod, api):
        self.modules[name] = mod
        self.targets.update(api.targets)
        self.roles.update(api.roles)
        self.refusals |= api.refusal_reasons
        self.group_kinds.update(api.group_kinds)
        self.timer_kinds |= api.timer_kinds
        self.actions += api.actions
        self.check_lines += api.check_lines
        self.commands.update(api.commands)
        self.usage_lines += api.usage_lines
        self.secret_keys |= api.secret_keys
        if api.config_keys:
            self.config_keys[name] = dict(api.config_keys)

    def leave_out(self, name, why, api=None):
        self.left_out[name] = why[:WHY_MAX]
        if api is None:
            self.blind.add(name)
        else:
            self.secret_keys |= api.secret_keys   # named before it failed: its secret is still in secrets.env
        for n in [name] + (list(api.targets) + list(api.commands) + sorted(api.role_claims) if api else []):
            self.claims.setdefault(n, name)
        for n in sorted(api.role_claims) if api else []:
            self.role_claims.setdefault(n, name)


def _bad_mode(st, owner, what):
    """Why a plugin's file or directory can't be trusted, or None."""
    if st.st_uid != owner:
        return f"{what} is owned by uid {st.st_uid}, not {owner}"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{what} is writable by group or other (mode {stat.S_IMODE(st.st_mode):04o})"
    return None


def _read(path, owner):
    """The plugin's source, read from the file whose owner and mode were checked (one open: no swap in between)."""
    try:   # no link followed, and no FIFO waited on: O_NONBLOCK, then fstat says what it is
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise Refused(f"its file can't be opened ({type(e).__name__}; a link isn't followed)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("isn't a plain file")
        why = _bad_mode(st, owner, "the file")
        if why:
            raise Refused(why)
        if st.st_size > SOURCE_MAX:
            raise Refused(f"is over {SOURCE_MAX} bytes")
        with os.fdopen(fd, "rb") as f:
            fd = None
            return f.read(SOURCE_MAX + 1).decode("utf-8")
    finally:
        if fd is not None:
            os.close(fd)


def load(directory, owner, core, taken):
    """Every plugin in directory, in name order (Loaded). owner: the uid each file and the directory must have (the
    entry's own). core: what a plugin sees as the module global `hl`, set only when not None (an older entry's
    late-bound handle: install.sh's swap runs an old labgate-api against this lib for a moment; plugins now import
    the core's modules instead, and cli passes None). taken: {"target": names, "role": names, "group kind": names}, the
    core's, which no plugin may add again. A missing directory is no plugins. Never raises for a plugin's fault."""
    out = Loaded()
    taken = {k: set(v) for k, v in taken.items()}
    taken.setdefault("option", set())
    try:
        st = os.lstat(directory)
        entries = sorted(os.listdir(directory))
    except FileNotFoundError:
        return out
    except OSError as e:
        out.leave_out("*", f"the plugin directory can't be read ({type(e).__name__})")
        return out
    if not stat.S_ISDIR(st.st_mode):   # a link to a directory too: the one fixed directory, never somewhere else
        dir_why = "the plugin directory isn't a plain directory"
    else:
        dir_why = _bad_mode(st, owner, "the plugin directory")
    for entry in entries:
        name, ext = os.path.splitext(entry)
        if ext != ".py" or entry.startswith((".", "_")):
            continue   # __pycache__, __init__.py and the like: no plugin's name starts with _ or. (install.sh:.py alone)
        if not NAME.fullmatch(name):
            out.leave_out(name[:32] or "?", "its file name isn't a-z, 0-9 and _")
            continue
        if dir_why:
            out.leave_out(name, dir_why)
            continue
        api = None
        try:
            source = _read(os.path.join(directory, entry), owner)
            declared, why = declared_secrets(source)
            out.secret_keys |= declared   # before it runs: they hold whatever it does next
            if why:
                raise Refused(why)
            mod = types.ModuleType(f"labgate_plugin_{name}")
            mod.__file__ = os.path.join(directory, entry)
            if core is not None:
                mod.hl = core
            exec(compile(source, mod.__file__, "exec", dont_inherit=True), mod.__dict__)
            if getattr(mod, "PLUGIN_API", None) != PLUGIN_API:
                raise Refused(f"it's for PLUGIN_API {str(getattr(mod, 'PLUGIN_API', None))[:20]}, "
                              f"this core's is {PLUGIN_API}")
            shown = set(getattr(mod, "SECRET_KEYS", ()))
            if not shown <= declared:   # set where the text above doesn't show it
                out.secret_keys |= {n for n in shown if isinstance(n, str) and SECRET_KEY.fullmatch(n)}
                raise Refused("its SECRET_KEYS isn't on a line of its own, at the line's start")
            if not callable(getattr(mod, "register", None)):
                raise Refused("it has no register(api)")
            api = Api(name, core, taken)
            mod.register(api)
            for rname, r in api.roles.items():
                if not r.targets <= set(api.targets):
                    raise Refused(f"role {rname}'s targets aren't all this plugin's own")
        except Refused as e:
            out.leave_out(name, str(e), api)
            continue
        except (Exception, SystemExit) as e:   # its own fault, whatever it is: it alone is left out
            out.leave_out(name, f"it raised {type(e).__name__}: {e}", api)
            continue
        out.add(name, mod, api)
        taken["target"] |= set(api.targets) | api.prefixes | set(api.commands)
        taken["option"] |= {o for t in api.targets.values() for o in t.options}
        taken["role"] |= set(api.roles)
        taken["group kind"] |= set(api.group_kinds)
    return out
