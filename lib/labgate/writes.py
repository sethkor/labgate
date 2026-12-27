"""labgate.writes: the device write allowlist, labgate.yaml's per-target writes:.

A device target's writes: is one of
- absent: read-only, every write refused (the default);
- open: any write (audited, and posted first with a notifier);
- a list of presets, or a mapping of presets:, rules: and (a target with a WebSocket method, home-assistant) ws:.
A preset is a named rule set its target module ships (PRESETS), which never widens once released. A rule is
one line, "METHOD /path/{name}/…", or the full form {method, path, match, query, body, files, values, roles, note}; a ws rule is a message type, or {type, values, roles,
note}. Reads never come here (policy.is_read decides them); admin isn't limited (policy.check_write).

- {name} is one whole path segment of [A-Za-z0-9._:-], narrowed by match: {name: <pattern>} (an anchored full match).
- With rules, a path with .., ., //, % or \\, or a query string with ;, is refused before any rule is looked at. A
  webhook segment is allowed only by a rule that spells it out, and everything after it (a webhook's id says what it
  sets off, so no {name} takes one). A match: pattern has no inline flags, lookarounds, inner anchors, backreferences,
  named groups or conditionals (help lists the path as one regex); a leading ^ or trailing $ is dropped.
- query: the query parameters a call may have, by name (absent: no query string at all); their values aren't checked.
  None may be a body: key too: Proxmox VE takes the query's value over the body's, which would get round values:.
- body: the top-level JSON keys a body may have (absent: no body at all). values: {key: <pattern>}, a key that must
  be there and whose value (a string, number or true/false, as JSON writes it) fully matches.
- files: the rule is for an upload (labgate.uploads) and nothing else: raw, one file as the whole body; or the form
  fields that may hold a file, at least one of which the call sends. The form's text fields are checked by body: and
  values:, as JSON keys are, and a file's field in values: is checked against the file's name. Absent: no upload, so a
  rule never allows one by accident. What's in a file isn't checked.
- roles: the roles a rule allows (absent: the gateway's caller role).

downloads: (which files --binary may return) is here too: absent or open, none, or rules: of the same shape, without
body: and values: (DownloadRule, Downloads).

Stdlib only, nothing from labgate: config.py parses with it, the target modules resolve with it. Every import at the
top (install.sh swaps lib/ under running calls).
"""
import copy, json, re

from labgate import uploads

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
SEGMENT = re.compile(r"[A-Za-z0-9._:-]+")               # what a {name} takes from a request path
LITERAL = re.compile(r"[A-Za-z0-9._:~@+=,-]+")          # a fixed segment in a rule's path
PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,31})\}")
KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")       # a body key, or a WebSocket message's
WS_TYPE = re.compile(r"[a-z_][a-z0-9_/]{0,63}")
ROLE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
PRESET = re.compile(r"[a-z][a-z0-9_-]{0,31}")   # a preset's name (vm-power)
PATTERN_MAX = 200
PATH_MAX = 400   # characters of a rule's path
FULL_KEYS = {"method", "path", "match", "query", "body", "files", "values", "roles", "note"}
RAW = "raw"   # files: raw
# The body of a call whose body isn't known yet: classify's (labgate.help), and one still on stdin (cli.refuse_early).
# Rule.refusal and Writes.refusal then check the method, path and role only; the body and values: are checked when it's
# sent.
UNKNOWN_BODY = object()
# What a match: pattern may not hold: help lists a rule's path as one regex with each {name}'s pattern inside
# it, so a pattern must mean the same there: no inline flags, anchors (^, $, \A, \Z), backreferences or named groups
_MATCH_BANNED = ("inline flags (?…)", "anchors inside it (^, $, \\A, \\Z, \\z, \\b, \\B)",
                 "backreferences, named groups or conditionals", "lookarounds ((?=, (?!, (?<=, (?<!)")
WS_KEYS = {"type", "values", "roles", "note"}
DOWNLOAD_KEYS = {"method", "path", "match", "query", "roles", "note"}


class RuleError(ValueError):
    """A rule, preset or writes: value that can't be used. line: labgate.yaml's line, or None (a module's preset)."""

    def __init__(self, text, line=None):
        super().__init__(text)
        self.line = line


def _pattern(v, what):
    if not isinstance(v, str) or not v or len(v) > PATTERN_MAX:
        raise RuleError(f"{what}: a pattern of 1 to {PATTERN_MAX} characters")
    try:
        return re.compile(v)
    except (re.error, OverflowError) as e:   # OverflowError: a repeat count past re's limit (a{4294967296})
        raise RuleError(f"{what}: not a pattern Python reads ({e})") from None


def _values(spec, keys, what):
    """{key: compiled pattern} from a values: mapping; keys, when given, is the body: list every key must be in."""
    if spec is None:
        return {}
    if not isinstance(spec, dict):
        raise RuleError(f"{what}.values: a mapping of key: pattern")
    out = {}
    for k, v in spec.items():
        if not isinstance(k, str) or not KEY.fullmatch(k):
            raise RuleError(f"{what}.values: {str(k)[:40]!r} isn't a key's name")
        if keys is not None and k not in keys:
            raise RuleError(f"{what}.values.{k}: not in body: (a key values: narrows must be one the body may have)")
        out[k] = _pattern(v, f"{what}.values.{k}")
    return out


def _roles(spec, what):
    if spec is None:
        return None
    items = [spec] if isinstance(spec, str) else spec
    if not isinstance(items, list) or not items or not all(isinstance(r, str) and ROLE.fullmatch(r) for r in items):
        raise RuleError(f"{what}.roles: a role's name, or a list of them")
    return frozenset(items)


def _note(spec, what):
    if spec is None:
        return ""
    if not isinstance(spec, str) or len(spec) > 200 or re.search(r"[\x00-\x1f\x7f]", spec):
        raise RuleError(f"{what}.note: one line of text, at most 200 characters")
    return spec


def _value_text(v):
    """A JSON value as values: matches it: a string as it is, a number or true/false as JSON writes it; else None."""
    if isinstance(v, str):
        return v
    if isinstance(v, (bool, int, float)):
        return json.dumps(v)
    return None


def _values_refusal(obj, values):
    for k, p in values.items():
        text = _value_text(obj.get(k)) if k in obj else None
        if text is None or not p.fullmatch(text):
            return f"{k} isn't a value the rule allows" if k in obj else f"no {k}, which the rule needs"
    return None


def _strip_ends(v):
    """A match: pattern without a leading ^ or a trailing (unescaped) $: a rule's {name} is fully matched anyway, so
    they mean nothing there (help lists the pattern inside the rule's path regex, where they would)."""
    if v.startswith("^"):
        v = v[1:]
    if v.endswith("$") and (len(v) - len(v.rstrip("$")) == 1) and (len(v[:-1]) - len(v[:-1].rstrip("\\"))) % 2 == 0:
        v = v[:-1]
    return v


def _match_problem(v):
    """Why a match: pattern can't be composed into help's path regex (_MATCH_BANNED), or None, so the composed regex
    means what a fullmatch of the one segment does. Outside a character class: (? followed by a flag letter, P, ( or a
    lookaround, ^ or $, \\A, \\Z, \\z, \\b, \\B, \\<digit>."""
    i, in_class = 0, False
    while i < len(v):
        c = v[i]
        if c == "\\":
            nxt = v[i + 1:i + 2]
            if not in_class and (nxt in ("A", "Z", "z", "b", "B") or nxt.isdigit()):
                return _MATCH_BANNED[2] if nxt.isdigit() else _MATCH_BANNED[1]
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
            i += 1
            if v[i:i + 1] == "^":
                i += 1
            if v[i:i + 1] == "]":   # a ] first in a class is a literal
                i += 1
            continue
        elif c in "^$":
            return _MATCH_BANNED[1]
        elif v.startswith("(?", i) and v[i + 2:i + 3] and v[i + 2] in "aiLmsux-":
            return _MATCH_BANNED[0]
        elif v.startswith("(?P", i) or v.startswith("(?(", i):
            return _MATCH_BANNED[2]
        elif v.startswith(("(?=", "(?!", "(?<=", "(?<!"), i):
            return _MATCH_BANNED[3]
        i += 1
    return None


class Rule:
    """One REST rule: method, segs (each a literal string, or (name,) for a {name}), match {name: pattern}, query (the
    query parameters a call may have; empty: no query string), body (None: no body; else the keys a body may have),
    files (None: no upload; RAW; else the form fields that may hold a file), values {key: pattern}, roles (None until resolve() fills in the caller role), note, line."""

    def __init__(self, method, path, match=None, query=None, body=None, values=None, roles=None, note=None, line=None,
                 where="rule", files=None):
        self.line = line
        if not isinstance(method, str) or method not in METHODS:
            raise RuleError(f"{where}: the method is one of {', '.join(METHODS)}, in capitals", line)
        if not isinstance(path, str) or not path.startswith("/") or len(path) > PATH_MAX:
            raise RuleError(f"{where}: the path starts with / (relative to the target's API root)", line)
        segs, names = [], []
        for s in path.split("/")[1:]:
            m = PLACEHOLDER.fullmatch(s)
            if m:
                if m.group(1) in names:
                    raise RuleError(f"{where}: {{{m.group(1)}}} twice in the path", line)
                names.append(m.group(1))
                segs.append((m.group(1),))
            elif LITERAL.fullmatch(s) and s not in (".", ".."):
                segs.append(s)
            else:
                raise RuleError(f"{where}: path segment {s[:40]!r}: letters, digits and ._:~@+=,- or one whole "
                                "{name} (no //, .., % or a trailing /; query: is for a query string)", line)
        self.method, self.path, self.segs = method, path, tuple(segs)
        try:
            if match is not None and not isinstance(match, dict):
                raise RuleError(f"{where}.match: a mapping of name: pattern")
            self.match = {}
            for k, v in (match or {}).items():
                if k not in names:
                    raise RuleError(f"{where}.match.{str(k)[:40]}: not a {{name}} in the path")
                if isinstance(v, str):
                    stripped = _strip_ends(v)
                    if v and not stripped:   # "$", "^$": only an anchor
                        raise RuleError(f"{where}.match.{k}: {v!r} is only an anchor (a {{name}} is fully matched "
                                        "anyway): give the pattern the segment must match")
                    v = stripped
                self.match[k] = _pattern(v, f"{where}.match.{k}")
                why = _match_problem(v)
                if why:
                    raise RuleError(f"{where}.match.{k}: no {why} (the pattern is matched against the whole "
                                    "segment as it is)")
            if query is not None and (not isinstance(query, list) or
                                      not all(isinstance(k, str) and KEY.fullmatch(k) for k in query)):
                raise RuleError(f"{where}.query: a list of the query parameters a call may have")
            self.query = frozenset(query or ())
            if body is not None and (not isinstance(body, list) or
                                     not all(isinstance(k, str) and KEY.fullmatch(k) for k in body)):
                raise RuleError(f"{where}.body: a list of the top-level keys a body may have")
            self.body = None if body is None else frozenset(body)
            self.files = self._files(files, where)
            keys = self.body or frozenset()
            if self.files and self.files != RAW:
                if keys & self.files:
                    raise RuleError(f"{where}.files: {min(keys & self.files)} is in body: too: name it in one of "
                                    "them")
                keys |= self.files
            both = sorted(self.query & keys)
            if both:
                raise RuleError(f"{where}.query: {both[0]} is in {'body' if both[0] in (self.body or ()) else 'files'}: "
                                "too (a device may take the query's value over the body's, which values: doesn't "
                                "check): name it in one of them")
            if values is not None and body is None and (self.files is None or self.files == RAW):
                raise RuleError(f"{where}.values: needs a body: list (without one the call has no body)")
            self.values = _values(values, keys, where)
            self.roles = _roles(roles, where)
            self.note = _note(note, where)
        except RuleError as e:
            raise RuleError(str(e), line) from None

    def _files(self, files, where):
        if files is None:
            return None
        if self.method not in uploads.METHODS:
            raise RuleError(f"{where}.files: only a {', '.join(uploads.METHODS)} sends a file")
        if files == RAW:
            if self.body is not None:
                raise RuleError(f"{where}.files: raw is the whole body, so the rule can't have a body: list")
            return RAW
        if not isinstance(files, list) or not files or not all(isinstance(k, str) and KEY.fullmatch(k) for k in files):
            raise RuleError(f"{where}.files: raw, or a list of the form fields that may hold a file")
        return frozenset(files)

    def _upload_refusal(self, body):
        """refusal's last part when the call sends a file or the rule is for one."""
        if self.files is None:
            return "the rule allows no file (files:)"
        if not isinstance(body, uploads.Upload):
            return "the rule is for sending a file (files:), and the call sends none"
        if body.raw != (self.files == RAW):
            return ("the rule takes a form's file (--form-file), not a raw body" if body.raw else
                    "the rule takes a file as the whole body (--upload), not a form")
        if body.raw:
            ctype = body.files[0].ctype
            return (f"the rule takes a file, and --upload-type {ctype} is for parameters, which it can't check"
                    if re.fullmatch(uploads.PARAMS, ctype) else None)
        named = {f.field: f.name for f in body.files}
        extra = sorted(set(named) - self.files)
        if extra:
            return f"file field {extra[0][:40]} isn't one the rule allows (files:)"
        extra = sorted(set(body.fields) - (self.body or frozenset()))
        if extra:
            return f"form field {extra[0][:40]} isn't one the rule allows (body:)"
        return _values_refusal({**body.fields, **named}, self.values)

    @property
    def webhook(self):
        """Whether the path has a webhook segment, spelled out."""
        return any(isinstance(s, str) and s.casefold() == "webhook" for s in self.segs)

    def query_refusal(self, names):
        """None when a call may have these query parameters, else why not."""
        extra = sorted(set(names) - self.query)
        return f"query parameter {extra[0][:40]} isn't one the rule allows (query:)" if extra else None

    def refusal(self, method, segs, body, role):
        """None when this rule allows the call (segs: the request path's segments, already checked), else why not."""
        if method != self.method or len(segs) != len(self.segs):
            return "no rule"
        pairs = list(zip(self.segs, segs, strict=True))
        if any(isinstance(want, str) and want != got for want, got in pairs):   # the fixed segments first: no rule
            return "no rule"
        for want, got in pairs:
            if not isinstance(want, str) and (not SEGMENT.fullmatch(got) or
                                              (want[0] in self.match and not self.match[want[0]].fullmatch(got))):
                return f"{{{want[0]}}} isn't a value the rule allows"
        if role not in self.roles:
            return f"role {role or '?'} isn't one the rule allows"
        if body is UNKNOWN_BODY:   # classify: the body is checked when the call is sent
            return None
        if self.files is not None or isinstance(body, uploads.Upload):
            return self._upload_refusal(body)
        if self.body is None:
            return None if body is None else "the rule allows no body"
        if body is None:   # no body has no keys: allowed, unless values: needs one
            body = {}
        if not isinstance(body, dict):
            return "the rule takes a JSON object as the body"
        extra = sorted(set(body) - self.body)
        if extra:
            return f"body key {extra[0][:40]} isn't one the rule allows"
        return _values_refusal(body, self.values)


class DownloadRule(Rule):
    """One downloads: rule: a Rule's method, path, match, query, roles and note. It never looks at a body: whether a POST
    may be sent at all is the read allowlist's and writes:'s to say, before this."""

    def __init__(self, method, path, match=None, query=None, roles=None, note=None, line=None, where="rule"):
        super().__init__(method, path, match=match, query=query, roles=roles, note=note, line=line, where=where)
        if method == "HEAD":
            raise RuleError(f"{where}: a HEAD's answer has no file to download", line)

    def download_refusal(self, method, segs, names, role):
        """None when this rule allows the download (names: the call's query parameters), else why not."""
        return self.refusal(method, segs, UNKNOWN_BODY, role) or self.query_refusal(names)


class WsRule:
    """One WebSocket rule (home-assistant): type, values {key: pattern} (every other key of the message goes as it is),
    roles, note, line."""

    def __init__(self, type, values=None, roles=None, note=None, line=None, where="ws rule"):
        self.line = line
        if not isinstance(type, str) or not WS_TYPE.fullmatch(type):
            raise RuleError(f"{where}: a message type, lower-case (call_service)", line)
        try:
            self.type, self.values = type, _values(values, None, where)
            if "type" in self.values or "id" in self.values:
                raise RuleError(f"{where}.values: type and id aren't values a rule narrows")
            self.roles, self.note = _roles(roles, where), _note(note, where)
        except RuleError as e:
            raise RuleError(str(e), line) from None

    def refusal(self, msg, role):
        if msg.get("type") != self.type:
            return "no rule"
        if role not in self.roles:
            return f"role {role or '?'} isn't one the rule allows"
        return _values_refusal(msg, self.values)


def rule(spec, line=None, where="rule"):
    """A Rule from a one-line string ("POST /path/{name}") or a full-form dict."""
    r = _write_rule(spec, line, where)
    if r.webhook:
        after = r.segs[next(i for i, s in enumerate(r.segs) if isinstance(s, str) and s.casefold() == "webhook"):]
        if not all(isinstance(s, str) for s in after):
            raise RuleError(f"{where}: no {{name}} after a webhook segment: spell the webhook's id out (it says what "
                            "the call sets off)", line)
    return r


def _write_rule(spec, line, where):
    if isinstance(spec, str):
        parts = spec.split()
        if len(parts) != 2:
            raise RuleError(f"{where}: one line is METHOD /path (the full form for more)", line)
        return Rule(parts[0], parts[1], line=line, where=where)
    if not isinstance(spec, dict):
        raise RuleError(f"{where}: METHOD /path, or a mapping with method: and path:", line)
    unknown = sorted(set(spec) - FULL_KEYS)
    if unknown:
        raise RuleError(f"{where}: unknown key {unknown[0][:40]} (known: {', '.join(sorted(FULL_KEYS))})", line)
    if "method" not in spec or "path" not in spec:
        raise RuleError(f"{where}: the full form needs method: and path:", line)
    return Rule(line=line, where=where, **spec)


def download_rule(spec, line=None, where="rule"):
    """A DownloadRule from a one-line string ("GET /path/{name}") or a full-form dict."""
    if isinstance(spec, str):
        parts = spec.split()
        if len(parts) != 2:
            raise RuleError(f"{where}: one line is METHOD /path (the full form for more)", line)
        return DownloadRule(parts[0], parts[1], line=line, where=where)
    if not isinstance(spec, dict):
        raise RuleError(f"{where}: METHOD /path, or a mapping with method: and path:", line)
    unknown = sorted(set(spec) - DOWNLOAD_KEYS)
    if unknown:
        raise RuleError(f"{where}: unknown key {unknown[0][:40]} (known: {', '.join(sorted(DOWNLOAD_KEYS))})", line)
    if "method" not in spec or "path" not in spec:
        raise RuleError(f"{where}: the full form needs method: and path:", line)
    return DownloadRule(line=line, where=where, **spec)


def ws_rule(spec, line=None, where="ws rule"):
    """A WsRule from a message type or a {type, values, roles, note} dict."""
    if isinstance(spec, str):
        return WsRule(spec, line=line, where=where)
    if not isinstance(spec, dict) or "type" not in spec:
        raise RuleError(f"{where}: a message type, or a mapping with type:", line)
    unknown = sorted(set(spec) - WS_KEYS)
    if unknown:
        raise RuleError(f"{where}: unknown key {unknown[0][:40]} (known: {', '.join(sorted(WS_KEYS))})", line)
    return WsRule(line=line, where=where, **spec)


class Spec:
    """writes: as labgate.yaml gives it, before its presets are looked up: presets [(name, line)], rules [Rule], ws
    [WsRule], line (the writes: line)."""

    def __init__(self, presets=(), rules=(), ws=(), line=None):
        self.presets, self.rules, self.ws, self.line = list(presets), list(rules), list(ws), line


def _query_names(query):
    """A query string's parameter names, each once, in the order they're sent (an encoded name is one no rule lists)."""
    return list(dict.fromkeys(p.split("=", 1)[0] for p in query.split("&") if p))


class Writes:
    """A target's resolved allowlist: open (any write), or rules and ws rules, each with its roles filled in."""

    def __init__(self, open=False, rules=(), ws=(), empty=False):
        self.open, self.rules, self.ws = open, tuple(rules), tuple(ws)
        self.empty = empty   # a writes: line whose presets and rules come to nothing: read-only too
        self.uploads = open or any(r.files is not None for r in self.rules)   # whether any upload may go at all

    def refusal(self, method, path, body, role):
        """None when a REST write may go, else why not (one short clause; the caller names the call)."""
        if self.open:
            return None
        if not self.rules and not self.ws:
            return EMPTY if self.empty else "the target is read-only (no writes: line)"
        asks = "?" in path
        path, _, query = path.partition("?")
        if "%" in path or "\\" in path or "//" in path or ";" in query:   # some servers split a query at ; too
            return "no %, \\ or // in a write's path, nor ; in its query string"
        segs = path.split("/")[1:] if path.startswith("/") else None
        if segs is None or any(s in (".", "..") for s in segs):
            return "no . or .. in a write's path"
        rules = self.rules
        hooks = [i for i, s in enumerate(segs) if s.casefold() == "webhook"]
        if hooks:   # only a rule that spells the segment out: a {name} never takes one
            rules = [r for r in rules if len(r.segs) == len(segs) and all(r.segs[i] == segs[i] for i in hooks)]
            if not rules:
                return "a webhook's path needs a rule that spells it out"
        names = _query_names(query)
        why = [r.refusal(method, segs, body, role) or
               ("the rule allows no query string (query:)" if asks and not r.query else r.query_refusal(names))
               for r in rules]
        return None if None in why else next((w for w in why if w != "no rule"), "no rule in writes: allows it")

    def named_query(self, method, path, body, role):
        """The query parameter names an allowed write's audit line and post may show: those of a call a rule allows, so
        each is one the rule lists in query:. Empty with open, or for a call no rule allows: there the names are the
        caller's own text."""
        if self.open or self.refusal(method, path, body, role) is not None:
            return []
        return _query_names(path.partition("?")[2])

    def ws_refusal(self, msg, role):
        """None when a WebSocket message may go, else why not."""
        if self.open:
            return None
        if not self.rules and not self.ws:
            return EMPTY if self.empty else "the target is read-only (no writes: line)"
        if not isinstance(msg, dict):
            return "a WebSocket message is a JSON object"
        why = [r.refusal(msg, role) for r in self.ws]
        return None if None in why else next((w for w in why if w != "no rule"), "no ws rule in writes: allows it")


class Downloads:
    """A target's resolved downloads: open (any file: no downloads: line, or open), rules, or neither (off: downloads:
    none, or one that lists no rule), when nobody can download, role admin included."""

    def __init__(self, open=False, rules=()):
        self.open, self.rules = open, tuple(rules)
        self.off = not self.open and not self.rules

    def refusal(self, method, path, role):
        """None when a call may return a file, else why not (one short clause; the caller names the call)."""
        if self.off:
            return ("downloads are off here: its downloads: line is none or lists no rule. Take the line out to allow "
                    "files")
        if self.open:
            return None
        path, _, query = path.partition("?")
        if "%" in path or "\\" in path or "//" in path or ";" in query:   # some servers split a query at ; too
            return "no %, \\ or // in a download's path, nor ; in its query string"
        segs = path.split("/")[1:] if path.startswith("/") else None
        if segs is None or any(s in (".", "..") for s in segs):
            return "no . or .. in a download's path"
        names = _query_names(query)
        why = [r.download_refusal(method, segs, names, role) for r in self.rules]
        return None if None in why else next((w for w in why if w != "no rule"), (
            "no rule in downloads: allows it (add one, or take the downloads: line out to allow any file)"))


EMPTY = "writes: allows nothing here (its presets and rules come to no rule), so the target is read-only"
READ_ONLY = Writes()
OPEN = Writes(open=True)
DOWNLOADS_OFF = Downloads()
DOWNLOADS_OPEN = Downloads(open=True)


def _fill_roles(rules, roles, caller_role, where, setting):
    """Copies of rules (the Spec's own stay as loaded) with caller_role where a rule names no role; RuleError for role
    admin (setting:, writes or downloads, doesn't limit it) or one that isn't in roles (None: any name)."""
    rules = [copy.copy(r) for r in rules]
    for r in rules:
        if r.roles is None:
            r.roles = frozenset({caller_role})
        if "admin" in r.roles:
            raise RuleError(f"{where}: role admin isn't limited by {setting}: (leave it out)", r.line)
        bad = sorted(r.roles - set(roles)) if roles is not None else []
        if bad:
            raise RuleError(f"{where}: role {bad[0]} isn't one this gateway has ({', '.join(sorted(roles))})", r.line)
    return rules


def resolve_downloads(downloads, roles, caller_role, where="downloads"):
    """A target's Downloads from config.Target.downloads (None, "open", "none" or a Spec); roles and caller_role as
    resolve's. No line is open: files work with nothing to set, within what its reads and writes: allow."""
    if downloads is None or downloads == "open":
        return DOWNLOADS_OPEN
    if downloads == "none":
        return DOWNLOADS_OFF
    return Downloads(rules=_fill_roles(downloads.rules, roles, caller_role, where, "downloads"))


def resolve(writes, presets, roles, caller_role, where="writes", ws=False):
    """A target's Writes from config.Target.writes (None, "open" or a Spec), its module's PRESETS ({name: {"rules":
    [spec, …], "ws": [spec, …], "note": what it allows, for allow suggest}}) and the roles that
    exist (roles; admin isn't one a rule names: it isn't limited;
    None: any name, while a plugin that may have added one is left out).
    ws: whether the target takes WebSocket rules. A rule without roles: gets caller_role. RuleError (with the line)
    for an unknown preset or role."""
    if writes is None:
        return READ_ONLY
    if writes == "open":
        return OPEN
    rules, wss = list(writes.rules), list(writes.ws)
    for name, line in writes.presets:
        if name not in presets:
            raise RuleError(f"{where}: no preset {name[:40]!r} for this target (it has: "
                            f"{', '.join(sorted(presets)) or 'none yet'})", line)
        p = presets[name]
        rules += [rule(s, line, f"{where} preset {name}") for s in p.get("rules", ())]
        wss += [ws_rule(s, line, f"{where} preset {name}") for s in p.get("ws", ())]
    if wss and not ws:
        raise RuleError(f"{where}: ws rules are for a target with a WebSocket method (home-assistant)", writes.line)
    rules, wss = (_fill_roles(rs, roles, caller_role, where, "writes") for rs in (rules, wss))
    return Writes(rules=rules, ws=wss, empty=not rules and not wss)
