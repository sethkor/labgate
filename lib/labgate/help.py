"""labgate.help: `help --json` (version 1), its text form `help`, and `classify <target> <METHOD> <path>`.

What the caller's role may run on this gateway, built from the registry (policy.TARGETS: each Target's title, help,
read allowlist and writes; the plugins' roles) so it can't drift from what the gateway does. Never a URL, host name,
key name or value: a target is its name, title and rules. Role filtering: the caller role (agent by default) and admin
see every enabled target and the core's commands (admin also setkey and delkey, and posts: all); a plugin role
without a prefix sees its own targets' REST call alone, then classify and help; a role with help=False
(a narrow role with fixed verbs) is refused its role's `only`, as any word outside its verbs is. classify answers from the
gateway's own policy.is_read, the target's allowed gate and policy.write_refusal, reading no credential and sending
nothing. Both are reads: one journal line, no post (admin's post first, as every admin call does).

Not described (v1 has no shape for them): --actions, --fetch-secrets and --slack-flush (the timers'), init,
allow and --import-keys (the gateway's own admin), a writes: rule's roles, note and values (a rule is listed only
to the roles it allows; its values are checked when sent) and hass ws rules (classify takes REST words). Every
import at the top (install.sh swaps lib/ under running calls).
"""
import json, re

from labgate import __version__, config, gateway, listen, policy, writes

METHODS = list(writes.METHODS)
FORMAT, VERSION = "labgate-help", 1
# A path word as a client should send it: no space, and no leading - (a gateway older than can't take --)
PATH_PATTERN = r"(?!-)\S{1,2000}"
PATH_DESC = "relative to the API root; a leading / is added if missing; may carry a query string"
BODY_DESC = "JSON request body; none on a GET or HEAD that only reads"
NO_WEBHOOK = "no-webhook-segment"
GUARDS = ["no-percent", NO_WEBHOOK]   # policy.is_read's (no-percent per rule with read_encoded)
DOTDOT = "no-dotdot-or-double-slash"
# Any path without one of policy.ODD's characters, a . or .. segment or //
READ_PATH = r"(?:/(?![.]{1,2}(?:/|\Z))[^/;\\#]+)*/?"
EXIT = {"0": "done, HTTP status below 400",
        "1": "HTTP 400 or more (stderr: HTTP <status>), or the device couldn't be reached",
        "2": "usage",
        "3": "refused by the gateway, nothing sent (journal event=refused)",
        "5": "the call was made, but --jq failed on its answer or it isn't JSON (stderr says why): don't repeat a "
             "write",
        "255": "ssh itself failed, not the gateway"}
OPTIONS = [{"name": "jq", "flag": "--jq", "type": "string", "description": "jq filter on the JSON before printing"},
           {"name": "max", "flag": "--max", "type": "integer", "minimum": 0,
            "maximum": 999999999, "default": gateway.DEFAULT_MAX,   # the 9 digits labgate.cli takes
            "description": "truncate to N characters, 0 = no limit; stderr says when it cut"},
           {"name": "raw", "flag": "--raw", "type": "boolean", "default": False,
            "description": "no HTTP <status> line on stderr"}]
# A writes: rule's {name}: one segment as labgate.writes.SEGMENT takes it, never . or .. (Writes refuses those first)
SEG = r"(?![.]{1,2}(?:/|\Z))[A-Za-z0-9._:-]+"


_WHO = [None]   # (role name, Role or None) as cli.main decided them, set by answer for this run


def caller():
    """(role name, the plugin's Role or None): cli.main's (answer sets them), else labgate-ssh's role, or the caller role for
    a run outside it (as check_write counts one)."""
    if _WHO[0] is not None:
        return _WHO[0]
    name = gateway.role("") if gateway.restricted() else gateway.CALLER_ROLE
    return name, policy.PLUGINS.roles.get(name) if policy.PLUGINS else None


def visible(names, role, prole):
    """The enabled target names this role may call: every one for the caller role and admin, a plugin role's own
    targets (a plugin's, never a labgate.yaml target of that name) for a plugin role."""
    if prole is None:
        return list(names)
    return [n for n in names if n in prole.targets and n in policy.PLUGINS.targets and n not in gateway.CFG.targets]


def rule_path(r):
    """A labgate.writes.Rule's path as a regex the schema's rule.path takes (fullmatch): its literal segments escaped,
    each {name} one segment, narrowed by its match: pattern (a lookahead, so the segment stays one: a match pattern
    that could itself match a / is described more loosely than the gateway checks it)."""
    parts = []
    for s in r.segs:
        if isinstance(s, str):
            parts.append(re.escape(s))
        else:
            pat = r.match.get(s[0])
            parts.append(f"(?=(?:{pat.pattern})(?:/|\\Z)){SEG}" if pat else SEG)
    return "/" + "/".join(parts)


def writes_doc(w, role):
    """A device target's writes, as the schema's access.writes: announced (open, or role admin: policy.write_refusal
    lets every admin write by, whatever the rules say, and every admin call posts first), allowlist (its REST rules
    this role is in; body_keys only for a rule with body:, absent meaning no body; values aren't listed, the gateway
    checks them) or none (no REST rule for this role; a ws: rule is in write_messages). A rule with query: is in allow
    like any other, and again in allow_query with the query parameters it takes: a key of its own, since a v0.6.0
    client refuses a document whose allow rule has a key it doesn't know. A rule that spells out a
    webhook segment moves that guard onto the others (default_access)."""
    if role == "admin" or (w is not None and w.open):
        return {"mode": "announced"}
    # a rule for uploads (files:) is uploads_doc's: here a client would take it for a call with a JSON body
    rules = [r for r in (w.rules if w is not None else ()) if role in r.roles and r.files is None]
    if not rules:
        return {"mode": "none"}
    hooks = any(r.webhook for r in rules)
    allow = [dict({"methods": [r.method], "path": rule_path(r),
                   "guards": [NO_WEBHOOK, DOTDOT] if hooks and not r.webhook else [DOTDOT]},
                  **({} if r.body is None else {"body_keys": sorted(r.body)})) for r in rules]
    asks = [dict(a, query=sorted(r.query)) for a, r in zip(allow, rules, strict=True) if r.query]
    return dict({"mode": "allowlist", "allow": allow}, **({"allow_query": asks} if asks else {}))


def write_messages(verb, name, t, role, mode):
    """verb (a WebSocket one: its read_when is rules on the message) with write_messages, the message types this role's
    ws: rules allow it to send besides the reads: for listen, only a subscription's. mode "none" is said of the REST
    rules alone, so without this a client can't tell that a target with only ws: rules takes writes. A key a client
    may ignore. Left out where nothing limits the role, and on a read-only target. A rule's values: aren't said: the
    gateway checks them."""
    c = gateway.CFG.targets.get(name)   # None: a plugin's target, which has no ws: rules
    takes_ws = c is not None and "ws" in config.TYPES[c.type]
    if not takes_ws or not isinstance(verb.get("read_when"), list) or mode == "announced":
        return verb
    types = sorted({r.type for r in t.writes.ws if role in r.roles
                    and (verb["name"] != "listen" or t.listen.problem({"type": r.type}) is None)})
    return dict(verb, write_messages=types) if types or mode != "none" else verb


def downloads_doc(t, role):
    """A target's downloads for this role, as access.downloads, or None when it has none (downloads: none, or a
    plugin's target without them: then the key is left out): mode open, or allowlist with the rules this role
    is in (query: the query parameters a call may have). flag: the option that asks for a file."""
    d = t.downloads
    if d is None or d.off:
        return None
    if d.open or role == "admin":
        return {"flag": "--binary", "mode": "open"}
    rules = [{"methods": [r.method], "path": rule_path(r), "guards": [DOTDOT], "query": sorted(r.query)}
             for r in d.rules if role in r.roles]
    return {"flag": "--binary", "mode": "allowlist", "allow": rules} if rules else None


def uploads_doc(t, role):
    """The uploads this role may make to a target, as access.uploads, or None when there are none (then the key is left
    out): mode open (writes: open, or role admin), or allowlist with the files: rules this role is in. raw: one file as
    the whole body; else files, the form fields that may hold one, and body_keys, the form's text fields. flags: the
    options that send a file."""
    w = t.writes
    if not t.uploads or w is None or not w.uploads:   # off for admin too (policy.write_refusal)
        return None
    flags = {"raw": "--upload", "file": "--form-file", "field": "--form-field"}
    if w.open or role == "admin":
        return {"flags": flags, "mode": "open"}
    allow = [dict({"methods": [r.method], "path": rule_path(r), "guards": [DOTDOT], "query": sorted(r.query)},
                  **({"raw": True} if r.files == writes.RAW else
                     {"files": sorted(r.files), "body_keys": sorted(r.body or ())}))
             for r in w.rules if r.files is not None and role in r.roles]
    return {"flags": flags, "mode": "allowlist", "allow": allow} if allow else None


def default_access(t, role):
    """A device target's access: policy.is_read's rules (GET and HEAD of any READ_PATH, but a GET with one of
    get_denied's segments; each read_posts regex, guarded against .. and //) and its writes. A target with read_encoded
    (Proxmox Backup Server's task paths): no-percent moves from path_guards onto each read rule and each allowlist
    write rule (writes refuse any %), and each read_encoded regex is a GET and HEAD read rule without it, as is_read
    decides."""
    if t.reads:   # its verbs are all it takes: every REST call to it is refused, so no read rule either
        return {"methods": METHODS, "path_guards": list(GUARDS), "reads": [], "writes": {"mode": "none"}}
    if t.get_denied:
        reads = [{"methods": ["GET"], "path": READ_PATH, "deny_segments": sorted(t.get_denied)},
                 {"methods": ["HEAD"], "path": READ_PATH}]
    else:
        reads = [{"methods": ["GET", "HEAD"], "path": READ_PATH}]
    reads += [{"methods": ["POST"], "path": p, "guards": [DOTDOT]} for p in t.read_posts]
    if t.writes is None:   # a plugin's target writes: doesn't govern, without its own access entry: a write goes,
        w = {"mode": "announced"}   # posted first (write_refusal lets it by), for every role
    else:
        w = writes_doc(t.writes, role)
    guards = list(GUARDS)
    if any(NO_WEBHOOK not in r["guards"] and re.search("(?i)/webhook(/|$)", r["path"]) for r in w.get("allow", ())):
        guards.remove(NO_WEBHOOK)
        reads = [dict(r, guards=[NO_WEBHOOK] + r.get("guards", [])) for r in reads]
    if t.read_encoded:
        guards.remove("no-percent")
        reads = [dict(r, guards=["no-percent"] + r.get("guards", [])) for r in reads]
        reads += [dict(r, path=p) for p in t.read_encoded for r in (   # get_denied is for these GETs too
            [{"methods": ["GET"], "deny_segments": sorted(t.get_denied)}, {"methods": ["HEAD"]}] if t.get_denied else
            [{"methods": ["GET", "HEAD"]}])]
        if w["mode"] == "allowlist":
            w = dict(w, **{k: [dict(r, guards=["no-percent"] + r["guards"]) for r in w[k]]
                           for k in ("allow", "allow_query") if k in w})
    return {"methods": METHODS, "path_guards": guards, "reads": reads, "writes": w}


def call_verb(name, methods, description):
    return {"name": "call", "argv": [name], "effect": "depends", "read_when": "access", "output": "json", "jq": True,
            "description": description,
            "params": [{"name": "method", "type": "string", "position": 0, "required": True, "enum": list(methods)},
                       {"name": "path", "type": "string", "position": 1, "required": True,
                        "pattern": PATH_PATTERN, "description": PATH_DESC},
                       {"name": "body", "type": "json", "position": 2, "required": False,
                        "encoding": "stdin-json", "description": BODY_DESC}]}


def call_text(t):
    """A target's REST call's description, or None when it has none: its help's call, else a plain one, unless it's
    reads-only (its verbs are all it takes: Target.reads)."""
    h = t.help or {}
    if "call" in h:
        return h["call"] or None
    return None if t.reads else "REST call"


def target_doc(name, t, role, prole):
    """One target's entry: its title, access and verbs (a plugin role: its REST call only). A command that sends a
    write (help's "write_calls": {word: f() -> (method, path, body)}, udm backup) is listed only when writes: lets
    this role send it."""
    h = t.help or {}
    access = h.get("access")
    access = access(role) if callable(access) else access or default_access(t, role)
    call = call_text(t)
    files = downloads_doc(t, role) if call else None
    if files:
        access = dict(access, downloads=files)
    sends = uploads_doc(t, role) if call else None
    if sends:
        access = dict(access, uploads=sends)
    verbs = [call_verb(name, access["methods"], call)] if call else []
    if prole is None:
        calls = h.get("write_calls", {})
        listens = listen.verb(t.listen) if t.listen is not None else None
        mode = access["writes"]["mode"]
        verbs += [write_messages(dict(v, argv=[name] + list(v["argv"])), name, t, role, mode)
                  for v in (*h.get("verbs", ()), *([listens] if listens else ()))
                  if v["name"] not in calls or policy.write_refusal(name, *calls[v["name"]]()) is None]
    return {"name": name, "title": t.title or name, "access": access, "verbs": verbs}


def commands(role, prole, tnames):
    """The core's commands this role may run."""
    out = []
    if prole is None:
        out.append({"name": "check", "argv": ["check"], "params": [], "effect": "read", "output": "text",
                    "jq": False,
                    "description": "every enabled target's credential, every certificate, and SSH keys to replace"})
    out.append({"name": "classify", "argv": ["classify"], "effect": "read", "output": "json", "jq": True,
                "description": "the gateway's own verdict on a call, nothing sent: {effect, allowed, why}",
                "params": [{"name": "target", "type": "string", "position": 0, "required": True,
                            "enum": list(tnames)},
                           {"name": "method", "type": "string", "position": 1, "required": True, "enum": METHODS},
                           {"name": "path", "type": "string", "position": 2, "required": True,
                            "pattern": PATH_PATTERN}]})
    out.append({"name": "help", "argv": ["help", "--json"], "params": [], "effect": "read", "output": "json",
                "jq": True, "description": "this document"})
    if role == "admin" and prole is None:
        for word, what in (("setkey", "prompt for a key's value (hidden) and save it"),
                           ("delkey", "remove a key (asks to confirm)")):
            out.append({"name": word, "argv": [word], "effect": "write", "interactive": True, "output": "text",
                        "jq": False, "description": what,
                        "params": [{"name": "name", "type": "string", "position": 0, "required": True,
                                    "pattern": "[A-Z][A-Z0-9_]*"}]})
    return out


def document(names):
    """help --json's document for this role, names: the enabled targets (policy.enabled_targets' order)."""
    role, prole = caller()
    shown = visible(names, role, prole)
    tdocs = [target_doc(n, policy.TARGETS[n], role, prole) for n in shown]
    return {"format": FORMAT, "version": VERSION,
            "gateway": {"name": gateway.GW, "program": "labgate-api", "aliases": [], "labgate": __version__},
            "role": role, "posts": "all" if role == "admin" else "writes",
            "invocation": {"argv_prefix": [], "quoting": "shlex", "end_of_options": "--", "body_stdin_token": "@-",
                           "exit": dict(EXIT)},
            "options": [dict(o) for o in OPTIONS],
            "targets": tdocs,
            "commands": commands(role, prole, [d["name"] for d in tdocs if any(v["name"] == "call"
                                                                              for v in d["verbs"])])}


def _usage_of(verb):
    words = list(verb["argv"])
    for p in sorted((p for p in verb["params"] if "flag" in p), key=lambda p: p["name"]):
        words.append(f"[{p['flag']} <{p['name']}>]")
    for p in sorted((p for p in verb["params"] if "position" in p), key=lambda p: p["position"]):
        word = "@-" if p.get("encoding") == "stdin-json" else f"'<{p['name']}>'" if p.get("encoding") == \
            "json-word" else "<METHOD>" if p["name"] == "method" else f"<{p['name']}>"
        words.append(word if p.get("required") else f"[{word}]")
    return " ".join(words)


def text(doc):
    """help's text: the same document, for a person."""
    lines = [f"{gateway.PROG} on {doc['gateway']['name']} (labgate {doc['gateway']['labgate']}), role {doc['role']}: "
             + ("nothing is posted (notify: none): every call is in the journal only" if not policy.notifying() else
                "every call is posted first" if doc["posts"] == "all" else
                "writes are posted first, reads are in the journal only unless a plugin posts one"), ""]
    for t in doc["targets"]:
        a = t["access"]
        lines.append(f"{t['name']}: {t['title']} (writes: {a['writes']['mode']})")
        for v in t["verbs"]:
            tag = "" if v["effect"] == "depends" else f" [{v['effect']}]"
            lines.append(f"  {gateway.PROG} {_usage_of(v)}{tag}")
            lines.append(f"      {v['description']}")
            if v.get("write_messages"):
                lines.append(f"      write messages allowed: {', '.join(v['write_messages'])}")
        reads = "; ".join(f"{' '.join(r['methods'])} {'any path' if r['path'] == READ_PATH else r['path']}"
                          + (f" (no {'/'.join(r['deny_segments'])} segment)" if r.get("deny_segments") else "")
                          for r in a["reads"])
        lines.append(f"  reads: {reads}")
        asks = a["writes"].get("allow_query", [])   # in allow too, without query: listed once, with it
        plain = [{k: v for k, v in r.items() if k != "query"} for r in asks]
        for r in [r for r in a["writes"].get("allow", ()) if r not in plain] + asks:
            sent_as = "sent and posted" if set(r["methods"]) <= {"GET", "HEAD"} else "write allowed"
            lines.append(f"  {sent_as}: {' '.join(r['methods'])} {r['path']}"
                         + (f" (body keys: {', '.join(r['body_keys'])})" if r.get("body_keys") else "")
                         + (f" (query: {', '.join(r['query'])})" if r.get("query") else ""))
        sends = a.get("uploads")
        if sends and sends["mode"] == "open":
            lines.append("  uploads: any write can send a file, with --form-file or --upload")
        for r in (sends or {}).get("allow", ()):
            lines.append(f"  upload allowed: {' '.join(r['methods'])} {r['path']} "
                         + ("--upload" if r.get("raw") else f"--form-file (file fields: {', '.join(r['files'])})")
                         + (f" (form fields: {', '.join(r['body_keys'])})" if r.get("body_keys") else "")
                         + (f" (query: {', '.join(r['query'])})" if r["query"] else ""))
        files = a.get("downloads")
        if files and files["mode"] == "open":
            lines.append("  downloads: any call's answer as a file, with --binary")
        for r in (files or {}).get("allow", ()):
            lines.append(f"  downloads: {' '.join(r['methods'])} {r['path']} --binary"
                         + (f" (query: {', '.join(r['query'])})" if r["query"] else ""))
    lines.append("")
    lines.append("commands:")
    for v in doc["commands"]:
        lines.append(f"  {gateway.PROG} {_usage_of(v)}" + (" (needs a terminal: ssh -t)" if v.get("interactive")
                                                          else ""))
        lines.append(f"      {v['description']}")
    lines.append("")
    lines.append("options: " + ", ".join(f"{o['flag']}" + ("" if o["type"] == "boolean" else f" <{o['name']}>")
                                         + f" ({o['description']})" for o in doc["options"]))
    lines.append("--: ends the options, so a word after it may start with -")
    lines.append("exit: " + ", ".join(f"{k} {v}" for k, v in doc["invocation"]["exit"].items()))
    lines.append(f"The same as JSON, for a program: {gateway.PROG} help --json (format {FORMAT}, version {VERSION})")
    return "\n".join(lines)


def classify(names, target, method, path, binary=False):
    """classify's answer, {"effect", "allowed", "why"}: the gateway's own verdict on <target> <METHOD> <path>, no
    body (a write rule's body keys and values, and a plugin target's own check, are checked when the call is sent).
    binary: on the same call with --binary, which downloads: must allow as well."""
    out = _classify(names, target, method, path)
    if binary and out["allowed"]:
        why = ("a HEAD's answer has no file to download" if method.upper() == "HEAD" else
               policy.download_refusal(target, method, path if path.startswith("/") else "/" + path))
        if why:
            return dict(out, allowed=False, why=why)
    return out


def _classify(names, target, method, path):
    """classify's verdict on the call itself."""
    role, prole = caller()
    shown = visible(names, role, prole)
    t = policy.TARGETS.get(target) if target in shown else None
    m = method.upper()
    sent = path if path.startswith("/") else "/" + path
    if t is None or not call_text(t):
        return {"effect": "write", "allowed": False,
                "why": f"{policy._clean(target)[:20]} isn't a target role {role} may call here"}
    if m not in METHODS:   # refused not-allowed before the target's gate (cli.main)
        return {"effect": "write", "allowed": False, "why": f"{policy._clean(method)[:20]} isn't a method the "
                                                            f"gateway sends ({', '.join(METHODS)})"}
    why = policy.path_problem(sent)
    if why:   # for every role, as cli.main
        return {"effect": "write", "allowed": False, "why": why}
    body = writes.UNKNOWN_BODY   # no body here: the gates and rules judge the method and path, the body when sent
    try:   # the target's own gate (access, a plugin's), before writes:; a plugin's may not take a body it doesn't know
        why = t.allowed(m, sent, body) if t.allowed else None
    except Exception as e:
        return {"effect": "write", "allowed": False,
                "why": f"the target's gate failed on an unknown body ({type(e).__name__})"}
    if why:   # refused whatever is_read says (a GET with .. on access): not a read the gateway makes
        return {"effect": "write", "allowed": False, "why": why}
    admin = gateway.restricted() and role == "admin"
    told = "posted first" if policy.notifying() else "in the journal only (notify: none)"
    posted = ", " + told
    if policy.is_read(target, m, sent):
        return {"effect": "read", "allowed": True,
                "why": "on the read allowlist" + (f"; role admin's every call is {told}" if admin else
                                                  ": journal only, not posted")}
    why = policy.write_refusal(target, m, sent, body)
    if why:
        return {"effect": "write", "allowed": False, "why": why}
    return {"effect": "write", "allowed": True,
            "why": f"a write the gateway allows{posted}" + (" (role admin: every call is, and writes: doesn't limit "
                                                             "it)" if admin else "")
                   + "; its body, if any, is checked when it's sent" + (" (and whose text it edits)" if t.owner
                                                                         else "")}


def refuse_if_hidden(prole):
    """A plugin role with help=False (fixed verbs): refused its only, as any word outside its verbs is."""
    if prole is not None and not prole.help:
        policy.refuse(*prole.only)


WORD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,15}")   # cli.main's for a usage line's target=: a pasted token isn't one


def _word(w):
    """A target word as classify's journal line holds it: a target this gateway has (pve-lab), else a short word
    (cli.main's rule), else ?: a token pasted in the wrong place never lands in the journal."""
    return w if w in policy.TARGETS or WORD.fullmatch(w) else "?"


def answer(args, names, who=None, jq=None, binary=False):
    """labgate-api help [--json] and labgate-api classify <target> <METHOD> <path>: (status, out) for cli.emit (help's text a str).
    who: (role name, Role or None) as cli.main decided them (a local HL_ROLE of a plugin's role gets that plugin's
    targets alone, as its calls do). One journal line each; an admin call posts first (policy.announce_admin). jq: --jq's filter, usage with the
    text help (there's no JSON to filter). binary: classify's --binary."""
    _WHO[0] = who
    _, prole = caller()
    refuse_if_hidden(prole)
    if args[0] == "help":
        if args[1:] not in ([], ["--json"]):
            policy.refuse("usage", f"{gateway.PROG}: help takes only --json")
        if jq is not None and args[1:] != ["--json"]:
            policy.refuse("usage", f"{gateway.PROG}: --jq filters help --json, not the text help")
        policy.announce_admin("help")
        doc = document(names)
        policy.audit("call", target="help", status="done")
        return 200, (doc if args[1:] == ["--json"] else text(doc))
    if len(args) != 4:
        policy.refuse("usage", f"{gateway.PROG}: classify takes <target> <METHOD> <path>")
    _, target, method, path = args
    if method.upper() in ("WS", "LISTEN"):   # hass ws's messages: read_when in help --json; no rules in v1 (README)
        policy.refuse("usage", f"{gateway.PROG}: classify takes a REST method ({', '.join(METHODS)}); a WebSocket "
                               "or listen message's read types are help --json's read_when")
    m = method.upper() if re.fullmatch(r"[A-Za-z]{1,10}", method) else "?"
    logged = policy.path_only(path if path.startswith("/") else "/" + path)   # never a query's names, nor a webhook id
    policy.announce_admin("classify", m, logged)
    out = classify(names, target, method, path, binary)
    policy.audit("call", target="classify", method=m, path=logged,
                 status=f"{_word(target)}:{out['effect']}:{'allowed' if out['allowed'] else 'refused'}")
    return 200, out

