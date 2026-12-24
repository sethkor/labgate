#!/usr/bin/env python3
"""Takes a labgate.yaml through what changed since an older labgate, one step per version that needs one.
A step runs only if the version being replaced is older than the step's, and the new one isn't. It does one of two:

- convert: comments out lines that would start to matter, so the gateway goes on allowing what it allowed. A step only
  says which lines; commenting out is all that can be done to them, so choose lines that can only take permissions away;
- tell: changes nothing, and names the targets a change affects.

The convert steps run first, oldest first, then the tell steps.

    python3 tools/upgrade-config.py --from 0.6.0 /etc/labgate/labgate.yaml > labgate-new.yaml

install.sh runs it whenever it replaces another version. By hand (a gateway you update another way), run it from the
unpacked new release, once, with the version you had: it can't tell a line you added since from an old one. It never
changes the file it reads. What it did goes to stderr. Exit 0: the output is ready to install; 1: it isn't (nothing is
printed on stdout), and stderr says why; 2: usage. With --given (install.sh --config) it only warns, and prints no file.
Needs python3-yaml, as the gateway does. docs/upgrading.md has the steps.

A new step: a function here, a line in STEPS, its tests in tests/test_upgrade_config.py, and docs/upgrading.md.
"""

import argparse
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))

import yaml
from labgate import __version__, config
from labgate.writes import RAW


class ByHandError(Exception):
    """A line this can't comment out without touching another setting."""


def entries(node):
    """{key: (its node, its value's node)} of a mapping, or {} for anything else. A key set twice is refused, as the
    loader does: with only one of the two commented out, the file would load with the other."""
    out = {}
    for k, v in node.value if isinstance(node, yaml.MappingNode) else ():
        if k.value in out:
            raise ByHandError(f"line {k.start_mark.line + 1}: {k.value} is set twice")
        out[k.value] = (k, v)
    return out


def last_line(node):
    """The last line that holds any of node (a block's own end mark is where the next token starts)."""
    if isinstance(node, yaml.ScalarNode) or not node.value or node.flow_style:
        return node.end_mark.line - (1 if node.end_mark.column == 0 and node.end_mark.line > node.start_mark.line else 0)
    last = node.value[-1]
    return last_line(last[1] if isinstance(node, yaml.MappingNode) else last)


def rule_path(item):
    """A rule's path: the one-line form's second word, or the full form's path:."""
    if isinstance(item, yaml.ScalarNode):
        return (item.value.split() + ["", ""])[1]
    path = entries(item).get("path")
    return path[1].value if path and isinstance(path[1], yaml.ScalarNode) else ""


def whole(key, value, what, parent):
    """What to comment out for a key and all of its value."""
    if parent.flow_style:
        raise ByHandError(f"line {key.start_mark.line + 1}: {what}")
    return key.start_mark.line, max(key.end_mark.line, last_line(value)), what


def ignored_before_0_7(root, lines):
    """0.7.0, convert. Lines that did nothing before it:
    - a writes: rule with a webhook in its path: with a {name} after it 0.7.0 refuses the file, spelled out it works;
    - a UniFi Access target's writes: line: ignored before, it takes effect from 0.7.0."""
    out = []
    top = entries(root).get("targets")
    for name, (_, target) in entries(top[1] if top else None).items():
        settings = entries(target)
        if "writes" not in settings:
            continue
        key, writes = settings["writes"]
        typ = settings["type"][1].value if "type" in settings else name
        where = f"targets.{name}.writes"
        if typ == "unifi-access":
            out.append(whole(key, writes, f"{where}: it was ignored before, and could now unlock doors", target))
            continue
        parts = entries(writes)
        rules = parts.get("rules")
        if not rules or not isinstance(rules[1], yaml.SequenceNode):
            continue
        items = rules[1].value
        hooks = [i for i in items if any(s.casefold() == "webhook" for s in rule_path(i).split("/"))]
        what = f"{where}: a webhook rule, which never worked before"
        if hooks and len(hooks) == len(items):   # nothing would be left in the list
            alone = len(parts) == 1
            out.append(whole(*((key, writes) if alone else rules), what, target if alone else writes))
        elif hooks and rules[1].flow_style:
            raise ByHandError(f"line {hooks[0].start_mark.line + 1}: {what}")
        else:
            out += [(i.start_mark.line, last_line(i), what) for i in hooks]
    for first, _, what in out:
        if what.endswith("never worked before") and not re.match(r"\s*(- |writes:|rules:)", lines[first]):
            raise ByHandError(f"line {first + 1}: {what}")
    return out


def open_sends_files(cfg):
    """0.8.0, tell. writes: open allows any write, and from 0.8.0 a write can send a file."""
    names = [name for name, t in cfg.targets.items() if t.writes == "open"]
    return [f"`writes: open` now also allows sending files: {', '.join(names)}"] if names else []


def allows_dl(rule):
    """Whether a writes: rule can allow a GET under UniFi Network's /proxy/network/dl/, where its backup files are."""
    want = ("proxy", "network", "dl")
    return rule.method == "GET" and len(rule.segs) > len(want) and all(
        seg.lower() == w if isinstance(seg, str) else seg[0] not in rule.match or rule.match[seg[0]].fullmatch(w)
        for seg, w in zip(rule.segs, want, strict=False))


def files_are_returned(cfg):
    """0.11.0, tell. A target without a downloads: line returned no files; now it's as with open."""
    # without a url it's switched off
    on = {name: t for name, t in cfg.targets.items() if t.url and t.downloads is None}
    said = "your agent can now fetch files, such as camera pictures (`downloads: none` on a target turns it off): "
    out = [said + ", ".join(on)] if on else []
    backups = [name for name, t in on.items() if t.type == "unifi-network" and t.writes == "open"]
    if backups:
        out.append("`writes: open` now also allows fetching the console's backup file, which holds its secrets: "
                   + ", ".join(backups))
    ruled = [name for name, t in on.items() if t.type == "unifi-network" and t.writes not in (None, "open")
             and any(allows_dl(r) for r in t.writes.rules)]
    if ruled:
        out.append("a `writes:` rule that allows a /proxy/network/dl/ path now also allows fetching the console's backup "
                   "file, which holds its secrets: " + ", ".join(ruled))
    return out


def raw_targets(targets):
    """The targets with a files: raw rule."""
    return [name for name, t in targets.items()
            if t.writes not in (None, "open") and any(r.files == RAW for r in t.writes.rules)]


def raw_refuses_parameters(cfg):
    """0.9.0, tell. A files: raw rule refuses the content types a device reads parameters from."""
    names = raw_targets(cfg.targets)
    return [f"rules with `files: raw` now refuse JSON and form content types: {', '.join(names)}"] if names else []


def raw_refuses_older_json(cfg):
    """0.10.0, tell. The older names of JSON's content types too."""
    names = raw_targets(cfg.targets)
    said = "rules with `files: raw` now also refuse x-json and ndjson content types: "
    return [said + ", ".join(names)] if names else []


def listening_is_on(cfg):
    """0.11.0, tell. New: an agent can listen to these devices' events, unless gateway.max_listeners is 0. Home
    Assistant's sensitive ones are writes, which writes: open allows, or a ws: rule for a subscription."""
    names = [name for name, t in cfg.targets.items() if t.type in ("home-assistant", "unifi-access", "unifi-protect")]
    said = "your agent can now listen to events as they happen (`max_listeners: 0` turns it off): "
    hass = {name: cfg.targets[name].writes for name in names if cfg.targets[name].type == "home-assistant"}
    opened = [name for name, w in hass.items() if w == "open"]
    ruled = [name for name, w in hass.items() if w not in (None, "open")
             and any(r.type in ("subscribe_events", "subscribe_trigger") for r in w.ws)]
    more = "now also allows listening to every Home Assistant event, codes in them included: "
    return ([said + ", ".join(names)] if names else []) + (
        ["`writes: open` " + more + ", ".join(opened)] if opened else []) + (
        ["a `ws:` rule for subscribe_events or subscribe_trigger now allows listening, to events with codes in them "
         "too: " + ", ".join(ruled)] if ruled else [])


def notifications_are_reads(cfg):
    """0.11.0, tell. Listing Home Assistant's notifications was a write; now it's a read. Not said where writes: allowed
    the caller role it already: open or a ws: rule, as no version before 0.11.0 had a preset. A rule without roles: is
    for the caller role (r.roles is still None here: the target's module fills it in)."""
    def allowed(w):
        return w == "open" or w is not None and any(
            r.type == "persistent_notification/get" and not r.values and (r.roles is None or cfg.caller_role in r.roles)
            for r in w.ws)
    names = [name for name, t in cfg.targets.items() if t.type == "home-assistant" and t.url and not allowed(t.writes)]
    said = "your agent can now list Home Assistant's notifications, which can hold codes, such as HomeKit's for pairing: "
    return [said + ", ".join(names)] if names else []


# (version, kind, function), oldest first. convert: f(root node, lines) -> [(first line, last line, what it is)] to
# comment out, or ByHandError where a line holds something else too. tell: f(config.Config) -> [what to say].
STEPS = (
    ("0.7.0", "convert", ignored_before_0_7),
    ("0.8.0", "tell", open_sends_files),
    ("0.9.0", "tell", raw_refuses_parameters),
    ("0.10.0", "tell", raw_refuses_older_json),
    ("0.11.0", "tell", listening_is_on),
    ("0.11.0", "tell", notifications_are_reads),
    ("0.11.0", "tell", files_are_returned),
)


def version(text):
    """X.Y.Z as numbers, which compare as versions do (0.10.0 is after 0.9.0)."""
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", text):
        raise argparse.ArgumentTypeError(f"not a version (X.Y.Z): {text[:40]}")
    return tuple(int(n) for n in text.split("."))


def comment_out(text, path, ver, find):
    """(text with what find names commented out, [what that was])."""
    try:
        root = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        config.parse(text, path, later=True)   # says what's wrong, and on which line
        raise
    lines, said = text.splitlines(keepends=True), []
    for first, last, what in find(root, list(lines)):
        for i in range(first, last + 1):
            indent = len(lines[i]) - len(lines[i].lstrip(" "))
            lines[i] = f"{lines[i][:indent]}# {ver}: {lines[i][indent:]}"
        said.append(f"line {first + 1}" + (f" to {last + 1}" if last > first else "") + f": {what}")
    return "".join(lines), said


def upgrade(text, path, old, new, given=False):
    """(the new text, [what to say]) after the steps that are due: every convert first, so the new version's loader only
    sees the finished file, then every tell. given: the text stays as it is, and what a convert step would have
    commented out is a warning. ByHandError or config.ConfigError when there's no usable result."""
    due, said = [s for s in STEPS if old < version(s[0]) <= new], []
    for ver, _, step in (s for s in due if s[1] == "convert"):
        if given:
            try:
                found = comment_out(text, path, ver, step)[1]
            except ByHandError as e:
                found = [str(e)]
            said += [f"warning: {path} is used as you gave it, and this matters from {ver} on: {f}" for f in found]
        else:
            text, found = comment_out(text, path, ver, step)
            said += [f"commented out, {f}" for f in found]
    cfg = config.parse(text, path, later=True)   # the new version's own loader
    for _, _, step in (s for s in due if s[1] == "tell"):   # a target a convert step made read-only isn't named
        said += [f"note: {s} (docs/upgrading.md)" for s in step(cfg)]
    return text, said


def main(argv):
    ap = argparse.ArgumentParser(prog=argv[0], description="Prepares an older labgate.yaml for this version.")
    ap.add_argument("--from", dest="old", type=version, required=True, metavar="X.Y.Z", help="the version you had")
    ap.add_argument("--to", dest="new", type=version, default=__version__, metavar="X.Y.Z",
                    help="default: this release")
    ap.add_argument("--given", action="store_true", help="only warn; print no file")
    ap.add_argument("file", metavar="labgate.yaml")
    args = ap.parse_args(argv[1:])
    new = ".".join(str(n) for n in args.new)
    try:
        before = Path(args.file).read_bytes().decode()   # bytes: its line ends are kept
        text, said = upgrade(before, args.file, args.old, args.new, args.given)
    except (OSError, UnicodeDecodeError) as e:
        print(f"{args.file}: can't be read ({type(e).__name__})", file=sys.stderr)
        return 1
    except ByHandError as e:
        print(f"{args.file}: change this one by hand (docs/upgrading.md), then try again: {e}", file=sys.stderr)
        return 1
    except config.ConfigError as e:
        print(f"{new} can't use this file: {e}", file=sys.stderr)
        return 1
    if not args.given:
        sys.stdout.buffer.write(text.encode())
        sys.stdout.buffer.flush()
    for s in said:
        print(s, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
