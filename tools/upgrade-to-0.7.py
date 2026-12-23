#!/usr/bin/env python3
"""Prepares a labgate.yaml from 0.6.0 or older for 0.7.0: prints it with the lines commented out that did nothing before
and would start to matter, so the gateway goes on allowing what it allowed:

- a writes: rule with a webhook in its path: with a {name} after it 0.7.0 refuses the file, spelled out it allows it;
- a UniFi Access target's writes: line: ignored before, it takes effect from 0.7.0.

    python3 tools/upgrade-to-0.7.py /etc/labgate/labgate.yaml > labgate-new.yaml

install.sh runs it when it replaces 0.6.0 or older. By hand (a gateway you update another way), run it from the unpacked
new release, once: it can't tell a line you add for 0.7.0 from an old one. It never changes the
file it reads. What it did goes to stderr. Exit 0: the output is ready to install; 1: it isn't (nothing is printed on
stdout), and stderr says why; 2: usage. Needs python3-yaml, as the gateway does. docs/upgrading.md has the steps.
"""

import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))

import yaml
from labgate import config

MARK = "# 0.7.0: "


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


def find(root):
    """[(first line, last line, what it is)] of what to comment out. ByHandError where a line holds something else too."""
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
    return out


def convert(text, path):
    """(the new text, [what was commented out]). ByHandError or config.ConfigError when there's no usable result."""
    try:
        root = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        config.parse(text, path, later=True)   # says what's wrong, and on which line
        raise
    lines, said = text.splitlines(keepends=True), []
    for first, last, what in find(root):
        if what.endswith("never worked before") and not re.match(r"\s*(- |writes:|rules:)", lines[first]):
            raise ByHandError(f"line {first + 1}: {what}")
        for i in range(first, last + 1):
            indent = len(lines[i]) - len(lines[i].lstrip(" "))
            lines[i] = lines[i][:indent] + MARK + lines[i][indent:]
        said.append(f"line {first + 1}" + (f" to {last + 1}" if last > first else "") + f": {what}")
    new = "".join(lines)
    config.parse(new, path, later=True)   # the new version's own loader
    return new, said


def main(argv):
    if len(argv) != 2 or argv[1].startswith("-"):
        print(f"usage: {argv[0]} <labgate.yaml> > <new file>", file=sys.stderr)
        return 2
    try:
        new, said = convert(Path(argv[1]).read_bytes().decode(), argv[1])   # bytes: its line ends are kept
    except (OSError, UnicodeDecodeError) as e:
        print(f"{argv[1]}: can't be read ({type(e).__name__})", file=sys.stderr)
        return 1
    except ByHandError as e:
        print(f"{argv[1]}: change this one by hand (docs/upgrading.md), then try again: {e}", file=sys.stderr)
        return 1
    except config.ConfigError as e:
        print(f"0.7.0 can't use this file: {e}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(new.encode())
    sys.stdout.buffer.flush()
    for s in said:
        print(f"commented out, {s}", file=sys.stderr)
    if not said:
        print("nothing to change: the output is the same file", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
