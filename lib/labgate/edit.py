"""labgate.edit: changes settings in a labgate.yaml's text, leaving every other line as it is (labgate.setup's init, run
again). PyYAML can say where a setting is but can't write a file back with its comments, so change() edits the text at
those places. After each change it reads the text again: unless that gives the old settings with exactly that change, it
raises ByHandError, so an odd layout stops init rather than losing a rule.

A setting's place is a tuple of keys: ("targets", "pve", "url"). Only the standard library and PyYAML.
"""
import json, re

import yaml

# The comments init writes itself (setup.render), taken out again when they stop being true
READ_ONLY_NOTE = "# no writes: line: read-only, every write refused"
OPEN_NOTE = "# any write, audited (and posted first with a notifier)"
UNNOTIFIED_NOTE = "# nothing posted: each write's audit line says reason=unnotified"
NO_TARGETS_NOTE = "# no targets yet: add them under targets: (packaging/config/labgate.yaml.example)"

# What may go without quotes, in a list or a { } too, where the value it replaces had none
PLAIN = re.compile(r"[A-Za-z0-9/](?:[A-Za-z0-9._/:-]*[A-Za-z0-9])?")
COLON = re.compile(r" *:")


class ByHandError(Exception):
    """A setting this can't change safely. str() names its line and the setting."""


# --- writing YAML ----------------------------------------------------------------------------------------------------

def scalar(v, plain=False):
    """One value: open and none bare, as the docs write them, and any plain word if plain; else JSON's double-quoted
    string, which is YAML's too (and BaseLoader reads every scalar as a string)."""
    return v if v in ("open", "none") or plain and PLAIN.fullmatch(v) else json.dumps(v, ensure_ascii=False)


def flow(v):
    """A value on one line: a string, a list or a mapping."""
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k}: {flow(x)}" for k, x in v.items()) + "}"
    return "[" + ", ".join(flow(x) for x in v) + "]" if isinstance(v, list) else scalar(v)


def block(key, v, indent):
    """The lines of `key: v`, a mapping's keys each on their own."""
    pad = " " * indent
    if isinstance(v, dict):
        return [f"{pad}{key}:"] + [line for k, x in v.items() for line in block(k, x, indent + 2)]
    return [f"{pad}{key}: {flow(v)}"]


def target_lines(name, settings, indent=2):
    """A new target's lines, with the comment that says what its writes: (or having none) means."""
    lines = block(name, settings, indent)
    if settings.get("writes") == "open":
        lines[-1] += f"   {OPEN_NOTE}"   # writes: is the last setting
    else:
        lines.append(" " * (indent + 2) + READ_ONLY_NOTE)
    return lines


# --- reading it ------------------------------------------------------------------------------------------------------

def _compose(text):
    try:
        return yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        raise ByHandError("the way it's laid out can't be changed safely") from None


def _plain(node):
    """A node as strings, lists and dicts. An empty mapping is "", as a key with nothing after it is."""
    if isinstance(node, yaml.MappingNode):
        return {k.value if isinstance(k, yaml.ScalarNode) else repr(_plain(k)): _plain(v) for k, v in node.value} or ""
    if isinstance(node, yaml.SequenceNode):
        return [_plain(n) for n in node.value]
    return "" if node is None else node.value


def _with(tree, keys, value):
    """_plain's tree with one setting changed (None: taken out)."""
    out = dict(tree) if isinstance(tree, dict) else {}
    if len(keys) > 1:
        out[keys[0]] = _with(out.get(keys[0], ""), keys[1:], value)
    elif value is None:
        out.pop(keys[0], None)
    else:
        out[keys[0]] = value
    return out or ""


def _entry(node, key):
    """(key's node, its value's node) in a mapping, or None."""
    items = node.value if isinstance(node, yaml.MappingNode) else ()
    return next(((k, v) for k, v in items if isinstance(k, yaml.ScalarNode) and k.value == key), None)


def last_line(node):
    """The last line that holds any of node (a block's own end mark is where the next token starts)."""
    if isinstance(node, yaml.ScalarNode) or not node.value or node.flow_style:
        first, end = node.start_mark.line, node.end_mark
        return end.line - (1 if end.column == 0 and end.line > first else 0)
    last = node.value[-1]
    return last_line(last[1] if isinstance(node, yaml.MappingNode) else last)


def _line_of(root, keys):
    """The line (from 1) of a setting, or of the nearest one above it that's there."""
    line = 1
    for key in keys:
        found = _entry(root, key)
        if found is None:
            break
        line, root = found[0].start_mark.line + 1, found[1]
    return line


# --- changing it -----------------------------------------------------------------------------------------------------

def change(text, changes):
    """text with each of changes, [(keys, value)], made in turn: value a string, a list of strings, a mapping, or None
    to take the setting out. A ByHandError names the line in text as it was given."""
    root = _compose(text)
    tree = _plain(root)
    for keys, value in changes:
        try:
            text, tree = _one(text, keys, value), _with(tree, keys, value)
            if keys[0] == "targets" and keys[2:] == ("writes",) and value == "open":
                text = _without_note(text, keys[1])
            if _plain(_compose(text)) != tree:
                raise ByHandError("the way it's laid out can't be changed safely")
        except ByHandError as e:
            raise ByHandError(f"line {_line_of(root, keys)}: {'.'.join(keys)}: {e}") from None
    return text


def _one(text, keys, value):
    parent = key = None
    node = _compose(text)
    for i, name in enumerate(keys):
        found = _entry(node, name)
        if found is None:
            if value is None:
                return text
            for k in reversed(keys[i + 1:]):   # what it would be in isn't there either
                value = {k: value}
            if node is None or isinstance(node, yaml.MappingNode):
                return _add(text, node, keys[:i], name, value)
            return _replace(text, parent, key, node, {name: value})   # a key with nothing after it yet
        parent, (key, node) = node, found
    return _drop(text, parent, key, node) if value is None else _replace(text, parent, key, node, value)


def _cut(text, start, end, new=""):
    return text[:start] + new + text[end:]


def _insert(text, n, new):
    """The lines new put before line n (from 0; past the last: at the end), with the file's own line ends."""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    if n > len(lines):   # after a `? key` with no value, PyYAML's marks are past the end
        raise ByHandError("the way it's laid out can't be changed safely")
    if n and not lines[n - 1].endswith(("\n", "\r")):
        lines[n - 1] += nl
    return "".join(lines[:n] + [line + nl for line in new] + lines[n:])


def _without(text, first, last):
    """text without its lines first to last (from 0, both included)."""
    lines = text.splitlines(keepends=True)
    return "".join(lines[:first] + lines[last + 1:])


def _without_note(text, target):
    """text without the read-only comment init wrote anywhere under target, which has writes: open now."""
    key = _entry(_entry(_compose(text), "targets")[1], target)[0].start_mark
    lines = text.splitlines()
    for i in range(key.line + 1, len(lines)):
        if lines[i].strip() == READ_ONLY_NOTE:
            return _without(text, i, i)
        if lines[i].strip() and len(lines[i]) - len(lines[i].lstrip(" ")) <= key.column:   # what's after it
            break
    return text


def _add(text, node, above, key, value):
    """A key that isn't in the mapping node yet (None: the file has no settings), after its last one."""
    if node is not None and node.flow_style:
        at = node.value[-1][1].end_mark.index if node.value else node.start_mark.index + 1
        return _cut(text, at, at, f"{', ' if node.value else ''}{key}: {flow(value)}")
    if not above:
        return _add_section(text, node, key, value)
    lines, indent, n = text.splitlines(), node.start_mark.column, last_line(node) + 1
    for i in range(n, len(lines)):   # a deeper comment, after blank lines too, is about what's above it
        if re.match(rf" {{{indent + 1},}}#", lines[i]):
            n = i + 1
        elif lines[i].strip():
            break
    if above == ("targets",):
        return _insert(text, n, target_lines(key, value, indent))
    return _insert(text, n, block(key, value, indent))


def _add_section(text, root, key, value):
    """A top-level section. targets: goes last; another goes first, above the comments over the first one there."""
    lines = text.splitlines()
    if key == "targets":
        new = ["targets:"] + [line for name, t in value.items() for line in target_lines(name, t)]
        for i, line in enumerate(lines):
            if line.strip() == NO_TARGETS_NOTE:
                return _insert(_without(text, i, i), i, new)
        return _insert(text, len(lines), ([""] if lines else []) + new)
    if root is None:
        return _insert(text, len(lines), ([""] if lines else []) + block(key, value, 0))
    n = root.start_mark.line
    while n and lines[n - 1].startswith("#"):
        n -= 1
    return _insert(text, n, block(key, value, 0) + [""])


def _drop(text, parent, key, value):
    if parent.flow_style or text.splitlines()[key.start_mark.line][:key.start_mark.column].strip():
        raise ByHandError("it shares its line with other settings")
    return _without(text, key.start_mark.line, max(key.end_mark.line, last_line(value)))


def _replace(text, parent, key, old, value):
    start, end = old.start_mark.index, old.end_mark.index
    if isinstance(old, yaml.ScalarNode) and old.style in ("|", ">"):
        raise ByHandError("its value is a block of text")
    if isinstance(value, dict) and not parent.flow_style:   # its keys go on lines of their own
        if not isinstance(old, yaml.ScalarNode) or not key.end_mark.line == old.start_mark.line == old.end_mark.line:
            raise ByHandError("the way it's laid out can't be changed safely")
        rest = text[end:].splitlines()[0] if text[end:] else ""
        end += len(rest) if rest.strip() == UNNOTIFIED_NOTE else 0
        text = _cut(text, len(text[:start].rstrip(" ")), end)
        return _insert(text, key.end_mark.line + 1,
                       [line for k, v in value.items() for line in block(k, v, key.start_mark.column + 2)])
    if isinstance(old, yaml.ScalarNode):
        new = scalar(value, plain=not old.style and old.value != "") if isinstance(value, str) else flow(value)
        return _cut(text, start, end, (" " if text[start - 1:start] == ":" else "") + new)
    first, last = old.start_mark.line, last_line(old)
    held = text[start:end] if old.flow_style else "".join(text.splitlines(keepends=True)[first:last + 1])
    if isinstance(old, yaml.SequenceNode) and isinstance(value, list) and len(value) >= len(old.value) > 0:
        had = [item.value for item in old.value]
        if "#" in held and any(v != was and v in had for v, was in zip(value, had, strict=False)):
            raise ByHandError("its comments would end up beside the wrong items")
        return _replace_items(text, old, value)
    if isinstance(value, list) and "#" in held:   # with writes: the comments go with the rules they're about
        raise ByHandError("its comments would be lost")
    if old.flow_style:
        return _cut(text, start, end, flow(value))
    colon = COLON.match(text, key.end_mark.index)
    if not colon or first == key.end_mark.line:
        raise ByHandError("the way it's laid out can't be changed safely")
    return _cut(_without(text, first, last), colon.end(), colon.end(), f" {flow(value)}")


def _replace_items(text, old, value):
    """A list with as many items or more: only the ones that differ change, and new ones go at the end."""
    more = value[len(old.value):]
    if more and old.flow_style:
        at = old.value[-1].end_mark.index
        text = _cut(text, at, at, "".join(f", {scalar(v)}" for v in more))
    elif more:
        text = _insert(text, last_line(old) + 1, [f"{' ' * old.start_mark.column}- {scalar(v)}" for v in more])
    for item, v in reversed(list(zip(old.value, value, strict=False))):
        if item.value == v:
            continue
        if item.style in ("|", ">"):
            raise ByHandError("its value is a block of text")
        text = _cut(text, item.start_mark.index, item.end_mark.index, scalar(v, plain=not item.style))
    return text
