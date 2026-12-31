"""Property-based fuzz tests (Hypothesis) for the two parsers an attacker could shape input for: the strict labgate.yaml
loader (labgate.config) and the writes: rule matching (labgate.writes, and policy.write_refusal on top of it).

What they check is what the modules' docstrings promise:
- config.parse and config.load refuse with ConfigError, never another exception, whatever the text, bytes or
  YAML structure; a valid file loads into the settings it says.
- a writes: rule's parser raises only RuleError; a target with no writes: line refuses every write and open allows
  any; with rules that name no query: or webhook, a path with .., ., //, %, \\, a query string or a webhook segment
  is refused, so a traversal or encoded variant of an allowed path never matches; and an allowed call is one a rule
  names (its method, its fixed segments, a {name} value its match: takes, a body it allows).

Hypothesis comes from the system's python3-hypothesis in CI (ci.yml's tests-part job), like python3-yaml. Without it the
file is skipped, outside CI only. Examples per test: LABGATE_FUZZ_EXAMPLES (default 150) for a longer local run.
"""
import os
import re
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))

try:
    from hypothesis import HealthCheck, assume, given, settings
    from hypothesis import strategies as st
except ImportError:
    if os.environ.get("CI"):
        raise
    raise unittest.SkipTest("Hypothesis isn't installed (apt-get install python3-hypothesis)") from None

import yaml
from labgate import config, gateway, policy, writes
from labgate.targets import Target

FUZZ = settings(max_examples=int(os.environ.get("LABGATE_FUZZ_EXAMPLES", "150")), deadline=None, database=None,
                print_blob=True,
                suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
PATH = "/etc/labgate/labgate.yaml"   # only named in messages: parse() never opens it


def refuses_or_loads(test, text):
    """parse(text): a Config, or ConfigError naming the file. Any other exception fails the test."""
    try:
        return config.parse(text, PATH)
    except config.ConfigError as e:
        test.assertTrue(str(e).startswith(PATH), str(e))
        return None


# --- strategies ------------------------------------------------------------------------------------------------------

# Every key name the loader knows, so structured input reaches the checks past the top level
KNOWN_KEYS = sorted({"gateway", "notify", "secret_sources", "targets", "plugins", "name", "caller_role",
                     "secrets_file", "state_dir", "timezone", "certs", "hints", "max_response_mib",
                     "max_listeners", "max_listen_seconds", "max_listen_events",
                     "max_download_mib", "downloads", "query", "max_writes_per_window", "check_hour", "min_days", "log", "log_unit", "client_ssh", "admin_ssh",
                     "slack", "webhook_file", "routine_webhook_file", "alerts_label", "routine_label",
                     "webhook_source", "command", "token", "token_env", "env", "env_prefix", "env_allow", "timeout",
                     "ref_spaces", "ref_pattern", "type", "url", "writes", "keys", "site", "cert_sha256", "presets",
                     "min_tls", "rules", "ws", "method", "path", "match", "body", "values", "roles", "note", "api_key",
                     "token_id", "token_secret", "open", "none"} | set(config.TYPES))
# Values that are nearly right, or wrong in a way a check might not expect
TRICKY = ["open", "none", "true", "false", "admin", "agent", "UTC", "+01:00", "-23:59", "Europe/Berlin", "../etc",
          "/", "~/", "~/../x", "/etc/../x", "https://", "https://a", "https://[::1]:8006", "{ref}", "{name}", "{",
          "}", "{unit!r}", "{name:>9}", "a{4294967296}", "(?P<x>a)", "(", "[", "\\", "POST /x", "POST /x/{a}",
          "GET", "POST", "/x/../y", "/x//y", "/%2e%2e", "0", "00", "999", "1000", "-1", "1e3", "", " ", "\t",
          "x" * 300, "LD_PRELOAD", "OP_", "HL_TARGETS", "A_SLACK_TOKEN", "unifi-network", "home-assistant"]
keys = st.one_of(st.sampled_from(KNOWN_KEYS), st.text(max_size=12))
scalars = st.one_of(st.sampled_from(TRICKY), st.text(max_size=40), st.integers(-10, 100_000), st.booleans(),
                    st.none(), st.floats(allow_nan=False))
structures = st.recursive(scalars, lambda inner: st.one_of(st.lists(inner, max_size=4),
                                                           st.dictionaries(keys, inner, max_size=5)), max_leaves=30)
top_levels = st.dictionaries(st.sampled_from(["gateway", "notify", "secret_sources", "targets", "plugins"]),
                             structures, max_size=5)
# Text that leans on YAML's syntax characters, so the scanner and composer see more than plain words
yamlish = st.lists(st.sampled_from(list(":-[]{}#&*!|>'\"%@`?,. \n\t") + ["a", "1", "  ", "\n  - ", "gateway",
                                                                         "targets", "writes"]),
                   max_size=100).map("".join)


def nested(depth, flow):
    if flow:
        return "a: " + "[" * depth + "]" * depth + "\n"
    return "".join("  " * i + "k:\n" for i in range(depth)) + "  " * depth + "v\n"


METHODS = list(writes.METHODS)
segment_values = st.from_regex(writes.SEGMENT, fullmatch=True).filter(
    lambda s: s not in (".", "..") and s.casefold() != "webhook")
literals = st.from_regex(writes.LITERAL, fullmatch=True).filter(
    lambda s: s not in (".", "..") and s.casefold() != "webhook")
placeholder_names = st.from_regex(r"[a-z][a-z0-9_]{0,6}", fullmatch=True)
# match: patterns that are valid (no anchors, flags or groups help can't compose), and what they take
MATCH_PATTERNS = {"[0-9]+": st.from_regex(r"[0-9]{1,5}", fullmatch=True),
                  "vm-[0-9]{1,4}": st.from_regex(r"vm-[0-9]{1,4}", fullmatch=True),
                  "on|off": st.sampled_from(["on", "off"]),
                  "[a-z]+": st.from_regex(r"[a-z]{1,8}", fullmatch=True)}


@st.composite
def rule_and_call(draw):
    """(the one-rule Writes, method, a path the rule allows): a rule of fixed segments and {name}s (some narrowed by
    match:), and a path made of values each segment takes."""
    n = draw(st.integers(1, 5))
    segs, path, match = [], [], {}
    names = draw(st.lists(placeholder_names, min_size=n, max_size=n, unique=True))
    for i in range(n):
        if draw(st.booleans()):
            lit = draw(literals)
            segs.append(lit)
            path.append(lit)
        else:
            segs.append("{" + names[i] + "}")
            if draw(st.booleans()):
                pat = draw(st.sampled_from(sorted(MATCH_PATTERNS)))
                match[names[i]] = pat
                path.append(draw(MATCH_PATTERNS[pat]))
            else:
                path.append(draw(segment_values))
    method = draw(st.sampled_from(["POST", "PUT", "PATCH", "DELETE"]))
    spec = {"method": method, "path": "/" + "/".join(segs)}
    if match:
        spec["match"] = match
    r = writes.rule(spec, 1)
    return writes.resolve(writes.Spec(rules=[r]), {}, {"agent"}, "agent"), method, "/" + "/".join(path)


json_values = st.recursive(st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False),
                                     st.text(max_size=20)),
                           lambda inner: st.one_of(st.lists(inner, max_size=3),
                                                   st.dictionaries(st.text(max_size=8), inner, max_size=3)),
                           max_leaves=10)
paths = st.one_of(st.text(max_size=60), st.lists(st.one_of(segment_values, st.sampled_from(
    ["..", ".", "", "%2e%2e", "%2F", "webhook", "WebHook", "a?b=1", "a\\b", "x"])), max_size=6).map(
    lambda s: "/" + "/".join(s)))
rule_specs = st.one_of(st.text(max_size=40), st.sampled_from(TRICKY), st.dictionaries(
    st.sampled_from(sorted(writes.FULL_KEYS | {"type", "x"})), structures, max_size=6))


# --- the loader -------------------------------------------------------------------------------------------------------

class LoaderRefusesNeverCrashes(unittest.TestCase):
    @FUZZ
    @given(st.text(max_size=400))
    def test_any_text(self, text):
        refuses_or_loads(self, text)

    @FUZZ
    @given(yamlish)
    def test_yaml_syntax_soup(self, text):
        refuses_or_loads(self, text)

    @FUZZ
    @given(top_levels)
    def test_structured_but_wrong(self, doc):
        refuses_or_loads(self, yaml.safe_dump(doc, sort_keys=False))

    @FUZZ
    @given(st.dictionaries(keys, structures, max_size=4))
    def test_any_structure_at_the_top(self, doc):
        refuses_or_loads(self, yaml.safe_dump(doc, sort_keys=False))

    @FUZZ
    @given(st.binary(max_size=400))
    def test_any_bytes_through_load(self, data):
        # load() reads the file as the gateway does: a regular file, the caller's own, mode 644
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "labgate.yaml")
            with open(p, "wb") as f:
                f.write(data)
            os.chmod(p, 0o644)
            try:
                config.load(p, os.getuid())
            except config.ConfigError as e:
                self.assertTrue(str(e).startswith(p), str(e))

    @FUZZ
    @given(st.one_of(st.tuples(st.integers(0, 2000), st.just(True)), st.tuples(st.integers(0, 300), st.just(False))))
    def test_nesting_refused_past_max_depth(self, case):
        # PyYAML's composer recurses: 2000 levels raised RecursionError before MAX_DEPTH
        depth, flow = case
        levels = depth + 1 if flow else depth   # flow: the top mapping is a level too
        try:
            config.parse(nested(depth, flow), PATH)
        except config.ConfigError as e:
            # the top key is unknown, so it refuses either way: by the limit only past it
            self.assertEqual("nested more than" in str(e), levels > config.MAX_DEPTH, str(e))

    def test_deep_nesting_names_the_line(self):
        for depth, flow in ((5000, True), (200, False)):
            with self.subTest(flow=flow), self.assertRaisesRegex(config.ConfigError,
                                                                 rf"^{re.escape(PATH)}:\d+: nested more than"):
                config.parse(nested(depth, flow), PATH)

    def test_a_repeat_count_past_re_s_limit_refuses(self):
        # re.compile raises OverflowError, not re.error, for a{4294967296}: both patterns a file sets
        for text in (("secret_sources:\n  vault:\n    command: [/usr/bin/vault, '{ref}']\n"
                      "    ref_pattern: 'a{4294967296}'\n"),
                     ("targets:\n  proxmox-ve:\n    writes:\n      rules:\n"
                      "        - {method: POST, path: '/x/{n}', match: {n: 'a{4294967296}'}}\n")):
            with self.subTest(text=text), self.assertRaisesRegex(config.ConfigError, rf"^{re.escape(PATH)}:\d+: "):
                config.parse(text, PATH)


# --- valid files load as written --------------------------------------------------------------------------------------

target_names = st.from_regex(r"[a-z][a-z0-9]{1,7}(-[a-z0-9]{1,6})?", fullmatch=True)
hosts = st.one_of(st.from_regex(r"[a-z][a-z0-9-]{0,10}[a-z0-9](\.[a-z]{2,6}){0,2}", fullmatch=True),
                  st.tuples(*[st.integers(0, 255)] * 4).map(lambda t: ".".join(map(str, t))))
urls = st.tuples(hosts, st.one_of(st.none(), st.integers(1, 65535))).map(
    lambda hp: f"https://{hp[0]}" + (f":{hp[1]}" if hp[1] is not None else ""))
one_line_rules = st.tuples(st.sampled_from(METHODS), st.lists(st.one_of(literals, placeholder_names.map(
    lambda n: "{" + n + "}")), min_size=1, max_size=4, unique=True)).map(lambda mp: f"{mp[0]} /{'/'.join(mp[1])}")


@st.composite
def valid_configs(draw):
    """(the YAML document as a dict, what the loader must make of it)."""
    doc, want = {}, {}
    g = {}
    if draw(st.booleans()):
        g["name"] = want["name"] = draw(st.from_regex(config.GATEWAY_NAME, fullmatch=True))
    if draw(st.booleans()):
        role = draw(st.from_regex(config.ROLE_NAME, fullmatch=True).filter(lambda r: r != "admin"))
        g["caller_role"] = want["caller_role"] = role
    if draw(st.booleans()):
        sign, h, m = draw(st.sampled_from("+-")), draw(st.integers(0, 23)), draw(st.integers(0, 59))
        g["timezone"] = f"{sign}{h:02d}:{m:02d}"
        off = timedelta(hours=h, minutes=m)
        want["tz"] = (g["timezone"], -off if sign == "-" else off)
    if draw(st.booleans()):
        g["certs"] = {"check_hour": draw(st.integers(0, 23)), "min_days": draw(st.integers(1, 90))}
        want["certs"] = (g["certs"]["check_hour"], g["certs"]["min_days"])
    if draw(st.booleans()):
        g["max_writes_per_window"] = want["max_writes_per_window"] = draw(st.integers(0, 999))
    if draw(st.booleans()):
        g["max_response_mib"] = want["max_response_mib"] = draw(st.integers(1, 999))
    if draw(st.booleans()):
        g["max_download_mib"] = want["max_download_mib"] = draw(st.integers(0, 99999))
    if draw(st.booleans()):
        g["max_listeners"] = want["max_listeners"] = draw(st.integers(0, 20))
    if draw(st.booleans()):
        g["hints"] = {"log": "journalctl -t " + draw(st.sampled_from(["{name}", "{id}", "{name}-{id}", "x"]))}
        want["log_hint"] = g["hints"]["log"]
    if g:
        doc["gateway"] = g
    if draw(st.booleans()):
        if draw(st.booleans()):
            doc["notify"] = "none"
            want["notify"] = None
        else:
            hook = "/" + "/".join(draw(st.lists(st.from_regex(r"[a-z0-9_.-]{1,10}", fullmatch=True).filter(
                lambda s: s not in (".", "..")), min_size=1, max_size=4)))
            doc["notify"] = {"slack": {"webhook_file": hook}}
            want["notify"] = {"slack": {"webhook_file": hook, "routine_webhook_file": None}}
    if draw(st.booleans()):
        name = draw(st.from_regex(config.SOURCE_NAME, fullmatch=True))
        cmd = ["/usr/bin/" + draw(st.from_regex(r"[a-z]{1,8}", fullmatch=True)), "read", "{ref}"]
        timeout = draw(st.integers(1, 120))
        doc["secret_sources"] = {name: {"command": cmd, "timeout": timeout}}
        want["source"] = (name, tuple(cmd), timeout)
    targets, want["targets"] = {}, {}
    for name in draw(st.lists(target_names, max_size=4, unique=True)):
        ttype = draw(st.sampled_from(sorted(config.TYPES)))
        prefix = name.upper().replace("-", "_")
        assume(all(prefix + suffix not in config.RESERVED_KEYS and "SLACK" not in prefix + suffix
                   for suffix in config.TYPES[ttype]["slots"].values()))
        t = {"type": ttype}
        url = draw(st.one_of(st.none(), urls))
        if url is not None:
            t["url"] = [url] if config.TYPES[ttype]["url_list"] and draw(st.booleans()) else url
        w = draw(st.sampled_from(["absent", "open", "rules"]))
        rules = draw(st.lists(one_line_rules, min_size=1, max_size=3)) if w == "rules" else None
        if w == "open":
            t["writes"] = "open"
        elif w == "rules":
            t["writes"] = {"rules": rules}
        targets[name] = t
        want["targets"][name] = (ttype, t.get("url"), w, rules)
    if targets:
        doc["targets"] = targets
    return doc, want


class ValidFilesLoad(unittest.TestCase):
    @FUZZ
    @given(valid_configs())
    def test_round_trip(self, case):
        doc, want = case
        text = yaml.safe_dump(doc, sort_keys=False) if doc else ""
        cfg = config.parse(text, PATH)   # a ConfigError here is a valid file refused: the test fails
        self.assertEqual(cfg.name, want.get("name"))
        self.assertEqual(cfg.caller_role, want.get("caller_role", config.DEFAULTS["caller_role"]))
        tz_name, off = want.get("tz", ("UTC", timedelta(0)))
        self.assertEqual((cfg.tz_name, cfg.tz.utcoffset(None)), (tz_name, off))
        self.assertEqual((cfg.check_hour, cfg.min_days),
                         want.get("certs", (config.DEFAULTS["check_hour"], config.DEFAULTS["min_days"])))
        self.assertEqual(cfg.max_writes_per_window,
                         want.get("max_writes_per_window", config.DEFAULTS["max_writes_per_window"]))
        self.assertEqual(cfg.max_response_mib, want.get("max_response_mib", config.DEFAULTS["max_response_mib"]))
        self.assertEqual(cfg.max_download_mib, want.get("max_download_mib", config.DEFAULTS["max_download_mib"]))
        self.assertEqual(cfg.max_listeners, want.get("max_listeners", config.DEFAULTS["max_listeners"]))
        self.assertEqual(cfg.hints["log"], want.get("log_hint", config.DEFAULTS["hints"]["log"]))
        self.assertEqual(cfg.notify, want.get("notify"))
        self.assertEqual(cfg.notifier, "slack" if want.get("notify") else "none")
        if "source" in want:
            name, cmd, timeout = want["source"]
            self.assertEqual((cfg.secret_sources[name].command, cfg.secret_sources[name].timeout), (cmd, timeout))
        else:
            self.assertEqual(cfg.secret_sources, {})
        self.assertEqual(list(cfg.targets), list(want["targets"]))   # file order
        for name, (ttype, url, w, rules) in want["targets"].items():
            t = cfg.targets[name]
            self.assertEqual((t.type, t.url), (ttype, url))
            if w == "absent":
                self.assertIsNone(t.writes)
                self.assertIs(writes.resolve(t.writes, {}, {"agent"}, "agent"), writes.READ_ONLY)
            elif w == "open":
                self.assertEqual(t.writes, "open")
                self.assertIs(writes.resolve(t.writes, {}, {"agent"}, "agent"), writes.OPEN)
            else:
                self.assertEqual([(r.method, r.path) for r in t.writes.rules], [tuple(r.split()) for r in rules])


# --- writes: rules ---------------------------------------------------------------------------------------------------

class RuleParser(unittest.TestCase):
    @FUZZ
    @given(rule_specs)
    def test_rule_refuses_never_crashes(self, spec):
        try:
            r = writes.rule(spec, 7)
        except writes.RuleError as e:
            self.assertEqual(e.line, 7)
            return
        self.assertIn(r.method, writes.METHODS)
        self.assertTrue(r.path.startswith("/"))

    @FUZZ
    @given(rule_specs)
    def test_ws_rule_refuses_never_crashes(self, spec):
        try:
            writes.ws_rule(spec, 7)
        except writes.RuleError as e:
            self.assertEqual(e.line, 7)

    @FUZZ
    @given(st.text(max_size=writes.PATTERN_MAX))
    def test_any_match_pattern_refuses_never_crashes(self, pattern):
        try:
            writes.rule({"method": "POST", "path": "/x/{n}", "match": {"n": pattern}}, 3)
        except writes.RuleError as e:
            self.assertEqual(e.line, 3)


class WritesMatching(unittest.TestCase):
    @FUZZ
    @given(rule_and_call())
    def test_the_rule_allows_its_own_call(self, case):
        w, method, path = case
        self.assertIsNone(w.refusal(method, path, None, "agent"))
        # ...and only for the role, method and body it names
        self.assertIsNotNone(w.refusal(method, path, None, "other"))
        self.assertIsNotNone(w.refusal("GET" if method != "GET" else "POST", path, None, "agent"))
        self.assertIsNotNone(w.refusal(method, path, {"k": 1}, "agent"))

    @FUZZ
    @given(rule_and_call(), st.integers(0, 10), st.sampled_from(
        ["..", ".", "", "%2e%2e", "%2E%2E", "%2f", "%252e%252e", "..%2f", "webhook", "WEBHOOK", "Webhook", "a?x=1", "?",
         "a\\b", "\\..", "a%00", "%"]))
    def test_traversal_and_encoded_variants_never_match(self, case, at, bad):
        # A segment of the allowed path replaced (a {name} takes . and .., and webhook: only the guard refuses them),
        # or followed by it inside the segment, or inserted as one
        w, method, path = case
        segs = path.split("/")[1:]
        at = at % len(segs)
        variants = ["/" + "/".join(segs[:at] + [bad] + segs[at + 1:]),
                    "/" + "/".join(segs[:at] + [bad] + segs[at:])]
        if any(c in bad for c in "?%\\"):
            variants.append("/" + "/".join(segs[:at] + [segs[at] + bad] + segs[at + 1:]))
        for variant in variants:   # no subTest: Hypothesis makes it a no-op inside @given
            self.assertIsNotNone(w.refusal(method, variant, None, "agent"), variant)

    @FUZZ
    @given(rule_and_call(), st.lists(st.from_regex(writes.KEY, fullmatch=True), min_size=1, max_size=3),
           st.text(max_size=20))
    def test_a_query_has_only_the_parameters_a_rule_names(self, case, named, query):
        w, method, path = case
        w.rules[0].query = frozenset(named)
        self.assertIsNone(w.refusal(method, path + "?" + "&".join(k + "=1" for k in named), None, "agent"))
        if w.refusal(method, path + "?" + query, None, "agent") is None:
            self.assertNotIn(";", query)
            self.assertLessEqual({p.split("=", 1)[0] for p in query.split("&") if p}, set(named))
        # what the audit log may name: only names the rule lists, and none for a call it refuses
        self.assertLessEqual(set(w.named_query(method, path + "?" + query, None, "agent")), set(named))
        self.assertEqual(w.named_query(method, path + "?" + query, None, "nobody"), [])

    @FUZZ
    @given(rule_and_call(), st.text(max_size=8), paths, st.one_of(st.none(), json_values), st.text(max_size=8))
    def test_an_allowed_call_is_one_a_rule_names(self, case, method, path, body, role):
        w, _, _ = case
        why = w.refusal(method, path, body, role)
        self.assertTrue(why is None or isinstance(why, str))
        if why is not None:
            return
        self.assertTrue(path.startswith("/"))
        for bad in ("?", "%", "\\", "//"):
            self.assertNotIn(bad, path)
        segs = path.split("/")[1:]
        self.assertFalse(any(s in (".", "..") or s.casefold() == "webhook" for s in segs))
        r = w.rules[0]
        self.assertEqual((method, role, len(segs)), (r.method, "agent", len(r.segs)))
        for want, got in zip(r.segs, segs, strict=True):
            if isinstance(want, str):
                self.assertEqual(got, want)
            else:
                self.assertTrue(writes.SEGMENT.fullmatch(got))
                if want[0] in r.match:
                    self.assertTrue(r.match[want[0]].fullmatch(got))
        self.assertIsNone(body)

    @FUZZ
    @given(st.text(max_size=8), paths, st.one_of(st.none(), json_values), st.text(max_size=8), json_values)
    def test_absent_refuses_every_write_and_open_allows_any(self, method, path, body, role, msg):
        self.assertIsInstance(writes.READ_ONLY.refusal(method, path, body, role), str)
        self.assertIsInstance(writes.READ_ONLY.ws_refusal(msg, role), str)
        self.assertIsNone(writes.OPEN.refusal(method, path, body, role))
        self.assertIsNone(writes.OPEN.ws_refusal(msg, role))
        empty = writes.resolve(writes.Spec(), {}, {"agent"}, "agent")
        self.assertTrue(empty.empty)
        self.assertIsInstance(empty.refusal(method, path, body, role), str)

    @FUZZ
    @given(st.lists(st.sampled_from(["call_service", "fire_event", "x/y"]), min_size=1, max_size=3, unique=True),
           json_values, st.text(max_size=8))
    def test_ws_allowed_only_by_type_and_role(self, types, msg, role):
        w = writes.resolve(writes.Spec(ws=[writes.ws_rule(t, 1) for t in types]), {}, {"agent"}, "agent", ws=True)
        why = w.ws_refusal(msg, role)
        if why is None:
            self.assertIsInstance(msg, dict)
            self.assertIn(msg.get("type"), types)
            self.assertEqual(role, "agent")
        for t in types:
            self.assertIsNone(w.ws_refusal({"type": t, "x": msg}, "agent"))


class PolicyWriteRefusal(unittest.TestCase):
    """policy.write_refusal, as check_write asks it, run outside labgate-ssh: the caller role."""

    def setUp(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("HL_RESTRICTED", "LABGATE_RESTRICTED", "HL_ROLE", "LABGATE_ROLE")}
        # the rules are resolved for role agent: the caller role, whatever a labgate.yaml beside lib/ would say
        patches = [mock.patch.dict(os.environ, env, clear=True), mock.patch.dict(policy.TARGETS, clear=True),
                   mock.patch.object(gateway, "CALLER_ROLE", "agent")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def target(self, w):
        policy.TARGETS["dev"] = Target(None, None, None, None, get_denied=("dl",),
                                       read_posts=(r"/api/s/[A-Za-z0-9_-]+/stat/report/[A-Za-z0-9._/-]+",), writes=w)

    @FUZZ
    @given(st.one_of(st.sampled_from(METHODS + ["get", "post", "Head", "WS", "OPTIONS"]), st.text(max_size=8)), paths)
    def test_read_only_allows_reads_only(self, method, path):
        self.target(writes.READ_ONLY)
        why = policy.write_refusal("dev", method, path)
        self.assertEqual(why is None, policy.is_read("dev", method, path))
        if why is None:
            p = path.split("?", 1)[0]
            self.assertNotRegex(p, r"[%;\\#]")
            self.assertFalse(any(s.lower() == "webhook" for s in p.split("/")))
            self.assertIn(method.upper(), ("GET", "HEAD", "POST"))
        self.target(writes.OPEN)
        self.assertIsNone(policy.write_refusal("dev", method, path))

    @FUZZ
    @given(rule_and_call(), st.text(max_size=8), paths)
    def test_rules_allow_reads_and_what_they_name(self, case, method, path):
        w, rmethod, rpath = case
        self.target(w)
        self.assertIsNone(policy.write_refusal("dev", rmethod, rpath))
        why = policy.write_refusal("dev", method, path)
        if why is None and not policy.is_read("dev", method, path):
            self.assertEqual(method.upper(), rmethod)
            self.assertIsNone(w.refusal(method.upper(), path, None, "agent"))


if __name__ == "__main__":
    unittest.main()
