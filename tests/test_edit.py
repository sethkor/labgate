"""lib/labgate/edit.py: each kind of change to a labgate.yaml, in the layouts people write: only the lines it's about
change, comments stay, and a layout it can't change safely is refused with its line. Needs python3-yaml."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from labgate import config, edit

URL = ("targets", "pve", "url")
WRITES = ("targets", "pve", "writes")
NEW = {"type": "home-assistant", "url": "https://h.example"}
NEW_LINES = ('  hass:\n    type: "home-assistant"\n    url: "https://h.example"\n'
             f"    {edit.READ_ONLY_NOTE}\n")


def pve(body):
    return "targets:\n  pve:   # nodes\n    type: proxmox-ve\n" + body


class Case(unittest.TestCase):
    def gives(self, text, changes, want):
        got = edit.change(text, changes)
        self.assertEqual(got, want)
        config.parse(got, "new.yaml")

    def by_hand(self, text, changes, line):
        with self.assertRaises(edit.ByHandError) as e:
            edit.change(text, changes)
        self.assertTrue(str(e.exception).startswith(f"line {line}: "), str(e.exception))


class Values(Case):
    def test_nothing(self):
        text = pve("    url: https://a.example   # x")
        self.gives(text, [], text)

    def test_quotes_stay_as_they_were(self):
        for old, new in (("https://a.example:8006", "https://b.example"), ("'https://a.example'", '"https://b.example"'),
                         ('"https://a.example"', '"https://b.example"')):
            self.gives(pve(f"    url: {old}   # x\n"), [(URL, "https://b.example")], pve(f"    url: {new}   # x\n"))

    def test_one_url_to_several(self):
        self.gives(pve("    url: https://a.example\n"), [(URL, ["https://a.example", "https://b.example"])],
                   pve('    url: ["https://a.example", "https://b.example"]\n'))

    def test_list_of_urls(self):
        two = ["https://a.example", "https://c.example"]
        self.gives(pve("    url:\n      - https://a.example   # one\n      - https://b.example   # two\n"), [(URL, two)],
                   pve("    url:\n      - https://a.example   # one\n      - https://c.example   # two\n"))
        self.gives(pve("    url:\n    - https://a.example   # one"), [(URL, two)],
                   pve('    url:\n    - https://a.example   # one\n    - "https://c.example"\n'))
        self.gives(pve("    url: [https://a.example]   # x\n"), [(URL, two)],
                   pve('    url: [https://a.example, "https://c.example"]   # x\n'))
        self.gives(pve("    url:\n      - https://b.example\n      - https://d.example\n"), [(URL, two[:1])],
                   pve('    url: ["https://a.example"]\n'))

    def test_a_shorter_list_with_comments_is_by_hand(self):
        self.by_hand(pve("    url:\n      - https://a.example   # one\n      - https://b.example\n"),
                     [(URL, ["https://b.example"])], 4)

    def test_a_list_in_another_order_with_comments_is_by_hand(self):
        a, b = "https://a.example", "https://b.example"
        self.by_hand(pve(f"    url:\n      - {a}   # one\n      - {b}   # two\n"), [(URL, [b, a])], 4)
        self.gives(pve(f"    url: [{a}, {b}]   # x\n"), [(URL, [b, a])], pve(f"    url: [{b}, {a}]   # x\n"))

    def test_line_ends_are_kept(self):
        text = pve("    url: https://a.example\n").replace("\n", "\r\n")
        self.gives(text, [(("targets", "hass"), NEW)], text + NEW_LINES.replace("\n", "\r\n"))

    def test_gateway_settings(self):
        name = [(("gateway", "name"), "gw")]
        self.gives("# mine\n\n# devices\n" + pve(""), [*name, (("gateway", "caller_role"), "bot")],
                   '# mine\n\ngateway:\n  name: "gw"\n  caller_role: "bot"\n\n# devices\n' + pve(""))
        self.gives("gateway: {timezone: UTC}\n", name, 'gateway: {timezone: UTC, name: "gw"}\n')
        self.gives("# nothing yet", name, '# nothing yet\n\ngateway:\n  name: "gw"\n')
        self.gives("", name, 'gateway:\n  name: "gw"\n')


class Writes(Case):
    RULES = ("    writes:   # mine\n      # snapshots\n      rules:\n        - DELETE /a/{b}   # old\n"
             "        - method: POST\n          path: /c\n")
    TAIL = "    # about downloads\n    downloads: none\n"

    def test_rules_to_open_and_to_none(self):
        self.gives(pve(self.RULES + self.TAIL), [(WRITES, "open")],
                   pve("    writes: open   # mine\n      # snapshots\n" + self.TAIL))
        self.gives(pve(self.RULES + self.TAIL), [(WRITES, None)], pve(self.TAIL))

    def test_presets_to_open(self):
        for now in ("[a, b]", "{presets: [a]}", "[\n      a,   # one\n      b]"):
            self.gives(pve(f"    writes: {now}   # x\n"), [(WRITES, "open")], pve("    writes: open   # x\n"))

    def test_open_to_none(self):
        self.gives(pve(f"    writes: open   {edit.OPEN_NOTE}\n") + "# end\n", [(WRITES, None)], pve("") + "# end\n")

    def test_none_to_open(self):
        self.gives(pve(f"    url: https://a.example\n      # - more\n    {edit.READ_ONLY_NOTE}\n  # end\n"),
                   [(WRITES, "open")],
                   pve("    url: https://a.example\n      # - more\n    writes: open\n  # end\n"))
        self.gives(pve(f"    {edit.READ_ONLY_NOTE}\n    downloads: none\n"), [(WRITES, "open")],
                   pve("    downloads: none\n    writes: open\n"))

    def test_read_only_note_goes_wherever_it_is_in_the_target(self):
        note = f"    {edit.READ_ONLY_NOTE}\n"
        self.gives(pve(f"    url: https://a.example\n    # mine\n{note}  hass:\n    type: home-assistant\n{note}"),
                   [(WRITES, "open")],
                   pve(f"    url: https://a.example\n    writes: open\n    # mine\n  hass:\n    type: home-assistant\n{note}"))
        self.gives(f"targets:\n  pve:\n{note}    type: proxmox-ve\n", [(WRITES, "open")],
                   "targets:\n  pve:\n    type: proxmox-ve\n    writes: open\n")

    def test_another_targets_note_stays(self):
        text = f"targets:\n  unifi-network:\n    site: a\n  pve:\n    type: proxmox-ve\n    {edit.READ_ONLY_NOTE}\n"
        self.gives(text, [(("targets", "unifi-network", "writes"), "open")],
                   text.replace("site: a\n", "site: a\n    writes: open\n"))

    def test_in_braces(self):
        self.gives("targets:\n  pve: {type: proxmox-ve}   # x\n", [(WRITES, "open")],
                   "targets:\n  pve: {type: proxmox-ve, writes: open}   # x\n")
        self.gives("targets:\n  pve: {type: proxmox-ve, writes: {rules: [POST /a]}}\n", [(WRITES, "open")],
                   "targets:\n  pve: {type: proxmox-ve, writes: open}\n")
        self.by_hand("# x\ntargets:\n  pve: {type: proxmox-ve, writes: open}\n", [(WRITES, None)], 3)

    def test_a_target_with_no_settings(self):
        self.gives("targets:\n  proxmox-ve:   # off\n  unifi-network:\n",
                   [(("targets", "proxmox-ve", "url"), "https://a.example")],
                   'targets:\n  proxmox-ve:   # off\n    url: "https://a.example"\n  unifi-network:\n')
        self.gives(f"targets:\n  proxmox-ve:\n    {edit.READ_ONLY_NOTE}\n",
                   [(("targets", "proxmox-ve", "writes"), "open")], "targets:\n  proxmox-ve:\n    writes: open\n")
        self.gives("targets:\n  proxmox-ve:\n    writes: open\n", [(("targets", "proxmox-ve", "writes"), None)],
                   "targets:\n  proxmox-ve:\n")


class Sections(Case):
    def test_new_target_after_the_last_ones_comments(self):
        text = pve("    url: https://a.example\n    # site: default\n")
        self.gives(text + "  # nas:\n", [(("targets", "hass"), NEW)], text + NEW_LINES + "  # nas:\n")
        self.gives(text + "\nplugins: {}\n", [(("targets", "hass"), NEW)], text + NEW_LINES + "\nplugins: {}\n")

    def test_new_target_after_a_comment_past_a_blank_line(self):
        text = pve("    url: https://a.example\n\n    # writes: open\n")
        self.gives(text + "\n  # end\n", [(("targets", "hass"), NEW)], text + NEW_LINES + "\n  # end\n")

    def test_new_target_takes_the_files_indent(self):
        got = edit.change("targets:\n    pve: {type: proxmox-ve}\n", [(("targets", "hass"), {**NEW, "writes": "open"})])
        self.assertIn("\n    hass:\n      type:", got)
        self.assertEqual(config.parse(got, "new.yaml").targets["hass"].writes, "open")

    def test_first_target(self):
        for text, want in (("notify: none\n", "notify: none\n\ntargets:\n" + NEW_LINES),
                           (f"notify: none\n\n{edit.NO_TARGETS_NOTE}\n", "notify: none\n\ntargets:\n" + NEW_LINES),
                           ("targets: {}\n", 'targets: {hass: {type: "home-assistant", url: "https://h.example"}}\n')):
            self.gives(text, [(("targets", "hass"), NEW)], want)

    def test_notifier(self):
        slack = {"slack": {"webhook_file": "/etc/x"}}
        want = 'notify:\n  slack:\n    webhook_file: "/etc/x"\n'
        self.gives(f"notify: none   {edit.UNNOTIFIED_NOTE}\n", [(("notify",), slack)], want)
        self.gives("notify: none", [(("notify",), slack)], want)
        self.gives("targets: {}\n", [(("notify",), slack)], want + "\ntargets: {}\n")
        self.gives(want + "# x\n", [(("notify",), "none")], "notify: none\n# x\n")
        self.by_hand("notify:\n  none\n", [(("notify",), slack)], 1)

    def test_the_shipped_example(self):
        with open(os.path.join(ROOT, "packaging", "config", "labgate.yaml.example")) as f:
            text = f.read()
        got = edit.change(text, [(("gateway", "name"), "gw"), (("targets", "unifi-network", "url"), "https://u.example"),
                                 (("targets", "hass"), NEW)])
        cfg = config.parse(got, "new.yaml")
        self.assertEqual((cfg.name, list(cfg.targets), cfg.targets["unifi-network"].url),
                         ("gw", ["unifi-network", "hass"], "https://u.example"))
        self.assertEqual([line for line in text.splitlines() if line not in got.splitlines()],
                         ["    url: https://unifi.home.arpa"])


class Layouts(Case):
    """Rarer layouts the loader takes: each change is made, or refused as ByHandError, never anything else, and no
    comment is lost."""

    BODY = "targets:\n  # above\n  proxmox-ve:   # beside\n    url: https://a.example\n  # below\n"
    TEXTS = (
        "targets:\n  ? proxmox-ve\n", "targets:\n  ? proxmox-ve", "targets:\n  ? proxmox-ve\nplugins: {}\n",
        "targets:\n  ? proxmox-ve\n  : ? url\n    : https://a.example\n    ? writes\n    : open\n",
        "targets: {proxmox-ve}\n", "targets: {proxmox-ve: {url: https://a.example,},}\n",
        "{notify: none, targets: {proxmox-ve: {url: https://a.example}}}\n",
        "---\n" + BODY + "...\n", "\ufeff" + BODY, "# caf\u00e9\u2028# x\n" + BODY, BODY.replace("\n", "\r\n"),
        '"targets":\n  "proxmox-ve":   # beside\n    "url": "https://a.example"\n',
        "targets:\n  proxmox-ve: {url: https://a.example,   # beside\n    writes: open}\n",
        "targets:\n  proxmox-ve:\n    url:\n      https://a.example   # beside\n    writes: open",
    )
    AT = ("targets", "proxmox-ve")
    CHANGES = (
        [(("gateway", "name"), "gw")], [(("notify",), {"slack": {"webhook_file": "/etc/x"}})],
        [((*AT, "url"), "https://b.example")], [((*AT, "url"), ["https://b.example", "https://c.example"])],
        [((*AT, "writes"), "open")], [((*AT, "writes"), None)], [(("targets", "hass"), NEW)],
    )

    def test_changed_or_by_hand(self):
        for text in self.TEXTS:
            before = config.parse(text, "old.yaml").targets["proxmox-ve"]
            for changes in (*self.CHANGES, [c for cs in self.CHANGES for c in cs]):
                with self.subTest(text=text, changes=changes):
                    try:
                        got = edit.change(text, changes)
                    except edit.ByHandError as e:
                        self.assertRegex(str(e), r"^line [0-9]+: ")
                        continue
                    cfg, asked = config.parse(got, "new.yaml"), dict(changes)
                    now = cfg.targets["proxmox-ve"]
                    self.assertEqual(now.url, asked.get((*self.AT, "url"), before.url))
                    self.assertEqual(now.writes, asked.get((*self.AT, "writes"), before.writes))
                    self.assertEqual("hass" in cfg.targets, ("targets", "hass") in asked)
                    self.assertEqual(cfg.name, asked.get(("gateway", "name")))
                    for comment in ("# above", "# beside", "# below", "# x", "\ufeff"):
                        self.assertEqual(got.count(comment), text.count(comment))

    def test_everything_at_once(self):
        self.gives("# top\n\n# devices\ntargets:\n  pve:\n    type: proxmox-ve\n    url: https://a.example\n",
                   [(("gateway", "name"), "gw"), (("notify",), {"slack": {"webhook_file": "/etc/\u00e9\U0001f600"}}),
                    (URL, "https://b.example"), (WRITES, "open"), (("targets", "hass"), NEW)],
                   '# top\n\nnotify:\n  slack:\n    webhook_file: "/etc/\u00e9\U0001f600"\n\ngateway:\n  name: "gw"\n\n'
                   "# devices\ntargets:\n  pve:\n    type: proxmox-ve\n    url: https://b.example\n    writes: open\n"
                   + NEW_LINES)


if __name__ == "__main__":
    unittest.main()
