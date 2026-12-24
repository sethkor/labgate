"""tools/upgrade-config.py: which versions' steps run, what each comments out of an older labgate.yaml or tells, what it
leaves alone, and that its output is always one the gateway loads. No network. Needs python3-yaml."""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "upgrade-config.py")
sys.path.insert(0, os.path.join(ROOT, "lib"))

from labgate import config

HASS = "targets:\n  home-assistant:\n    url: https://homeassistant.home.arpa:8123\n"
ACCESS = "targets:\n  door:\n    type: unifi-access\n    url: https://unifi.home.arpa:12445\n"


class Case(unittest.TestCase):
    def run_on(self, text, old="0.6.0", new="0.7.0", *options):
        """(exit code, stdout, stderr) of the script on a file with this text, which it must leave as it was."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "labgate.yaml")
            with open(path, "w") as f:
                f.write(text)
            p = subprocess.run([sys.executable, "-I", SCRIPT, "--from", old, "--to", new, *options, path],
                               capture_output=True, text=True, timeout=30, check=False)
            with open(path) as f:
                self.assertEqual(f.read(), text)
        return p.returncode, p.stdout, p.stderr

    def converted(self, text, old="0.6.0", new="0.7.0"):
        rc, out, err = self.run_on(text, old, new)
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(out.splitlines()), len(text.splitlines()))
        return config.parse(out, "new.yaml").targets, out, err


class To07(Case):
    """0.7.0's step."""

    def test_nothing_to_do(self):
        text = HASS + "    writes:   # mine\n      rules:\n        - POST /services/light/turn_on\n"
        _, out, err = self.converted(text)
        self.assertEqual(out, text)
        self.assertEqual(err, "")

    def test_webhook_rules_go_and_the_others_stay(self):
        targets, out, err = self.converted(
            HASS + "    writes:\n      rules:\n        - POST /services/light/turn_on\n        - POST /webhook/{id}\n"
            "        - method: POST\n          path: /webhook/porch\n          body: [a]\n\n"
            "        # the next one\n        - PUT /x\n")
        self.assertEqual([r.path for r in targets["home-assistant"].writes.rules], ["/services/light/turn_on", "/x"])
        self.assertIn("        # 0.7.0: - POST /webhook/{id}\n", out)
        self.assertIn("          # 0.7.0: body: [a]\n\n        # the next one\n", out)
        self.assertIn("line 7: targets.home-assistant.writes", err)
        self.assertIn("line 8 to 10: ", err)

    def test_only_webhook_rules_makes_it_read_only(self):
        for rules in ("\n        - POST /webhook/{id}\n        - POST /WebHook/x\n", " [POST /webhook/x]\n"):
            with self.subTest(rules=rules):
                targets, _, _ = self.converted(HASS + "    writes:\n      rules:" + rules + "    downloads: open\n")
                self.assertIsNone(targets["home-assistant"].writes)
                self.assertEqual(targets["home-assistant"].downloads, "open")

    def test_only_webhook_rules_beside_ws_keeps_ws(self):
        targets, _, _ = self.converted(HASS + "    writes:\n      rules:\n        - POST /webhook/x\n      ws: [call_service]\n")
        writes = targets["home-assistant"].writes
        self.assertEqual((len(writes.rules), len(writes.ws)), (0, 1))

    def test_unifi_access(self):
        for writes in ("    writes: open\n", "    writes:\n      rules:\n        - PUT /doors/{d}/unlock\n"):
            with self.subTest(writes=writes):
                targets, _, err = self.converted(ACCESS + writes + "  proxmox-ve:\n    url: https://pve.home.arpa:8006\n"
                                                                   "    writes: open\n")
                self.assertIsNone(targets["door"].writes)
                self.assertEqual(targets["proxmox-ve"].writes, "open")
                self.assertIn("could now unlock doors", err)

    def test_by_hand_prints_no_file(self):
        for text in (HASS + "    writes:\n      rules: [PUT /x, POST /webhook/x]\n",
                     HASS + "    writes: {rules: [PUT /x, POST /webhook/x]}\n",
                     "targets:\n  unifi-access: {url: 'https://unifi.home.arpa:12445', writes: open}\n"):
            with self.subTest(text=text):
                rc, out, err = self.run_on(text)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn("by hand", err)

    def test_a_key_set_twice_prints_no_file(self):
        for text in (ACCESS + "    writes: open\n    writes: open\n",
                     HASS + "    writes:\n      rules: [POST /webhook/x]\n      rules: [PUT /x]\n"):
            with self.subTest(text=text):
                rc, out, err = self.run_on(text)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn("is set twice", err)

    def test_line_ends_are_kept(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "labgate.yaml")
            for text, want in ((HASS, HASS), (ACCESS + "    writes: open\n", ACCESS + "    # 0.7.0: writes: open\n")):
                with open(path, "wb") as f:
                    f.write(text.replace("\n", "\r\n").encode())
                p = subprocess.run([sys.executable, "-I", SCRIPT, "--from", "0.6.0", "--to", "0.7.0", path],
                                   capture_output=True, timeout=30, check=False)
                self.assertEqual(p.stdout, want.replace("\n", "\r\n").encode(), p.stderr)

    def test_a_file_it_cant_use_prints_no_file(self):
        for text in ("targets: [\n", HASS + "    writes: yes\n", "targets: 5\n"):
            with self.subTest(text=text):
                rc, out, err = self.run_on(text)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn("0.7.0 can't use this file", err)
                self.assertNotIn("Traceback", err)


class Steps(Case):
    """Which steps run, in which order, and those from 0.8.0 on, which only tell."""

    BOTH = (ACCESS + "    writes: open\n  proxmox-ve:\n    url: https://pve.home.arpa:8006\n    writes: open\n"
                     "  home-assistant:\n    url: https://ha.home.arpa:8123\n    writes:\n      rules: [PUT /x]\n")
    FILES = "note: `writes: open` now also allows sending files: "

    def test_a_skipped_version_runs_both_in_order(self):
        targets, out, err = self.converted(self.BOTH, "0.6.0", "0.8.0")
        self.assertIsNone(targets["door"].writes)
        self.assertIn("    # 0.7.0: writes: open\n", out)
        self.assertIn("could now unlock doors", err)
        self.assertIn(self.FILES + "proxmox-ve (", err)   # not door, which 0.7.0's step made read-only
        self.assertLess(err.index("commented out"), err.index("note: "))

    def test_only_later_steps_run(self):
        for old, new, files in (("0.7.0", "0.8.0", True), ("0.7.3", "0.10.0", True), ("0.7.0", "0.7.1", False),
                                ("0.8.0", "0.8.0", False), ("0.8.0", "0.9.0", False), ("0.10.0", "0.10.1", False),
                                ("0.9.0", "0.7.0", False)):
            with self.subTest(old=old, new=new):
                rc, out, err = self.run_on(self.BOTH, old, new)
                self.assertEqual((rc, out), (0, self.BOTH), err)   # 0.7.0's lines may be there on purpose by now
                self.assertEqual(err, self.FILES + "door, proxmox-ve (docs/upgrading.md)\n" if files else "")

    def test_raw_rules_are_named_from_0_9(self):
        rule = "    writes:\n      rules:\n        - {method: POST, path: /x, files: %s}\n"
        text = HASS + rule % "raw" + "  proxmox-ve:\n    url: https://pve.home.arpa:8006\n" + rule % "[f]"
        note = "note: rules with `files: raw` now refuse JSON and form content types: home-assistant (docs/upgrading.md)\n"
        more = ("note: rules with `files: raw` now also refuse x-json and ndjson content types: home-assistant "
                "(docs/upgrading.md)\n")
        for old, new, want in (("0.8.0", "0.9.0", note), ("0.8.0", "0.8.1", ""), ("0.9.0", "0.10.0", more),
                               ("0.8.0", "0.10.0", note + more), ("0.9.0", "0.9.1", ""), ("0.10.0", "0.10.1", "")):
            with self.subTest(old=old, new=new):
                self.assertEqual(self.run_on(text, old, new), (0, text, want))

    def test_listening_is_told_from_0_11(self):
        said = ("note: your agent can now listen to events as they happen (`max_listeners: 0` turns it off): door, "
                "home-assistant (docs/upgrading.md)\n")
        pve = "targets:\n  proxmox-ve:\n    url: https://pve.home.arpa:8006\n"
        opened = HASS + "    writes: open\n"
        both = (said.replace("door, ", "") + "note: `writes: open` now also allows listening to every Home Assistant "
                "event, codes in them included: home-assistant (docs/upgrading.md)\n")
        ruled = HASS + "    writes: {ws: [subscribe_events]}\n"
        by_rule = (said.replace("door, ", "") + "note: a `ws:` rule for subscribe_events or subscribe_trigger now "
                   "allows listening, to events with codes in them too: home-assistant (docs/upgrading.md)\n")
        other = HASS + "    writes: {ws: [config/entity_registry/update]}\n"
        for text, old, new, want in ((self.BOTH, "0.10.0", "0.11.0", said), (opened, "0.10.0", "0.11.0", both),
                                     (ruled, "0.10.0", "0.11.0", by_rule),
                                     (other, "0.10.0", "0.11.0", said.replace("door, ", "")),
                                     (self.BOTH, "0.11.0", "0.12.0", ""),
                                     (pve, "0.10.0", "0.11.0", "")):
            with self.subTest(old=old, new=new):
                rc, out, err = self.run_on(text, old, new)
                err = "".join(l for l in err.splitlines(True)   # those steps' own tests
                              if "now list Home" not in l and "now fetch files" not in l)
                self.assertEqual((rc, out, err), (0, text, want))

    def test_notifications_are_told_from_0_11(self):
        def rule(roles):
            return HASS + f"    writes: {{ws: [{{type: persistent_notification/get, roles: [{roles}]}}]}}\n"
        ops = "gateway: {caller_role: ops}\n"
        said = ("note: your agent can now list Home Assistant's notifications, which can hold codes, such as HomeKit's "
                "for pairing: home-assistant (docs/upgrading.md)\n")
        for text, old, new, told in ((HASS, "0.10.0", "0.11.0", True), (HASS, "0.11.0", "0.12.0", False),
                                     (HASS + "    writes: open\n", "0.10.0", "0.11.0", False),   # it could already
                                     (HASS + "    writes: {ws: [persistent_notification/get]}\n", "0.10.0", "0.11.0", False),
                                     (HASS + "    writes: {ws: [call_service]}\n", "0.10.0", "0.11.0", True),
                                     (rule("other"), "0.10.0", "0.11.0", True),   # not the caller role's
                                     (rule("agent"), "0.10.0", "0.11.0", False),
                                     (rule("other, agent"), "0.10.0", "0.11.0", False),
                                     (ops + rule("agent"), "0.10.0", "0.11.0", True),
                                     (ops + rule("ops"), "0.10.0", "0.11.0", False),
                                     (ops + HASS + "    writes: {ws: [persistent_notification/get]}\n",
                                      "0.10.0", "0.11.0", False),
                                     (ACCESS, "0.10.0", "0.11.0", False)):
            with self.subTest(text=text, old=old):
                rc, out, err = self.run_on(text, old, new)
                self.assertEqual((rc, out, said in err, "now list Home" in err), (0, text, told, told), err)

    def test_nothing_open_says_nothing(self):
        _, out, err = self.converted(HASS, "0.7.0", "0.8.0")
        self.assertEqual((out, err), (HASS, ""))

    def test_a_given_file_is_only_warned_about(self):
        rc, out, err = self.run_on(self.BOTH, "0.6.0", "0.8.0", "--given")
        self.assertEqual((rc, out), (0, ""))
        self.assertRegex(err, r"(?m)^warning: .*from 0\.7\.0 on: line 5: targets\.door\.writes: .*unlock doors$")
        self.assertIn(self.FILES + "door, proxmox-ve (", err)   # as given: door's line is still there

    def test_a_given_file_with_a_line_to_change_by_hand(self):
        text = "targets:\n  unifi-access: {url: 'https://unifi.home.arpa:12445', writes: open}\n"
        rc, out, err = self.run_on(text, "0.6.0", "0.8.0", "--given")
        self.assertEqual((rc, out), (0, ""))
        self.assertIn("could now unlock doors", err)
        self.assertIn(self.FILES + "unifi-access (", err)

    def test_files_are_told_from_0_11(self):
        said = "your agent can now fetch files, such as camera pictures (`downloads: none` on a target turns it off): "
        set_ = "".join(f"  {name}:\n    type: proxmox-ve\n    url: https://pve.home.arpa:8006\n    downloads: {line}\n"
                       for name, line in (("pve-a", "open"), ("pve-b", "none"), ("pve-c", "{rules: [GET /x]}")))
        for text, old, new, names in ((HASS + set_, "0.10.0", "0.11.0", "home-assistant"),
                                      (self.BOTH, "0.10.0", "0.11.0", "door, proxmox-ve, home-assistant"),
                                      ("targets:\n" + set_, "0.10.0", "0.11.0", None),
                                      (HASS, "0.10.0", "0.10.1", None), (HASS, "0.11.0", "0.12.0", None)):
            with self.subTest(old=old, new=new, names=names):
                rc, out, err = self.run_on(text, old, new)
                self.assertEqual((rc, out), (0, text), err)
                if names:
                    self.assertIn(f"note: {said}{names} (docs/upgrading.md)\n", err)
                else:
                    self.assertNotIn(said, err)

    def test_files_from_0_11_name_open_writes_and_skip_a_target_that_is_off(self):
        text = ("targets:\n  unifi-network:\n    url: https://unifi.home.arpa\n    writes: open\n"
                "  net-b:\n    type: unifi-network\n    url: https://unifi.home.arpa\n"
                "  net-c:\n    type: unifi-network\n    url: https://unifi.home.arpa\n    writes: open\n    downloads: none\n"
                "  home-assistant:\n    writes: open\n")
        rc, out, err = self.run_on(text, "0.10.0", "0.11.0")
        self.assertEqual((rc, out), (0, text), err)
        self.assertIn("turns it off): unifi-network, net-b (docs/upgrading.md)\n", err)
        self.assertIn("the console's backup file, which holds its secrets: unifi-network (docs/upgrading.md)\n", err)

    def test_backup_files_from_0_11_name_a_rule_that_allows_them(self):
        net = "targets:\n  unifi-network:\n    url: https://unifi.home.arpa\n    writes:\n      rules:\n        - "
        said = "the console's backup file, which holds its secrets: unifi-network (docs/upgrading.md)\n"
        for rule, more, told in (("GET /proxy/network/dl/backup/{file}", "", True),
                                 ("GET /proxy/network/{a}/{b}/{c}", "", True),
                                 ("{method: GET, path: '/proxy/network/{a}/{b}', match: {a: 'd[a-z]'}}", "", True),
                                 ("{method: GET, path: '/proxy/network/{a}/{b}', match: {a: 'api'}}", "", False),
                                 ("GET /proxy/network/api/{x}", "", False),
                                 ("DELETE /proxy/network/dl/backup/{file}", "", False),
                                 ("GET /proxy/network/dl/backup/{file}", "    downloads: none\n", False)):
            with self.subTest(rule=rule, more=more):
                rc, out, err = self.run_on(net + rule + "\n" + more, "0.10.0", "0.11.0")
                self.assertEqual((rc, out, said in err), (0, net + rule + "\n" + more, told), err)

    def test_bad_versions_are_usage(self):
        for old in ("0.6", "x", "0.6.0-rc1", ""):
            with self.subTest(old=old):
                rc, out, _ = self.run_on(HASS, old)
                self.assertEqual((rc, out), (2, ""))


if __name__ == "__main__":
    unittest.main()
