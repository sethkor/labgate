"""tools/upgrade-to-0.7.py: what it comments out of an older labgate.yaml, what it leaves alone, and that its output is
always one the gateway loads. No network. Needs python3-yaml."""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tools", "upgrade-to-0.7.py")
sys.path.insert(0, os.path.join(ROOT, "lib"))

from labgate import config

HASS = "targets:\n  home-assistant:\n    url: https://homeassistant.home.arpa:8123\n"
ACCESS = "targets:\n  door:\n    type: unifi-access\n    url: https://unifi.home.arpa:12445\n"


class Upgrade(unittest.TestCase):
    def run_on(self, text):
        """(exit code, stdout, stderr) of the script on a file with this text, which it must leave as it was."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "labgate.yaml")
            with open(path, "w") as f:
                f.write(text)
            p = subprocess.run([sys.executable, "-I", SCRIPT, path], capture_output=True, text=True, timeout=30,
                               check=False)
            with open(path) as f:
                self.assertEqual(f.read(), text)
        return p.returncode, p.stdout, p.stderr

    def converted(self, text):
        rc, out, err = self.run_on(text)
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(out.splitlines()), len(text.splitlines()))
        return config.parse(out, "new.yaml").targets, out, err

    def test_nothing_to_do(self):
        text = HASS + "    writes:   # mine\n      rules:\n        - POST /services/light/turn_on\n"
        _, out, err = self.converted(text)
        self.assertEqual(out, text)
        self.assertIn("nothing to change", err)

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
                p = subprocess.run([sys.executable, "-I", SCRIPT, path], capture_output=True, timeout=30, check=False)
                self.assertEqual(p.stdout, want.replace("\n", "\r\n").encode(), p.stderr)

    def test_a_file_it_cant_use_prints_no_file(self):
        for text in ("targets: [\n", HASS + "    writes: yes\n", "targets: 5\n"):
            with self.subTest(text=text):
                rc, out, err = self.run_on(text)
                self.assertEqual((rc, out), (1, ""))
                self.assertIn("0.7.0 can't use this file", err)
                self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
