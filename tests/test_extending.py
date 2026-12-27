"""docs/extending.md's worked example: the TrueNAS plugin it shows is docs/examples/plugins/truenas.py, word for word,
and that file works: a gateway (tests/stubhttp.py's) with it in lib/plugins/ calls a stub TrueNAS with the Bearer
key, refuses a write until plugins.truenas.writes allows it, and lists the target in check and help --json. Needs
python3-yaml, openssl and jq, as the other stub suites."""

import json
import os
import re
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.dont_write_bytecode = True

import stubhttp

PLUGIN = os.path.join(ROOT, "docs", "examples", "plugins", "truenas.py")
GUIDE = os.path.join(ROOT, "docs", "extending.md")
KEY = {"TRUENAS_API_KEY": "tok-nas"}


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class GuideShowsTheFile(unittest.TestCase):
    def test_guide_code_is_the_example_file(self):
        blocks = re.findall(r"^```python\n(.*?)^```$", read(GUIDE), re.MULTILINE | re.DOTALL)
        blocks = [b for b in blocks if "PLUGIN_API" in b and "truenas" in b]
        self.assertEqual(len(blocks), 1, "docs/extending.md: one python block with the plugin")
        self.assertEqual(blocks[0], read(PLUGIN), "docs/extending.md's plugin isn't docs/examples/plugins/truenas.py")


class TrueNASPlugin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.stub = stubhttp.Stub()
        self.stub.start()
        self.addCleanup(self.stub.stop)
        self.stub.answer("GET", r"/api/v2\.0/system/info", body={"version": "TrueNAS-SCALE-24.10", "hostname": "nas"})
        self.stub.answer("GET", r"/api/v2\.0/pool", body=[])
        self.stub.answer("POST", r"/api/v2\.0/replication/id/[0-9]+/run", body=7)

    def gateway(self, plugin_yaml, secrets=None):
        d = os.path.join(self.tmp, f"gw{len(os.listdir(self.tmp))}")
        os.mkdir(d)
        gw = stubhttp.Gateway(d, f"notify: none\nplugins:\n  truenas:\n    url: '{self.stub.url}'\n{plugin_yaml}",
                              KEY if secrets is None else secrets)
        dst = os.path.join(gw.dir, "lib", "plugins", "truenas.py")
        shutil.copy(PLUGIN, dst)
        os.chmod(dst, 0o644)
        return gw

    def run_gw(self, gw, *args):
        return gw.run(*args, stub=self.stub)

    def sent(self):
        return [(r["method"], r["path"]) for r in self.stub.requests]

    def test_read_goes_with_the_bearer_key(self):
        gw = self.gateway("")
        rc, out, err, _ = self.run_gw(gw, "truenas", "GET", "/system/info", "--jq", ".version")
        self.assertEqual(rc, 0, err)
        self.assertIn("TrueNAS-SCALE-24.10", out)
        self.assertEqual(self.sent(), [("GET", "/api/v2.0/system/info")])
        self.assertEqual(self.stub.requests[0]["headers"].get("authorization"), "Bearer tok-nas")

    def test_check_and_help_list_it(self):
        gw = self.gateway("")
        rc, out, err, _ = self.run_gw(gw, "check")
        self.assertEqual(rc, 0, err)
        self.assertIn("truenas ok", " ".join(out.split()))
        self.assertNotIn("left out", out)
        rc, out, err, _ = self.run_gw(gw, "help", "--json")
        self.assertEqual(rc, 0, err)
        t = [t for t in json.loads(out)["targets"] if t["name"] == "truenas"]
        self.assertEqual(len(t), 1, out[:300])
        self.assertEqual(t[0]["title"], "TrueNAS SCALE")
        self.assertEqual(t[0]["access"]["writes"], {"mode": "none"})
        reads = [r["path"] for r in t[0]["access"]["reads"]]
        self.assertTrue(any(re.fullmatch(r, "/system/info?limit=1") for r in reads), reads)
        self.assertFalse(any(re.fullmatch(r, "/disk?extra.passwords=true") for r in reads), reads)

    def test_write_refused_without_writes(self):
        gw = self.gateway("")
        rc, _, err, _ = self.run_gw(gw, "truenas", "POST", "/replication/id/1/run")
        self.assertEqual(rc, 3, err)
        self.assertIn("read-only", err)
        self.assertEqual(self.sent(), [])

    def test_secret_reads_refused(self):
        gw = self.gateway("")
        for path in ("/ssh", "/keychaincredential", "/pool/../ssh", "/system/info/../../ssh", "/pool%2F..%2Fssh",
                     "/disk?extra.passwords=true", "/disk?limit=1&extra=x", "/disk?limit=%31"):
            rc, _, err, _ = self.run_gw(gw, "truenas", "GET", path)
            self.assertEqual(rc, 3, (path, err))
        rc, _, err, _ = self.run_gw(gw, "truenas", "GET", "/disk", '{"extra": {"passwords": true}}')
        self.assertEqual(rc, 3, err)
        self.assertIn("no body on a read", err)
        self.assertEqual(self.sent(), [])

    def test_url_port_that_cannot_be(self):
        gw = self.gateway("")
        path = os.path.join(gw.dir, "labgate.yaml")
        text = read(path)
        self.assertIn(self.stub.url, text)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(self.stub.url, "https://truenas.example.com:99999"))
        rc, _, err, _ = self.run_gw(gw, "truenas", "GET", "/system/info")
        self.assertEqual(rc, 3, err)
        self.assertIn("plugins.truenas.url", err)

    def test_listed_read_with_a_query_goes(self):
        gw = self.gateway("")
        rc, out, err, _ = self.run_gw(gw, "truenas", "GET", "/pool?limit=1")
        self.assertEqual((rc, out.strip()), (0, "[]"), err)
        self.assertEqual(self.sent(), [("GET", "/api/v2.0/pool?limit=1")])

    def test_writes_rule_allows_that_write_only(self):
        gw = self.gateway("    writes:\n      - POST /replication/id/{id}/run\n")
        rc, out, err, _ = self.run_gw(gw, "truenas", "POST", "/replication/id/1/run")
        self.assertEqual((rc, out.strip()), (0, "7"), err)
        rc, _, err, _ = self.run_gw(gw, "truenas", "DELETE", "/pool/id/1")
        self.assertEqual(rc, 3, err)
        self.assertEqual(self.sent(), [("POST", "/api/v2.0/replication/id/1/run")])

    def test_bad_rule_fails_every_call(self):
        gw = self.gateway("    writes:\n      - POST relative/path\n")
        rc, _, err, _ = self.run_gw(gw, "truenas", "GET", "/system/info")
        self.assertNotEqual(rc, 0)
        self.assertIn("plugins.truenas.writes", err)
        self.assertEqual(self.sent(), [])

    def test_off_until_the_key_is_set(self):
        gw = self.gateway("", secrets={})
        rc, _, err, _ = self.run_gw(gw, "truenas", "GET", "/system/info")
        self.assertEqual(rc, 3, err)
        self.assertIn("setkey TRUENAS_API_KEY", err)
        self.assertEqual(self.sent(), [])


class CommandPlugin(unittest.TestCase):
    """The guide's plugin with a command of its own (backup-note), as it's written there."""

    def test_the_guides_command_works(self):
        blocks = re.findall(r"^```python\n(.*?)^```$", read(GUIDE), re.MULTILINE | re.DOTALL)
        blocks = [b for b in blocks if "PLUGIN_API" in b and "api.command(" in b]
        self.assertEqual(len(blocks), 1, "docs/extending.md: one python block with a command")
        with tempfile.TemporaryDirectory() as tmp:
            gw = stubhttp.Gateway(tmp, "notify: none\n", {})
            dst = os.path.join(gw.dir, "lib", "plugins", "notes.py")
            with open(dst, "w", encoding="utf-8") as fh:
                fh.write(blocks[0])
            os.chmod(dst, 0o644)
            rc, out, err, audit = gw.run("backup-note", "before the upgrade")
            self.assertEqual((rc, out), (0, "noted\n"), err)
            self.assertIn("target=backup-note", audit)
            rc, out, err, audit = gw.run("backup-note")
            self.assertEqual((rc, out), (2, ""), err)
            rc, out, err, audit = gw.run("backup-note", "x", role="admin")
            self.assertEqual((rc, out), (3, ""), err)
            self.assertIn("reason=backup-note-role", audit)
            _, out, _, _ = gw.run("--help")
            self.assertRegex(out, r"(?m)^  labgate-api backup-note <text> +# write a line to the gateway's log$")

    def test_the_guides_check_line_works(self):
        blocks = re.findall(r"^```python\n(.*?)^```$", read(GUIDE), re.MULTILINE | re.DOTALL)
        blocks = [b for b in blocks if "api.check_line(" in b]
        self.assertEqual(len(blocks), 1, "docs/extending.md: one python block with a check line")
        for keys, line in (({}, "notesbox: no NOTES_BOX_TOKEN yet"),
                           ({"NOTES_BOX_TOKEN": "x"}, "notesbox: its token is set")):
            with self.subTest(line=line), tempfile.TemporaryDirectory() as tmp:
                gw = stubhttp.Gateway(tmp, "notify: none\n", keys)
                dst = os.path.join(gw.dir, "lib", "plugins", "notesbox.py")
                with open(dst, "w", encoding="utf-8") as fh:
                    fh.write(blocks[0])
                os.chmod(dst, 0o644)
                rc, out, err, _ = gw.run("check")
                self.assertEqual(rc, 0, err)
                self.assertIn(line, out.splitlines())


if __name__ == "__main__":
    unittest.main()
