"""The plugin's SKILL.md against the code: the tools, targets, options, exit codes, errors and reads it tells an agent
about are ones a gateway with every device type really has. The gateway only prints its help --json: nothing is called.
Needs python3-yaml."""

import json
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tests"), os.path.join(ROOT, "mcp")]
sys.dont_write_bytecode = True

import labgate_mcp
import stubhttp

SKILL = os.path.join(ROOT, "plugin", "skills", "labgate-api", "SKILL.md")
# Every device type under its own name, as the skill has them
YAML = """\
gateway: {name: gw}
notify: none
targets:
  unifi-network: {url: "https://unifi.example.com", writes: open}
  unifi-protect: {url: "https://unifi.example.com", writes: open}
  unifi-access: {url: "https://unifi.example.com:12445", cert_sha256: "%s", writes: open}
  home-assistant: {url: "https://hass.example.com", writes: open}
  proxmox-ve: {url: "https://pve.example.com:8006", writes: open}
  proxmox-backup: {url: "https://pbs.example.com:8007", writes: open}
  frigate: {url: "https://frigate.example.com:8971"}
""" % ("0" * 64)
KEYS = {"UNIFI_ACCESS_TOKEN": "x", "FRIGATE_PASSWORD": "x"}   # these two targets are off without them


class Skill(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SKILL, encoding="utf-8") as f:
            cls.text = f.read()
        with tempfile.TemporaryDirectory() as d:
            rc, out, err, _ = stubhttp.Gateway(d, YAML, KEYS).run("help", "--json")
        if rc:
            raise AssertionError(err)
        cls.raw = json.loads(out)
        cls.doc = labgate_mcp.parse_help(cls.raw)
        cls.targets = {t.name: t for t in cls.doc.targets}
        cls.tools = {t.name for t in labgate_mcp.build_tools(cls.doc)} | {labgate_mcp.refresh_name("gw")}

    def test_front_matter(self):
        head = re.match(r"---\nname: (\S+)\ndescription: (.+)\n---\n", self.text)
        self.assertIsNotNone(head, "a name and a one-line description, which decide when the skill is used")
        self.assertEqual(head[1], os.path.basename(os.path.dirname(SKILL)))
        self.assertLessEqual(len(head[2]), 1024)   # a skill's limit

    def test_every_tool_it_names_exists(self):
        named = set(re.findall(r"<gw>_[a-z<][a-z<>_-]*", self.text)) - {"<gw>_<target>_<verb>"}
        self.assertGreater(len(named), 10)
        for name in sorted(named):
            with self.subTest(tool=name):
                could_be = {name.replace("<gw>", "gw").replace("<target>", t) for t in self.targets}
                self.assertTrue(could_be & self.tools)

    def test_its_targets_are_the_device_types(self):
        self.assertEqual(set(re.findall(r"^## .*\(target `([a-z-]+)`", self.text, re.MULTILINE)), set(self.targets))

    def test_the_guide_tool_finds_every_target(self):
        sections = labgate_mcp.read_guide(os.path.join(ROOT, "plugin", "server"))
        self.assertEqual(sections, labgate_mcp.read_guide(os.path.join(ROOT, "mcp")))
        for name, target in self.targets.items():
            with self.subTest(target=name):
                text = labgate_mcp.guide_text(sections, self.doc, target)
                self.assertIn("## Rules", text)
                self.assertEqual(re.findall(r"^## .*\(target `([a-z-]+)`", text, re.MULTILINE), [name])
                self.assertNotIn("<gw>", text)

    def test_every_option_exists(self):
        real = {"--json"} | {p.flag for p in self.doc.options}
        for t in self.raw["targets"]:
            real.add(t["access"].get("downloads", {}).get("flag"))
            real.update(t["access"].get("uploads", {}).get("flags", {}).values())
        named = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", self.text))
        self.assertIn("--jq", named)
        self.assertEqual(named - real, set())

    def test_exit_codes_and_errors(self):
        codes = set(re.findall(r"[Ee]xit (\d+)", self.text))
        self.assertIn("3", codes)
        self.assertEqual(codes - set(self.doc.exit), set())
        with open(os.path.join(ROOT, "lib", "labgate", "http.py"), encoding="utf-8") as f:
            errors = f.read()
        for name in ("NotText", "CertNotVerified", "TlsTooOld"):
            self.assertIn(name, self.text)
            self.assertIn(f"class {name}(", errors)

    def test_the_adapters_fixture_has_the_same_exit_codes(self):
        with open(os.path.join(ROOT, "mcp", "tests", "fixtures", "help.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["invocation"]["exit"], self.raw["invocation"]["exit"])

    def test_the_output_limit(self):
        most = next(p.default for p in self.doc.options if p.name == "max")
        self.assertIn(f"output over {most:,} characters is cut", self.text)

    def test_reads_and_writes_are_what_it_says(self):
        for target, method, path, says, read in (
                ("unifi-network", "POST", "/proxy/network/v2/api/site/default/system-log/all", "system-log/all", True),
                ("unifi-protect", "POST", "/proxy/protect/integration/v1/cameras/x/rtsps-stream",
                 "POST /cameras/{id}/rtsps-stream", False),
                ("unifi-access", "POST", "/system/logs?page_num=1&page_size=25", "POST /system/logs?page_num", True),
                ("unifi-access", "POST", "/system/logs/export", "POST /system/logs/export", True),
                ("unifi-access", "PUT", "/doors/x/unlock", "PUT /doors/{id}/unlock", False),
                ("home-assistant", "POST", "/template", "POST /template", True),
                ("home-assistant", "POST", "/services/weather/get_forecasts?return_response", "weather/get_forecasts",
                 True),
                ("home-assistant", "POST", "/services/calendar/get_events?return_response", "calendar/get_events",
                 True),
                ("home-assistant", "POST", "/services/todo/get_items?return_response", "todo/get_items", True),
                ("home-assistant", "POST", "/services/light/turn_on", "POST /services/<domain>/<service>", False),
                ("home-assistant", "GET", "/history/period/2026-01-31T00:00:00", "2026-01-31T00:00:00", True),
                ("frigate", "GET", "/stats", "GET /stats", True),
                ("frigate", "GET", "/events?label=person&limit=20", "GET /events?camera", True),
                ("frigate", "GET", "/review?reviewed=0&limit=20", "GET /review?reviewed=0", True),
                ("frigate", "GET", "/front/latest.jpg", "/<camera>/latest.jpg", True),
                ("frigate", "GET", "/events/x/clip.mp4", "/events/<id>/clip.mp4", True),
                ("frigate", "GET", "/config", "`/config` is refused", False)):
            with self.subTest(target=target, call=f"{method} {path}"):
                self.assertIn(says, self.text)
                self.assertEqual(labgate_mcp.is_read_call(self.targets[target].access, method, path), read)


if __name__ == "__main__":
    unittest.main()
