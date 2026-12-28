"""The Claude Desktop extension (tools/build-mcpb.py): what's in it, and that it starts the server with the plugin's
settings."""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILDER = ROOT / "tools" / "build-mcpb.py"


def load_builder():
    spec = importlib.util.spec_from_file_location("build_mcpb", BUILDER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Extension(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path = Path(cls.tmp.name) / "labgate.mcpb"
        subprocess.run([sys.executable, str(BUILDER), str(cls.path)], check=True)
        with zipfile.ZipFile(cls.path) as z:
            cls.files = {n: z.read(n) for n in z.namelist()}
        cls.manifest = json.loads(cls.files["manifest.json"])
        cls.plugin = json.loads((ROOT / "plugin" / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))

    def test_holds_the_server_and_nothing_unexpected(self):
        self.assertEqual(set(self.files),
                         {"manifest.json", "pyproject.toml", "server/labgate_mcp.py", "server/guide.md", "icon.png",
                          "LICENSE"})
        self.assertEqual(self.files["server/guide.md"],
                         (ROOT / "plugin" / "skills" / "labgate-api" / "SKILL.md").read_bytes())
        self.assertEqual(self.files["server/labgate_mcp.py"], (ROOT / "mcp" / "labgate_mcp.py").read_bytes())
        self.assertIn(self.manifest["server"]["entry_point"], self.files)
        self.assertIn(self.manifest["icon"], self.files)

    def test_version_and_python(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        project = tomllib.loads(self.files["pyproject.toml"].decode())["project"]
        self.assertEqual(self.manifest["version"], version)
        self.assertEqual(project["version"], version)
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["requires-python"], self.manifest["compatibility"]["runtimes"]["python"])

    def test_settings_are_the_plugins(self):
        def shared(config):
            return {k: {f: v for f, v in s.items() if f != "required"} for k, s in config.items()}
        self.assertEqual(shared(self.manifest["user_config"]), shared(self.plugin["userConfig"]))
        mine = self.manifest["server"]["mcp_config"]["args"]
        plugins = self.plugin["mcpServers"]["labgate"]["args"]
        self.assertEqual(mine[mine.index("server/labgate_mcp.py") + 1:], plugins[1:])

    def test_it_describes_itself_as_the_plugin_does(self):
        for mine, plugins in (("name", "name"), ("display_name", "displayName"), ("description", "description"),
                              ("license", "license"), ("keywords", "keywords"), ("documentation", "documentationUrl"),
                              ("support", "supportUrl")):
            self.assertEqual(self.manifest[mine], self.plugin[plugins], mine)
        self.assertEqual(self.manifest["privacy_policies"], [self.plugin["privacyPolicyUrl"]])
        # the check it tells you to run first names the host the setting starts with
        self.assertIn(f"ssh -o BatchMode=yes {self.manifest['user_config']['gateway_host']['default']} help",
                      self.manifest["long_description"])

    def test_its_links_lead_somewhere(self):
        links = re.findall(r"https://github\.com/sethkor/labgate/blob/main/([\w./-]+)(?:#([\w-]+))?",
                           json.dumps(self.manifest))
        self.assertGreaterEqual(len(links), 3)
        for path, heading in links:
            with self.subTest(link=path, heading=heading):
                text = (ROOT / path).read_text(encoding="utf-8")
                if heading:
                    headings = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
                    self.assertIn(heading, [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings])

    def test_a_text_or_number_setting_cannot_be_left_empty(self):
        # Desktop would pass an empty one on as the literal ${user_config.…}, and the server would exit
        for name, setting in self.manifest["user_config"].items():
            if setting["type"] != "boolean":
                self.assertIs(setting["required"], True, name)

    def test_the_server_takes_the_arguments_with_the_defaults_filled_in(self):
        def fill(m):
            value = self.manifest["user_config"][m[1]]["default"]
            return str(value).lower() if isinstance(value, bool) else str(value)
        args = self.manifest["server"]["mcp_config"]["args"]
        args = [re.sub(r"\$\{user_config\.(\w+)\}", fill, a) for a in args[args.index("server/labgate_mcp.py"):]]
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(self.path) as z:
                z.extractall(d)
            # No ssh on PATH, so nothing connects: a bad argument would exit 2 with argparse's usage
            p = subprocess.run([sys.executable, *args], cwd=d, input="", capture_output=True, text=True, timeout=60,
                               env={**os.environ, "PATH": d}, check=False)
        self.assertNotIn("usage:", p.stderr)
        self.assertIn("can't run ssh", p.stderr)

    def test_same_files_same_bytes(self):
        again = Path(self.tmp.name) / "again.mcpb"
        subprocess.run([sys.executable, str(BUILDER), str(again)], check=True)
        self.assertEqual(again.read_bytes(), self.path.read_bytes())
        with zipfile.ZipFile(again) as z:   # the build's own time would make every build differ
            self.assertEqual({i.date_time for i in z.infolist()}, {(1980, 1, 1, 0, 0, 0)})

    def test_a_version_in_the_source_manifest_is_refused(self):
        builder = load_builder()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "desktop").mkdir()
            (root / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            (root / "desktop" / "manifest.json").write_text('{"version": "1.2.2"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "comes from VERSION"):
                builder.contents(root)


if __name__ == "__main__":
    unittest.main()
