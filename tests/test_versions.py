"""Every copy of the version says what VERSION says.

The release workflow checks the tag against VERSION only, so a version written into code (the gateway's help --json,
the MCP server's serverInfo, the Claude Code plugin, which decides on updates by it, and the release tag its marketplace
file installs from) would otherwise drift. Release step 1 in CONTRIBUTING.md lists the same files.
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as fh:
        return fh.read()


def assignment(name, *path):
    m = re.search(rf'^{name} = "([^"]+)"$', read(*path), re.MULTILINE)
    if not m:
        raise AssertionError(f"no {name} = \"...\" line in {os.path.join(*path)}")
    return m.group(1)


def marketplace_plugin():
    plugins = json.loads(read(".claude-plugin", "marketplace.json"))["plugins"]
    if len(plugins) != 1:
        raise AssertionError(f"marketplace.json lists {len(plugins)} plugins, not 1")
    return plugins[0]


class VersionsMatch(unittest.TestCase):
    def test_every_copy_matches_version(self):
        version = read("VERSION").strip()
        copies = {
            "lib/labgate/__init__.py __version__": assignment("__version__", "lib", "labgate", "__init__.py"),
            "mcp/labgate_mcp.py SERVER_VERSION": assignment("SERVER_VERSION", "mcp", "labgate_mcp.py"),
            "plugin/server/labgate_mcp.py SERVER_VERSION": assignment("SERVER_VERSION", "plugin", "server",
                                                                      "labgate_mcp.py"),
            "plugin/.claude-plugin/plugin.json version": json.loads(read("plugin", ".claude-plugin",
                                                                         "plugin.json"))["version"],
            # the tag Claude Code installs the plugin from: a branch here would hand users unreleased code
            ".claude-plugin/marketplace.json ref": marketplace_plugin()["source"]["ref"].removeprefix("v"),
        }
        for where, value in copies.items():
            with self.subTest(where=where):
                self.assertEqual(value, version, f"{where} says {value}, VERSION says {version}")

    def test_marketplace_names_this_plugin_at_a_release_tag(self):
        entry = marketplace_plugin()
        source = entry["source"]
        self.assertRegex(source["ref"], r"\Av\d+\.\d+\.\d+\Z")
        self.assertEqual(source["source"], "git-subdir")
        self.assertEqual(source["url"], "https://github.com/sethkor/labgate.git")
        plugin = json.loads(read(*source["path"].split("/"), ".claude-plugin", "plugin.json"))
        self.assertEqual(entry["name"], plugin["name"])
        # plugin.json's version decides; a second one here could only disagree with it
        self.assertNotIn("version", entry)
        # a sha would win over the tag, and a VERSION pull request can't know its own
        self.assertNotIn("sha", source)


if __name__ == "__main__":
    unittest.main()
