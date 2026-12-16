"""Every copy of the version says what VERSION says.

The release workflow checks the tag against VERSION only, so a version written into code (the gateway's help --json,
the MCP server's serverInfo, the Claude Code plugin, which decides on updates by it) would otherwise drift. Release
step 1 in CONTRIBUTING.md lists the same files.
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
        }
        for where, value in copies.items():
            with self.subTest(where=where):
                self.assertEqual(value, version, f"{where} says {value}, VERSION says {version}")


if __name__ == "__main__":
    unittest.main()
