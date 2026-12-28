#!/usr/bin/env python3
"""Build the Claude Desktop extension: tools/build-mcpb.py OUTPUT.mcpb

An .mcpb is a zip with a manifest.json (https://github.com/modelcontextprotocol/mcpb). This one holds the MCP server
(mcp/labgate_mcp.py, as it is), the plugin's skill as server/guide.md for its guide tool, desktop/manifest.json with
VERSION added, the icon, the licence, and a pyproject.toml that asks for Python 3.11 or later and no packages: Claude
Desktop runs it with uv, which fetches a Python if it needs one. Standard library only, and the same files give the
same bytes with the same zlib. It isn't signed: `mcpb sign` 2.1.2 makes files Claude Desktop refuses
(https://github.com/modelcontextprotocol/mcpb/issues/278).
"""

import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EPOCH = (1980, 1, 1, 0, 0, 0)  # the earliest a zip can hold

PYPROJECT = """\
[project]
name = "labgate-mcp"
version = "{version}"
description = "labgate's MCP server, for Claude Desktop"
requires-python = ">=3.11"
dependencies = []

[tool.uv]
package = false
"""


def contents(root: Path = ROOT) -> dict[str, bytes]:
    version = (root / "VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"VERSION says {version!r}, not X.Y.Z")
    manifest = json.loads((root / "desktop" / "manifest.json").read_text(encoding="utf-8"))
    if "version" in manifest:
        raise ValueError("desktop/manifest.json has a version: it comes from VERSION, so take it out")
    manifest["version"] = version
    return {
        "manifest.json": (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode(),
        "pyproject.toml": PYPROJECT.format(version=version).encode(),
        "server/labgate_mcp.py": (root / "mcp" / "labgate_mcp.py").read_bytes(),
        "server/guide.md": (root / "plugin" / "skills" / "labgate-api" / "SKILL.md").read_bytes(),
        "icon.png": (root / "plugin" / "icon.png").read_bytes(),
        "LICENSE": (root / "LICENSE").read_bytes(),
    }


def build(out: Path, root: Path = ROOT) -> None:
    files = contents(root)
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name, EPOCH)
            info.create_system = 3  # Unix, wherever it's built, so the mode below counts
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].endswith(".mcpb"):
        sys.exit("usage: tools/build-mcpb.py OUTPUT.mcpb")
    build(Path(sys.argv[1]))
