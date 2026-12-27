"""tools/try-prompts.py, the release step that asks a real agent the README's look-only prompts. Nothing here is real: a
stand-in claude on PATH starts the plugin's own MCP server with the settings it's given, as Claude Code does, and a fake
ssh (mcp/tests/bin/ssh) answers for the gateway. The release is a small repository made here, with a tag."""
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "try-prompts.py"
README = (ROOT / "README.md").read_text(encoding="utf-8")
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
API_KEY = "not-a-real-one"

# $FAKE names a file: {"mode": ..., "log": path}. A mode other than "" goes wrong in one way: when a session starts, or
# in the answer to the prompt about cameras.
CLAUDE = r'''#!/usr/bin/env python3
import json, os, subprocess, sys, time
fake = json.load(open(os.environ["FAKE"]))
mode, argv = fake["mode"], sys.argv[1:]
prompt = argv[argv.index("-p") + 1]
opt = lambda name: argv[argv.index(name) + 1]
with open(fake["log"], "a") as fh:
    fh.write(json.dumps({"argv": argv, "env": dict(os.environ), "cwd": os.listdir()}) + "\n")
say = lambda event: print(json.dumps(event), flush=True)
root = opt("--plugin-dir")
plugin = json.load(open(root + "/.claude-plugin/plugin.json"))
given = json.loads(opt("--settings"))["pluginConfigs"]["labgate@inline"]["options"]
if mode == "writes":
    given["read_only"] = False
server = plugin["mcpServers"]["labgate"]
args = [a.replace("${CLAUDE_PLUGIN_ROOT}", root) for a in server["args"]]
for key, value in given.items():
    text = value if isinstance(value, str) else json.dumps(value)
    args = [a.replace("${user_config.%s}" % key, text) for a in args]
asks = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
r = subprocess.run([server["command"], *args], input="".join(json.dumps(a) + "\n" for a in asks),
                   capture_output=True, text=True)
listed = json.loads(r.stdout.splitlines()[-1])["result"]["tools"]
tools = ["mcp__plugin_labgate_labgate__" + t["name"] for t in listed]
start = {"type": "system", "subtype": "init", "tools": tools + (["Bash"] if mode == "bash" else []),
         "mcp_servers": [{"name": "plugin:labgate:labgate", "status": "pending" if mode == "pending" else "connected"}]
         + ([{"name": "other", "status": "connected"}] if mode == "server" else []),
         "plugins": [{"name": "labgate", "path": "/installed/labgate" if mode == "elsewhere" else root,
                      "version": "0.0.1" if mode == "version" else plugin["version"]}]}
if mode == "unversioned":
    del start["plugins"][0]["version"]
if mode == "never-starts":
    time.sleep(60)
if mode == "unreadable":
    print("{not json", flush=True)
elif mode != "no-start":
    say(start)
if "cameras" not in prompt and mode not in ("slow", "lingers"):
    mode = ""
say({"type": "assistant", "message": {"content": [
    {"type": "tool_use", "id": "t1", "name": "Bash" if mode == "stray" else tools[0], "input": {"path": "/x"}}]}})
bad = mode == "tool-error"
say({"type": "user", "message": {"content": [
    {"type": "tool_result", "tool_use_id": "t1", "is_error": bad,
     "content": [{"type": "text", "text": "gateway exit 4: no such path" if bad else "the devices' own words"}]}]}})
if mode == "no-result":
    sys.exit(0)
if mode == "exit":
    sys.exit("it broke")
if mode == "slow":
    time.sleep(60)
answer = "" if mode == "empty" else f"Answer to: {prompt} \x1b[2J {os.environ['ANTHROPIC_API_KEY']}"
say({"type": "result", "subtype": "success", "is_error": False, "result": answer, "total_cost_usd": 0.25,
     "permission_denials": [{"tool_name": "Read"}] if mode == "denied" else []})
if mode == "lingers":
    sys.stdout.flush()
    time.sleep(60)
'''


def load_script():
    spec = importlib.util.spec_from_file_location("try_prompts", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["try_prompts"] = module  # dataclass looks its module up
    spec.loader.exec_module(module)
    return module


script = load_script()


class ReadmePrompts(unittest.TestCase):
    def test_the_readmes_own_prompts(self):
        prompts = script.look_only(README)
        texts = [p.text for p in prompts]
        self.assertIn(("UniFi Protect", "Are all my cameras connected?"), [(p.device, p.text) for p in prompts])
        self.assertIn("Frigate", {p.device for p in prompts})
        # Every prompt in the look-only group, and none of any other's
        group = README.split("**These only look,**")[1].split("**These change something,**")[0]
        self.assertEqual(texts, re.findall(r'\*"(.+?)"\*', group))
        for other in ("Unlock the front door.", "Show me the driveway camera.",
                      "Show me a live stream of the front door.",
                      "I'm about to open the garage door. Tell me if its sensor notices."):
            self.assertIn(f'*"{other}"*', README)
            self.assertNotIn(other, texts)

    def test_what_cannot_be_classed_is_refused(self):
        look = "**These only look,** so"
        for name, readme in {
            "no section": README.replace("### Prompts to try", "### Prompts"),
            "a new group": README.replace("**Live video**", "**These sing a song,**"),
            "a group gone": README.replace("**These wait for something to happen,**", "These wait"),
            "no blank line before the list": README.replace("Change the names to yours:\n\n", "Change the names:\n"),
            "another form of prompt": README.replace('- Frigate: *"', '- Frigate: "'),
            "a list in no group": README.replace(look, f'Try these:\n\n- UniFi Protect: *"Reboot it."*\n\n{look}'),
        }.items():
            with self.subTest(name):
                self.assertNotEqual(readme, README)
                with self.assertRaises(script.Refused):
                    script.look_only(readme)


class Run(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name).resolve()
        cls.repo = cls.base / "labgate"
        (cls.repo / "tools").mkdir(parents=True)
        shutil.copy(SCRIPT, cls.repo / "tools")
        shutil.copytree(ROOT / "plugin", cls.repo / "plugin", ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("README.md", "VERSION"):
            shutil.copy(ROOT / name, cls.repo)
        cls.git("init", "-q")
        cls.git("add", ".")
        cls.git("commit", "-q", "-m", "release")
        cls.git("tag", f"v{VERSION}")
        cls.git("tag", "v99.0.0")
        # What's in the clone after the release mustn't matter
        (cls.repo / "README.md").write_text("changed since\n", encoding="utf-8")
        cls.bin = cls.base / "bin"
        cls.bin.mkdir()
        (cls.bin / "claude").write_text(CLAUDE, encoding="utf-8")
        (cls.bin / "claude").chmod(0o755)
        shutil.copy(ROOT / "mcp" / "tests" / "bin" / "ssh", cls.bin / "ssh")

    @classmethod
    def git(cls, *args):
        subprocess.run(["git", "-C", str(cls.repo), "-c", "user.name=test", "-c", "user.email=test@example.com",
                        "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args], check=True)

    def run_script(self, mode="", *args, tag=f"v{VERSION}", out=None, **env):
        """Exit code, output and the results directory; self.calls has how the stand-in was called."""
        d = Path(tempfile.mkdtemp(dir=self.base))
        out = out or d / "results"
        log = d / "log"
        (d / "fake").write_text(json.dumps({"mode": mode, "log": str(log)}), encoding="utf-8")
        r = subprocess.run(
            [sys.executable, str(self.repo / "tools" / "try-prompts.py"), tag, "--host", "gw.example.com",
             "--out", str(out), *args],
            env={**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "FAKE": str(d / "fake"),
                 "FAKE_SSH_HELP": str(ROOT / "mcp" / "tests" / "fixtures" / "help.json"),
                 "ANTHROPIC_API_KEY": API_KEY, "CLAUDE_CODE_SESSION_ID": "outer", **env},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120, check=False)
        self.calls = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
        return r.returncode, r.stdout, out

    def refused(self, why, mode="", *args, **kw):
        code, out, _ = self.run_script(mode, *args, **kw)
        self.assertEqual(code, 2, out)
        self.assertIn("refused: ", out)
        self.assertIn(why, out)
        self.assertNotIn("Total cost", out)
        return out

    def test_asks_each_prompt_in_a_session_of_its_own(self):
        code, out, _ = self.run_script("", "--skip", "Frigate")
        self.assertEqual(code, 0, out)
        asked = [p.text for p in script.look_only(README) if p.device != "Frigate"]
        self.assertCountEqual([c["argv"][1] for c in self.calls], asked)
        for text in asked:
            self.assertIn(f"Answer to: {text}", out)
        self.assertIn("Not asked (--skip): Frigate: ", out)
        self.assertIn(f"Total cost: USD {0.25 * len(asked):.2f}", out)
        self.assertIn("a person still has to check the facts", out)
        for c in self.calls:
            argv = c["argv"]
            self.assertEqual(argv[argv.index("--tools") + 1], "")
            self.assertEqual(argv[argv.index("--permission-mode") + 1], "dontAsk")
            self.assertIn("--restricted", argv)
            allowed = argv[argv.index("--allowedTools") + 1].split(",")
            self.assertTrue(all(t.startswith("mcp__plugin_labgate_labgate__") for t in allowed), allowed)
            self.assertFalse([t for t in allowed if t.endswith("_write")])
            self.assertEqual(c["cwd"], [])
            self.assertNotIn("CLAUDE_CODE_SESSION_ID", c["env"])
            options = json.loads(argv[argv.index("--settings") + 1])["pluginConfigs"]["labgate@inline"]["options"]
            self.assertEqual((options["gateway_host"], options["read_only"]), ("gw.example.com", True))

    def test_results_are_private_and_hold_no_credential(self):
        code, out, kept = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertIn("WARNING", out)
        self.assertEqual(stat.S_IMODE(kept.stat().st_mode), 0o700)
        files = sorted(kept.iterdir())
        self.assertEqual(len(files), len(script.look_only(README)) + 1)
        for f in files:
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600, f)
        text = out + "".join(f.read_text(encoding="utf-8") for f in files)
        self.assertNotIn(API_KEY, text)
        self.assertIn("[removed]", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("the devices' own words", text)

    def test_results_never_go_in_a_repository(self):
        other = self.base / "other"
        (other / ".git").mkdir(parents=True)
        for repo in (self.repo, other):
            self.refused("inside the repository", out=repo / "a" / "results")
            self.assertFalse((repo / "a").exists())
            self.assertEqual(self.calls, [])

    def test_results_need_a_new_directory(self):
        there = self.base / "there"
        there.mkdir()
        self.refused("can't make a new directory", out=there)

    def test_a_session_that_starts_wrong_is_refused(self):
        for mode, why in {
            "version": f"not only {VERSION}",
            "unversioned": f"not only {VERSION}",
            "elsewhere": "from /installed/labgate",
            "writes": "aren't labgate's read tools: mcp__plugin_labgate_labgate__",
            "bash": "aren't labgate's read tools: Bash",
            "server": "not only plugin:labgate:labgate",
            "pending": "not only plugin:labgate:labgate",
            "no-start": "didn't begin with a start line",
            "unreadable": "didn't begin with a start line",
            "stray": "called Bash",
        }.items():
            with self.subTest(mode):
                self.assertIn("Cost until it stopped: at least USD ", self.refused(why, mode))

    def test_a_prompt_that_goes_wrong_fails_the_run(self):
        at = next(n for n, p in enumerate(script.look_only(README), 1) if "cameras" in p.text)
        for mode, why in {
            "tool-error": "gateway exit 4: no such path",
            "empty": "no answer",
            "no-result": "no answer",
            "exit": "claude exited 1: it broke",
            "denied": "not allowed: Read",
        }.items():
            with self.subTest(mode):
                code, out, _ = self.run_script(mode)
                self.assertEqual(code, 1, out)
                self.assertIn(why, out)
                self.assertIn(f"answered with no error; look at {at}\n", out)
                self.assertIn("a person still has to check the facts", out)

    def test_a_prompt_that_takes_too_long(self):
        skip = [x for d in {p.device for p in script.look_only(README)} - {"Frigate"} for x in ("--skip", d)]
        code, out, _ = self.run_script("slow", "--timeout", "10", *skip)
        self.assertEqual(code, 1, out)
        self.assertIn("stopped after 10 seconds", out)
        self.assertIn("without 1 that reported none", out)
        # One that has answered, and is only slow to end, isn't a failure
        code, out, _ = self.run_script("lingers", "--timeout", "10", *skip)
        self.assertEqual(code, 0, out)
        self.assertIn("Answer to: ", out)
        # One that never says what it has is refused, like any other missing start line, and the time limit is named
        self.refused("without a start line, within 2 seconds (--timeout)", "never-starts", "--timeout", "2", *skip)

    def test_nothing_is_asked_when_the_release_or_gateway_is_wrong(self):
        for why, args, kw in (
            ("isn't a release's tag", (), {"tag": "main"}),
            ("this clone has no tag v98.0.0", (),{"tag": "v98.0.0"}),
            ("VERSION at v99.0.0 says", (), {"tag": "v99.0.0"}),
            ("no look-only prompt is for that", ("--skip", "Toaster"), {}),
            ("no tools from the gateway", (), {"FAKE_SSH_HELP": "/nonexistent"}),
        ):
            with self.subTest(why):
                self.refused(why, "", *args, **kw)
                self.assertEqual(self.calls, [])

    def test_the_server_must_say_each_tool_only_reads(self):
        plugin = self.base / "odd"
        (plugin / "server").mkdir(parents=True)
        for tools, why in (([{"name": "gw_backup", "annotations": {"readOnlyHint": False}}], "offers write tools"),
                           ([{"name": "gw_backup"}], "gave no list of tools")):
            answer = json.dumps({"id": 2, "result": {"tools": tools}})
            (plugin / "server" / "labgate_mcp.py").write_text(f"print({answer!r})\n", encoding="utf-8")
            with self.subTest(why), self.assertRaisesRegex(script.Refused, why):
                script.read_tools(plugin, "gw.example.com")


if __name__ == "__main__":
    unittest.main()
