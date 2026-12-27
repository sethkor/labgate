#!/usr/bin/env python3
"""Ask a real Claude Code agent the README's look-only prompts, with a release's own plugin (a release step for the
maintainer, CONTRIBUTING.md):

    tools/try-prompts.py vX.Y.Z [--host labgate] [--skip Frigate]

It needs the release's tag in this clone, `claude` signed in, and an ssh alias for a gateway with real devices. Every
prompt under "Prompts to try" in the tag's README that only looks is asked word for word, each in a new headless session
that has nothing else in its context. The plugin comes from a checkout of the tag, with its Read-only setting on. A
prompt under a heading this script doesn't know stops it, so a new kind can't be asked, or left out, by accident.

Nothing goes on unless each session's first line says it has the release's plugin, at the release's version, and exactly
the tools that the release's MCP server lists as read-only: no write tool, no shell, no files, no web.

It prints each answer with its calls and errors, and keeps the same text in a new private directory outside any
repository. What a device sent back is left out, except in the error of a call that failed.
ANSWERS HOLD NAMES, ADDRESSES AND TIMES FROM A REAL HOME: never commit them or paste them in public. (A file that a
session fetches from a device goes where the plugin puts it: a private directory in the system's temporary one.)

Exit status: 0 every prompt got an answer with no tool error, 1 one didn't, 2 it refused to start or to go on. 0 isn't a
pass: a person still has to check the facts in each answer. Standard library only.
"""

import argparse
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADING = "### Prompts to try"
# How each group of prompts in the README starts, and whether this script asks them
GROUPS = {
    "These only look,": True,
    "These change something,": False,
    "These fetch a picture or a file,": False,
    "Live video": False,
    "These wait for something to happen,": False,
}
PLUGIN = "labgate"
SERVER = f"plugin:{PLUGIN}:labgate"
TOOL_PREFIX = f"mcp__plugin_{PLUGIN}_labgate__"
CALL_TIMEOUT = 60  # seconds, the plugin's own default
# The settings of Claude Code's that say how to sign in. Its others stay behind: started from inside a session, this
# script would hand that session's on.
KEEP_ENV = re.compile(r"CLAUDE_CONFIG_DIR|CLAUDE_CODE_OAUTH_TOKEN|CLAUDE_CODE_(USE|SKIP)_\w+")
SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL", re.IGNORECASE)
SECRET_TEXT = re.compile(r"sk-ant-[\w-]+|(?<=Bearer )[\w.~+/=-]{8,}")


class Refused(Exception):
    """A reason not to start, or not to go on."""


@dataclass
class Prompt:
    device: str
    text: str


@dataclass
class Outcome:
    answer: str = ""
    calls: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    cost: float | None = None


def look_only(readme: str) -> list[Prompt]:
    """The README's prompts that only look. Anything in the section that can't be classed is an error."""
    _, found, section = readme.partition(f"\n{HEADING}\n")
    if not found:
        raise Refused(f"README.md has no {HEADING!r}")
    section = re.split(r"^#", section, maxsplit=1, flags=re.MULTILINE)[0]
    prompts, seen, asked = [], set(), None
    for block in re.split(r"\n\s*\n", section):
        if not block.strip():
            continue
        if not block.lstrip().startswith("- "):
            if '*"' in block or re.search(r"^\s*(-|\*|\d+\.) ", block, re.MULTILINE):
                raise Refused(f"README.md: prompts belong in a list of their own, after a blank line: {block!r}")
            # A paragraph starts a group with its first words in bold; any other one ends the group before it
            bold = re.match(r"\s*\*\*(.+?)\*\*", block, re.DOTALL)
            group = " ".join(bold[1].split()) if bold else None
            if group is not None and group not in GROUPS:
                raise Refused(f"README.md: a group of prompts starts with {group!r}, which GROUPS in {__file__} "
                              "doesn't have: say there whether they only look")
            asked = GROUPS[group] if group else None
            seen.add(group)
            continue
        for item in re.split(r"^- ", block, flags=re.MULTILINE)[1:]:
            line = " ".join(item.split())
            m = re.match(r'([^:*"]+): \*"([^"]+)"\*(?: \(.*\))?$', line)
            if asked is None or not m:
                raise Refused(f"README.md: can't tell what kind of prompt this is: {line!r}")
            if asked:
                prompts.append(Prompt(m[1], m[2]))
    missing = [g for g in GROUPS if g not in seen]
    if missing or not prompts:
        raise Refused(f"README.md: no prompts under {', '.join(map(repr, missing)) or 'any heading that only looks'}")
    return prompts


def git(*args: str) -> str:
    r = subprocess.run(["git", *args], capture_output=True, text=True, check=False)  # noqa: S603, S607 (git on PATH)
    if r.returncode:
        raise Refused(f"git failed: {r.stderr.strip()}")
    return r.stdout.strip()


def checkout(tag: str, to: Path) -> None:
    """The tag's files in a directory of their own, so what's changed in this clone since then plays no part."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise Refused(f"{tag!r} isn't a release's tag, vX.Y.Z")
    try:
        commit = git("-C", str(ROOT), "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    except Refused as e:
        raise Refused(f"this clone has no tag {tag} (git fetch --tags gets them): {e}") from None
    git("clone", "--quiet", "--shared", "--no-checkout", str(ROOT), str(to))
    git("-C", str(to), "checkout", "--quiet", "--detach", commit)
    manifest = json.loads((to / "plugin" / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    for where, says in (("VERSION", (to / "VERSION").read_text(encoding="utf-8").strip()),
                        ("the plugin", manifest.get("version"))):
        if f"v{says}" != tag:
            raise Refused(f"{where} at {tag} says {says!r}")


def read_tools(plugin: Path, host: str) -> set[str]:
    """The tools the release's MCP server offers with --read-only true, as a session names them. A tool's name can't
    tell a read from a write (a backup is a write), so the server is asked, and each one must say it only reads."""
    asks = [{"id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "try-prompts", "version": "1"}}},
            {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list"}]
    argv = ["python3", str(plugin / "server" / "labgate_mcp.py"), "--host", host, "--timeout", str(CALL_TIMEOUT),
            "--read-only", "true"]
    try:
        r = subprocess.run(argv, input="".join(json.dumps({"jsonrpc": "2.0", **a}) + "\n" for a in asks),  # noqa: S603
                           capture_output=True, text=True, check=False, timeout=CALL_TIMEOUT)
        answers = [json.loads(line) for line in r.stdout.splitlines()]
        tools = next(a["result"]["tools"] for a in answers if a.get("id") == 2)
        writes = [t["name"] for t in tools if t["annotations"]["readOnlyHint"] is not True]
        names = {t["name"] for t in tools}
    except (OSError, subprocess.TimeoutExpired):
        raise Refused("the release's MCP server didn't run, or didn't answer in time") from None
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
        raise Refused(f"the release's MCP server gave no list of tools: {r.stderr.strip()[-600:]}") from None
    if writes:
        raise Refused(f"the release's MCP server offers write tools with --read-only true: {', '.join(writes)}")
    if all(n.endswith("_refresh_tools") for n in names):
        raise Refused("no tools from the gateway: it can't be reached, or ssh took over 5 seconds, which is as long as "
                      f"the server waits before it lists its tools: {r.stderr.strip()[-600:]}")
    return {TOOL_PREFIX + re.sub(r"[^A-Za-z0-9_-]", "_", n) for n in names}


def check_start(event: object, plugin: Path, version: str, tools: set[str]) -> None:
    """Refuse a session unless its start line shows the release's plugin and only its read tools."""
    if not isinstance(event, dict) or (event.get("type"), event.get("subtype")) != ("system", "init"):
        raise Refused("the session didn't begin with a start line that says what it has")
    try:
        ours = [p for p in event["plugins"] if p["name"] == PLUGIN]
        servers = {s["name"]: s["status"] for s in event["mcp_servers"]}
        has = set(event["tools"])
        paths = [Path(p["path"]).resolve() for p in ours]
        versions = [p.get("version") for p in ours]
    except (KeyError, TypeError, AttributeError):
        raise Refused("the session's start line doesn't say which plugins, servers and tools it has") from None
    if versions != [version] or paths != [plugin.resolve()]:
        raise Refused(f"the session has the labgate plugin at version {versions or 'none'} from "
                      f"{', '.join(map(str, paths)) or 'nowhere'}, not only {version} from the release's checkout")
    if set(servers) != {SERVER} or servers[SERVER] != "connected":
        raise Refused(f"the session's MCP servers are {servers}, not only {SERVER}, connected")
    if has - tools:
        raise Refused(f"the session has tools that aren't labgate's read tools: {', '.join(sorted(has - tools))}")
    if tools - has:
        raise Refused("the session lacks labgate tools (was the gateway slow to answer?): "
                      f"{', '.join(sorted(tools - has))}")


def clean(text: str) -> str:
    """Text fit to print and keep: no credential of ours, and no control character (a device's name can hold one)."""
    for name, value in os.environ.items():
        if SECRET_NAME.search(name) and len(value) >= 8:
            text = text.replace(value, "[removed]")
    text = SECRET_TEXT.sub("[removed]", text)
    return "".join(c if c.isprintable() or c in "\n\t" else "?" for c in text)


def block_text(content: object) -> str:
    if isinstance(content, list):
        content = "\n".join(str(b.get("text", "")) for b in content if isinstance(b, dict))
    return str(content or "").strip()


class Runner:
    """Runs the sessions. The first refusal stops them all."""

    def __init__(self, claude: str, work: Path, version: str, host: str, tools: set[str], model: str, timeout: int):
        self.claude, self.version, self.tools, self.timeout = claude, version, tools, timeout
        self.plugin = work / "release" / "plugin"
        self.cwd = work / "empty"
        self.cwd.mkdir()
        settings = {"pluginConfigs": {f"{PLUGIN}@inline": {"options": {
            "gateway_host": host, "timeout": CALL_TIMEOUT, "read_only": True}}}}
        self.options = [
            "--output-format", "stream-json", "--verbose", "--model", model,
            "--plugin-dir", str(self.plugin), "--settings", json.dumps(settings),
            # No settings files, so no other plugin, hook or permission; no built-in tool; and of the rest, only what
            # is named here, with nobody asked
            "--restricted", "--tools", "", "--permission-mode", "dontAsk", "--allowedTools", ",".join(sorted(tools)),
            "--no-chrome", "--no-session-persistence", "--max-budget-usd", "2"]
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE") or KEEP_ENV.fullmatch(k)} | {
            "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
            "CLAUDE_CODE_DISABLE_ARTIFACT": "1", "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
            # Every tool in the start line, once the gateway has answered
            "ENABLE_TOOL_SEARCH": "false", "MCP_CONNECTION_NONBLOCKING": "0", "MCP_CONNECT_TIMEOUT_MS": "60000"}
        self.lock = threading.Lock()
        self.running: set[subprocess.Popen] = set()
        self.stopped = ""  # why, once something has stopped them all
        self.spent = 0.0  # USD, by every session that said so, the ones a refusal then left out too

    @staticmethod
    def kill(proc: subprocess.Popen) -> None:
        """The session and the MCP server it started."""
        with contextlib.suppress(ProcessLookupError, PermissionError):  # it has ended (macOS: EPERM for a zombie)
            os.killpg(proc.pid, signal.SIGKILL)

    def stop(self, why: str) -> None:
        with self.lock:
            self.stopped = self.stopped or why
            for proc in self.running:
                self.kill(proc)

    def ask(self, prompt: Prompt) -> Outcome:
        out = Outcome()
        with tempfile.TemporaryFile() as err:
            with self.lock:
                if self.stopped:
                    raise Refused(self.stopped)
                proc = subprocess.Popen(  # noqa: S603 (the claude on PATH, no shell)
                    [self.claude, "-p", prompt.text, *self.options], cwd=self.cwd, env=self.env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err, start_new_session=True)
                self.running.add(proc)
            late = threading.Event()
            timer = threading.Timer(self.timeout, lambda: (late.set(), self.kill(proc)))
            timer.start()
            try:
                self.follow(proc, out)
                code = proc.wait()
            except Refused as e:
                err.seek(0)
                said = err.read()[-600:].decode("utf-8", "replace").strip()
                limit = f", within {self.timeout} seconds (--timeout)" if late.is_set() else ""
                self.stop(f"{e}{limit}{f' ({said})' if said else ''}")
            finally:
                timer.cancel()
                with self.lock:
                    self.running.discard(proc)
                    self.kill(proc)
                    self.spent += out.cost or 0
                proc.wait()
                proc.stdout.close()
            if self.stopped:  # by this session or another: the first reason is the one to tell
                raise Refused(self.stopped)
            if late.is_set():
                if not out.answer:  # with one, the session had finished and was only slow to end
                    out.errors.append(f"stopped after {self.timeout} seconds")
            elif code:
                err.seek(0)
                out.errors.append(f"claude exited {code}: {err.read()[-600:].decode('utf-8', 'replace').strip()}")
        if not out.answer:
            out.errors.append("no answer")
        return out

    def follow(self, proc: subprocess.Popen, out: Outcome) -> None:
        """Read a session's output, a JSON event a line, starting with its start line."""
        started, names = False, {}
        for line in proc.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                event = None
            if not started or (isinstance(event, dict) and event.get("subtype") == "init"):
                check_start(event, self.plugin, self.version, self.tools)
                started = True
                continue
            if not isinstance(event, dict):
                out.errors.append("a line of the session's output isn't JSON")
                continue
            if event.get("type") == "result":
                self.result(event, out)
                continue
            message = event.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            for block in content if isinstance(content, list) else []:
                kind = block.get("type") if isinstance(block, dict) else None
                if kind == "tool_use":
                    name = str(block.get("name"))
                    if name not in self.tools:
                        raise Refused(f"the session called {name}, which isn't one of labgate's read tools")
                    names[block.get("id")] = name.removeprefix(TOOL_PREFIX)
                    out.calls.append(f"{names[block.get('id')]} {json.dumps(block.get('input'), ensure_ascii=False)}")
                elif kind == "tool_result" and block.get("is_error"):
                    name = names.get(block.get("tool_use_id"), "a tool")
                    out.errors.append(f"{name}: {block_text(block.get('content'))[:2000]}")
        if not started:
            raise Refused("the session ended without a start line")

    @staticmethod
    def result(event: dict, out: Outcome) -> None:
        cost = event.get("total_cost_usd")
        if isinstance(cost, (int, float)):
            out.cost = cost
        said = block_text(event.get("result"))
        if event.get("subtype") == "success" and not event.get("is_error"):
            out.answer = said
        else:
            out.errors.append(f"the session failed: {event.get('subtype')} {said or event.get('errors') or ''}".strip())
        for denied in event.get("permission_denials") or []:
            out.errors.append(f"not allowed: {denied.get('tool_name') if isinstance(denied, dict) else denied}")


def results_dir(asked: str | None, tag: str) -> Path:
    """A new directory that only this user can read, outside every git repository."""
    default = Path.home() / ".local" / "state" / "labgate-try-prompts" / f"{tag}-{time.strftime('%Y%m%d-%H%M%S')}"
    path = (Path(asked).expanduser() if asked else default).resolve()
    inside = next((p for p in (path, *path.parents) if (p / ".git").exists()), None)
    if inside or path.is_relative_to(ROOT):
        raise Refused(f"{path} is inside the repository {inside or ROOT}: answers must never be committed, so name "
                      "another place with --out")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.mkdir(mode=0o700)
    except OSError as e:
        raise Refused(f"can't make a new directory {path}: {e.strerror}") from None
    return path


def report(number: int, prompt: Prompt, out: Outcome) -> str:
    lines = [f"== {number}. {prompt.device}: {prompt.text}", "", out.answer or "(no answer)", "",
             f"Calls: {len(out.calls)}", *(f"  {c}" for c in out.calls),
             f"Errors: {len(out.errors)}", *(f"  {e}" for e in out.errors),
             f"Cost: {'not reported' if out.cost is None else f'USD {out.cost:.2f}'}", ""]
    return clean("\n".join(lines))


def run(a: argparse.Namespace) -> int:
    claude = shutil.which("claude")
    if not claude:
        raise Refused("no claude on PATH")
    with tempfile.TemporaryDirectory(prefix="labgate-try-") as tmp:
        work = Path(tmp).resolve()
        checkout(a.tag, work / "release")
        prompts = look_only((work / "release" / "README.md").read_text(encoding="utf-8"))
        unknown = set(a.skip) - {p.device for p in prompts}
        if unknown:
            raise Refused(f"--skip {', '.join(sorted(unknown))}: no look-only prompt is for that; they're for "
                          f"{', '.join(dict.fromkeys(p.device for p in prompts))}")
        ask = [p for p in prompts if p.device not in a.skip]
        if not ask:
            raise Refused("--skip leaves no prompt to ask")
        tools = read_tools(work / "release" / "plugin", a.host)
        runner = Runner(claude, work, a.tag.removeprefix("v"), a.host, tools, a.model, a.timeout)
        kept = results_dir(a.out, a.tag)

        def show(name: str, text: str) -> None:
            with open(kept / name, "x", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print(text, flush=True)

        print("WARNING: the answers below hold names, addresses and times from a real home. They're kept in\n"
              f"{kept}\nfor you only: never commit them or paste them in public.\n", flush=True)
        done = []
        with ThreadPoolExecutor(a.jobs) as pool:
            try:
                for number, (prompt, job) in enumerate([(p, pool.submit(runner.ask, p)) for p in ask], 1):
                    done.append(job.result())
                    show(f"{number:02}.txt", report(number, prompt, done[-1]))
            except BaseException:
                runner.stop("stopped")
                pool.shutdown(cancel_futures=True)
                print(f"Cost until it stopped: at least USD {runner.spent:.2f}", flush=True)
                raise
        bad = [str(n) for n, out in enumerate(done, 1) if out.errors]
        costs = [out.cost for out in done if out.cost is not None]
        show("summary.txt", "\n".join([
            f"labgate {a.tag}: {len(done)} prompts asked, {len(done) - len(bad)} answered with no error"
            + (f"; look at {', '.join(bad)}" if bad else ""),
            *(f"Not asked (--skip): {p.device}: {p.text}" for p in prompts if p.device in a.skip),
            f"Total cost: USD {sum(costs):.2f}" + (
                f", without {len(done) - len(costs)} that reported none" if len(costs) < len(done) else ""),
            "This is NOT a pass yet: a person still has to check the facts in each answer against the devices."]))
    return 1 if bad else 0


def positive(text: str) -> int:
    if not text.isdecimal() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a whole number above 0")
    return int(text)


def main() -> int:
    ap = argparse.ArgumentParser(description="Ask a real agent the README's look-only prompts, with a release's plugin")
    ap.add_argument("tag", help="the release's tag, vX.Y.Z")
    ap.add_argument("--host", default="labgate", help="the gateway's ssh alias, as in the plugin's setting "
                                                      "(default: labgate)")
    ap.add_argument("--skip", action="append", default=[], metavar="DEVICE",
                    help="leave out the prompts for a device you don't have, by its name in the README, such as "
                         "Frigate; may be given again")
    ap.add_argument("--jobs", type=positive, default=3, help="sessions at once (default: 3)")
    ap.add_argument("--model", default="sonnet", help="the model that answers (default: sonnet)")
    ap.add_argument("--timeout", type=positive, default=600, help="seconds for one prompt (default: 600)")
    ap.add_argument("--out", metavar="DIR", help="a new directory for the results (default: one in "
                                                 "~/.local/state/labgate-try-prompts)")
    a = ap.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        return run(a)
    except Refused as e:
        print(f"try-prompts: refused: {clean(str(e))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
