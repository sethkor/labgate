"""packaging/node/labgate-node, the forced command on a Proxmox VE node, run as sshd would run it, as root, with
stand-ins for pct, qm, lxc-info, journalctl and the rest. Nothing here touches a real node.

Its files have to be root's in directories only root can write, so these tests need root (CI's containers have it)."""
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SOURCE = os.path.join(REPO, "packaging", "node", "labgate-node")
EXAMPLE = os.path.join(REPO, "packaging", "node", "labgate-node.toml.example")
PAGE = os.path.join(REPO, "docs", "proxmox-node.md")

# Loads the program, points its fixed paths and limits at the test's, and runs it. The program itself has no test hook:
# nothing in its environment changes them
DRIVER = '''
import importlib.machinery, importlib.util, json, sys
sys.dont_write_bytecode = True
path, settings, log = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3]
loader = importlib.machinery.SourceFileLoader("node", path)
node = importlib.util.module_from_spec(importlib.util.spec_from_loader("node", loader))
loader.exec_module(node)
for k, v in settings.items():
    setattr(node, k, v)
def write(priority, line):
    with open(log, "a", encoding="utf-8") as f:
        f.write(line + "\\n")
node.syslog.syslog = write
sys.argv = [path] + sys.argv[4:]
sys.exit(node.main())
'''


def load():
    loader = importlib.machinery.SourceFileLoader("labgate_node", SOURCE)
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("labgate_node", loader))
    sys.dont_write_bytecode = True
    loader.exec_module(mod)
    return mod


node = load()


def alive(pid):
    """Whether the process still runs, 5 s from now at the latest: a killed one may need a moment."""
    until = time.monotonic() + 5
    while time.monotonic() < until:
        try:
            with open(f"/proc/{pid}/stat", encoding="ascii") as f:
                if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return False
        except OSError:
            return False
        time.sleep(0.05)
    return True


@unittest.skipIf(os.geteuid() != 0, "needs root: the files it reads have to be root's")
class NodeCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="labgate-node-", dir=os.path.expanduser("~root"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for d in ("bin", "pve/lxc", "pve/qemu-server", "pve/nodes/pve-a/lxc", "pve/nodes/pve-a/qemu-server",
                  "pve/nodes/pve-b/lxc", "pve/nodes/pve-b/qemu-server"):
            os.makedirs(self.path(d))
        self.program = shutil.copy(SOURCE, self.path("labgate-node"))
        os.chmod(self.program, 0o755)
        self.write("driver.py", DRIVER)
        self.settings = {
            "CONFIG": self.path("labgate-node.toml"), "PVE": self.path("pve"), "RUN_DIR": self.path("run"),
            "STATE_DIR": self.path("state"),
            "CHILD_ENV": {"PATH": self.path("bin") + ":/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
                          "HOME": "/root"}}
        self.guest("lxc", 104)
        self.guest("qemu-server", 210)
        self.guest("lxc", 105, here=False)
        self.guest("qemu-server", 211, here=False)
        self.config("guests = [104, 105, 106, 210, 211]\n")
        self.fake("lxc-info", "echo RUNNING")
        for name in ("pct", "qm", "journalctl", "systemctl", "df"):
            self.fake(name, "echo ok")

    def path(self, *parts):
        return os.path.join(self.dir, *parts)

    def write(self, name, text, mode=0o644):
        with open(self.path(name), "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(self.path(name), mode)
        return self.path(name)

    def read(self, name):
        try:
            with open(self.path(name), encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def config(self, text):
        return self.write("labgate-node.toml", text)

    def guest(self, folder, number, here=True):
        if here:
            self.write(f"pve/{folder}/{number}.conf", "")
        self.write(f"pve/nodes/{'pve-a' if here else 'pve-b'}/{folder}/{number}.conf", "")

    def fake(self, name, script):
        """A stand-in on PATH that notes its own words (one per line) and environment, then runs script."""
        self.write(f"bin/{name}", f'#!/bin/sh\n{{ echo "== {name}"; printf "%s\\n" "$@"; }} >> {self.path("ran")}\n'
                                  f'env > {self.path("env")}\n{script}\n', 0o755)

    def ran(self, name):
        """The words of each run of a stand-in."""
        runs = [r.split("\n") for r in self.read("ran").split("== ")[1:]]
        return [r[1:-1] for r in runs if r[0] == name]

    def command(self, *argv):
        return [sys.executable, "-I", self.path("driver.py"), self.program, json.dumps(self.settings),
                self.path("log"), *argv]

    def env(self, words):
        return {"PATH": "/usr/bin:/bin", "SSH_CONNECTION": "192.0.2.10 5000 192.0.2.30 22",
                "SSH_ORIGINAL_COMMAND": words, "SSH_CLIENT": "192.0.2.10 5000 22"}

    def call(self, words, *argv):
        """Run it as sshd would for these words. Returns (exit code, stdout, stderr)."""
        p = subprocess.run(self.command(*argv), env=self.env(words), stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=60, check=False)
        out, err = p.stdout.decode(), p.stderr.decode()
        self.assertNotIn("Traceback", err)
        return p.returncode, out, err

    def refused(self, words, code, *says):
        """The call ends with code, saying this, and ran nothing."""
        got, out, err = self.call(words)
        self.assertEqual((got, out), (code, ""), f"{words!r}: {err}")
        for s in says:
            self.assertIn(s, err)
        self.assertEqual(self.read("ran"), "", f"{words!r} ran a program")
        return err

    def log(self):
        return self.read("log").splitlines()


class Words(NodeCase):
    def test_words_that_are_not_a_command_run_nothing(self):
        for words in ("", "sh", "sh -c id", "ping", "ct-exec 104 id", "config /etc/shadow", "--help", "-c id",
                      "help me", "ct-log", "ct-log 104", "ct-log 104 nginx 10 10", "vm-log 210", "ct-check 104",
                      "host-check", "host-check failed extra", "host-check unit", "host-check unit a b",
                      "ct-check 104 zpool", "ct-check 104 nope", "ct-log 104 nginx 0", "ct-log 104 nginx 2001",
                      "ct-log 104 nginx 9999", "ct-log 104 nginx -5",
                      "ct-log 104 nginx 1e3", "ct-log 104 nginx ²", "klog -1000",
                      "klog 1", "klog 00", "klog +1", "klog 2 usb", "klog -b", "klog --since=x",
                      "klog 0 a b", "klog 0 -x", "klog 'a b'", "klog $(id)",
                      "klog 0 " + "a" * 65, "ct-log 'a", "by=Nobody! klog", "by=", "ct-log 104 " + "a" * 1000):
            with self.subTest(words):
                self.refused(words, 2)

    def test_odd_guest_ids_are_refused(self):
        for guest in ("1", "99", "0104", "-104", "104/../105", "../104", "'104\n'", "'104 105'", "1e4", "１０４", "104.",
                      "*", "all", "1234567890"):
            for verb in ("ct-log {} nginx", "vm-log {} nginx", "ct-check {} df", "vm-check {} df"):
                with self.subTest(verb.format(guest)):
                    self.refused(verb.format(guest), 2)

    def test_odd_unit_names_are_refused(self):
        for unit in ("-f", "--file=/etc/shadow", "--root=/x", "/etc/shadow", "../x", "'a b'", "'a\n'", "'a;id'",
                     "'$(id)'", "'`id`'", "'a|id'", "'*'", "'ssh*'", "'a\\\\b'", "é", "''", "a" * 201):
            for words in (f"ct-log 104 {unit}", f"vm-log 210 {unit}", f"ct-check 104 unit {unit}",
                          f"vm-check 210 unit {unit}", f"host-check unit {unit}"):
                with self.subTest(words):
                    self.refused(words, 2)

    def test_the_commands_are_exactly_these(self):
        log = ["--no-pager", "-o", "short-iso", "-n"]
        for words, name, argv in (
                ("ct-log 104 nginx", "pct", ["exec", "104", "--", "journalctl", *log, "100", "-u", "nginx.service"]),
                ("ct-log 104 a@b.timer 7", "pct", ["exec", "104", "--", "journalctl", *log, "7", "-u", "a@b.timer"]),
                ("ct-check 104 df", "pct", ["exec", "104", "--", "df", "-h", "-l"]),
                ("ct-check 104 unit 'dev-\\x2d.device'", "pct",
                 ["exec", "104", "--", "systemctl", "show", "--no-pager", "-p", node.UNIT_SHOWN, "--",
                  "dev-\\x2d.device"]),
                ("vm-log 210 nginx 2000", "qm", ["guest", "exec", "210", "--timeout", "30", "--", "journalctl", *log,
                                                 "2000", "-u", "nginx.service"]),
                ("vm-check 210 ps", "qm", ["guest", "exec", "210", "--timeout", "30", "--", "ps", "-eo",
                                           "pid,user,%cpu,%mem,etime,comm", "--sort=-%cpu"]),
                ("klog", "journalctl", ["-k", "-b", "0", "-o", "short-iso", "--no-pager", "-q"]),
                ("klog -2 usb", "journalctl", ["-k", "-b", "-2", "-o", "short-iso", "--no-pager", "-q"]),
                ("klog 0 404", "journalctl", ["-k", "-b", "0", "-o", "short-iso", "--no-pager", "-q"]),
                ("host-check df", "df", ["-h", "-l"]),
                ("host-check failed", "systemctl", ["--failed", "--no-pager"])):
            with self.subTest(words):
                self.write("ran", "")
                self.call(words)
                self.assertEqual(self.ran(name), [argv])

    def test_no_check_shows_a_programs_arguments(self):
        for kind, table in node.BUILT_IN.items():
            for name, command in table.items():
                with self.subTest(f"{kind} {name}"):
                    self.assertNotIn(command[0], node.SHELLS)
                    self.assertFalse(command[0] == "systemctl" and "status" in command)
                    self.assertFalse(command[0] == "ps" and re.search(r"\b(args|cmd|command)\b", " ".join(command)))

    def test_words_on_the_keys_own_line_win_over_the_callers(self):
        self.assertEqual(self.call("klog", "host-check", "df")[:2], (0, "ok\n"))
        self.assertEqual((self.ran("journalctl"), self.ran("df")), ([], [["-h", "-l"]]))

    def test_programs_get_none_of_the_callers_environment(self):
        self.call("ct-check 104 df")
        names = {line.split("=")[0] for line in self.read("env").splitlines()}
        self.assertEqual({n for n in names if n.startswith("SSH_")}, set())
        self.assertLessEqual(names, {"PATH", "LC_ALL", "HOME", "PWD", "OLDPWD", "SHLVL", "_"})

    def test_help_says_what_is_open(self):
        self.config("guests = [210, 104]\n[checks.ct]\nnginx-config = ['/usr/sbin/nginx', '-t']\n")
        code, out, _ = self.call("help")
        self.assertEqual(code, 0)
        self.assertIn("guests open: 104 210\n", out)
        self.assertRegex(out, r"checks, ct: .*\bnginx-config\b.*\bunit <unit>")
        os.remove(self.path("labgate-node.toml"))
        self.assertIn("guests open: none", self.call("help")[1])


class Guests(NodeCase):
    CALLS = ("ct-log 104 nginx", "ct-check 104 df", "vm-log 210 nginx", "vm-check 210 df")

    def test_guests_are_closed_until_the_config_lists_them(self):
        for text in (None, "", "guests = []\n", "guests = [999]\n"):
            if text is None:
                os.remove(self.path("labgate-node.toml"))
            else:
                self.config(text)
            for words in self.CALLS:
                with self.subTest(f"{text!r} {words}"):
                    self.refused(words, 3, "isn't open")
            self.assertEqual(self.call("host-check df")[0], 0)   # the node's own checks need no list
            self.write("ran", "")

    def test_a_closed_guests_refusal_does_not_say_whether_it_exists(self):
        self.config("guests = []\n")
        known, unknown = self.refused("ct-log 104 nginx", 3), self.refused("ct-log 777 nginx", 3)
        self.assertEqual(known.replace("104", "N"), unknown.replace("777", "N"))

    def test_all_opens_every_guest(self):
        self.config('guests = "all"\n')
        self.assertEqual(self.call("ct-check 104 df")[:2], (0, "ok\n"))

    def test_a_guest_on_another_node(self):
        self.refused("ct-log 105 nginx", 75, "container 105 is on node pve-b")
        self.refused("vm-check 211 df", 75, "VM 211 is on node pve-b")

    def test_a_guest_of_the_other_kind_or_of_no_kind(self):
        self.refused("ct-log 210 nginx", 2, "210 is a VM, not a container: use vm-log")
        self.refused("vm-check 105 df", 2, "105 is a container, not a VM: use ct-log")
        self.refused("ct-log 106 nginx", 4, "no container 106")

    def test_without_the_cluster_files_nothing_runs(self):
        shutil.rmtree(self.path("pve"))
        self.refused("ct-log 104 nginx", 4, "is pve-cluster running")

    def test_a_container_that_is_not_running(self):
        for state, says in (("STOPPED", "stopped"), ("FROZEN", "frozen"), ("", "unknown")):
            with self.subTest(state):
                self.fake("lxc-info", f"echo {state}")
                code, out, err = self.call("ct-log 104 nginx")
                self.assertEqual((code, out), (4, ""))
                self.assertIn(says, err)
                self.assertEqual(self.ran("pct"), [])
        self.assertIn("event=failed", self.log()[-1])
        self.assertIn("reason=not-running", self.log()[-1])

    def test_a_vm_that_is_stopped_or_has_no_agent(self):
        for words in ("VM 210 is not running", "QEMU guest agent is not running", "No QEMU guest agent configured"):
            with self.subTest(words):
                self.fake("qm", f"echo '{words}' >&2; exit 255")
                code, out, err = self.call("vm-log 210 nginx")
                self.assertEqual((code, out), (4, ""))
                self.assertTrue(err.startswith(f"{words}\nlabgate-node: VM 210 gave no answer"), err)   # qm's own words
                self.assertIn("guest agent installed in it", err)

    def test_a_program_that_is_not_installed(self):
        self.settings["CHILD_ENV"] = {"PATH": self.path("bin")}
        code, out, err = self.call("host-check zpool")
        self.assertEqual((code, out), (4, ""))
        self.assertIn("zpool isn't installed", err)

    def test_a_command_that_ends_with_an_error(self):
        self.fake("systemctl", "echo degraded; exit 1")
        self.assertEqual(self.call("host-check running"),
                         (1, "degraded\n", "labgate-node: the command ended with exit code 1\n"))


class VmAnswers(NodeCase):
    def answer(self, text):
        self.write("answer", text)
        self.fake("qm", f"cat {self.path('answer')}")
        return self.call("vm-check 210 df")

    def test_an_answer(self):
        code, out, err = self.answer(json.dumps({"exited": 1, "exitcode": 3, "out-data": "a\x1b[2Jb\n\ud800\u202e\n",
                                                 "err-data": "password=hunter2\x07\n"}))
        self.assertEqual((code, out), (1, "ab\n??\n"))
        self.assertEqual(err, "password=***\nlabgate-node: the command ended with exit code 3\n")

    def test_the_agent_cut_the_output(self):
        code, out, err = self.answer('{"exited": 1, "exitcode": 0, "out-data": "x", "out-truncated": 1}')
        self.assertEqual((code, out), (4, "x\n"))
        self.assertIn("printed too much", err)

    def test_answers_that_make_no_sense(self):
        for text, says in (('{"exited": 0, "pid": 5}', "still running"), ("", "can't be read"), ("[]", "can't be read"),
                           ("nonsense", "can't be read"), ("[" * 100000, "can't be read"),
                           ('"\x1b[2J"', "can't be read")):
            with self.subTest(text[:20]):
                code, out, err = self.answer(text)
                self.assertEqual((code, out), (4, ""))
                self.assertIn(says, err)
        code, out, _ = self.answer('{"exited": 1, "exitcode": "0; id", "out-data": ["x"]}')
        self.assertEqual((code, out), (1, ""))

    def test_an_answer_that_is_too_big(self):
        self.settings["MAX_JSON"] = 1 << 20
        self.fake("qm", "exec yes")
        code, out, err = self.call("vm-log 210 nginx")
        self.assertEqual((code, out), (4, ""))
        self.assertIn("more than 1 MiB", err)

    def test_qms_memory_is_limited(self):
        self.fake("qm", "ulimit -v >&2; exit 1")
        self.assertIn(str(node.QM_MEMORY >> 10), self.call("vm-check 210 df")[2])


class HostileOutput(NodeCase):
    def test_escape_codes_and_invisible_characters_never_come_through(self):
        hostile = self.write("hostile", "a\x1b]0;title\x07b\x1b[2J\x1b[31mc\rd\x00e\x9bf\u202eg\u200bh\ufe01i"
                                        "\U000e0041j\u3164\n")
        with open(hostile, "ab") as f:
            f.write(b"\xff\xfe\x1b\n")
        for words, name in (("ct-log 104 nginx", "pct"), ("host-check df", "df"), ("klog", "journalctl")):
            with self.subTest(words):
                self.fake(name, f"cat {hostile}; cat {hostile} >&2")
                code, out, err = self.call(words)
                self.assertEqual((code, out), (0, "a?]0;title?bc?d?e?f?g?h?i?j?\n\ufffd\ufffd?\n"))
                self.assertEqual(err, out)

    def test_endless_output_is_stopped_and_its_program_killed(self):
        self.settings["MAX_READ"] = 1 << 20
        self.fake("pct", f"echo $$ > {self.path('pid')}; exec yes")
        code, out, err = self.call("ct-log 104 nginx")
        self.assertEqual(code, 4)
        self.assertIn("printed too much", err)
        self.assertEqual(len(out.splitlines()), 2000)
        # Each line of yes is 2 bytes, so this is how far it was read: to the limit and no further
        self.assertEqual(int(re.search(r"(\d+) earlier lines left out", err)[1]), (1 << 19) - 2000)
        self.assertFalse(alive(int(self.read("pid"))))
        self.assertIn("status=size-limit", self.log()[-1])

    def test_a_program_that_never_ends_is_stopped_with_all_it_started(self):
        self.settings["CT_SECONDS"] = 1
        for script in ("echo first; sleep 300 & echo $! > {0}; wait",
                       "echo first; sleep 300 >/dev/null 2>&1 & echo $! > {0}; exec >&- 2>&-; wait"):
            with self.subTest(script):
                self.fake("pct", script.format(self.path("pid")))
                began = time.monotonic()
                code, out, err = self.call("ct-check 104 df")
                self.assertEqual((code, out), (4, "first\n"))
                self.assertIn("took too long", err)
                self.assertLess(time.monotonic() - began, 20)
                self.assertFalse(alive(int(self.read("pid"))))

    def test_something_left_behind_does_not_hold_the_answer_up(self):
        self.fake("pct", f"sleep 300 & echo $! > {self.path('pid')}; echo done")
        began = time.monotonic()
        self.assertEqual(self.call("ct-check 104 df")[:2], (0, "done\n"))
        self.assertLess(time.monotonic() - began, 20)
        self.assertFalse(alive(int(self.read("pid"))))

    def test_a_huge_line_is_cut_and_the_others_still_show(self):
        self.fake("pct", "echo before; head -c 8000000 /dev/zero | tr '\\0' x; echo; echo after")
        code, out, _ = self.call("ct-log 104 nginx")
        lines = out.splitlines()
        self.assertEqual((code, lines[0], lines[2]), (0, "before", "after"))
        self.assertEqual(lines[1], "x" * node.MAX_LINE + " … (line cut)")

    def test_what_is_kept_is_bounded_however_much_comes(self):
        lines = node.Lines()
        for _ in range(64):
            lines.feed(b"y" * 65536)
        self.assertLessEqual(len(lines.part), node.MAX_LINE)
        for _ in range(3000):
            lines.feed(b"z" * 5000 + b"\n")
        self.assertLessEqual(lines.size, node.MAX_SHOWN)
        self.assertLessEqual(len(lines.done()), node.MAX_SHOWN)
        self.assertEqual(lines.dropped + len(lines.kept), 3000)
        lines = node.Lines()
        lines.feed(b"\n" * 100000)
        self.assertEqual(len(lines.kept), node.MAX_LINES)

    def test_hostile_lines_do_not_make_the_masking_slow(self):
        for bad in ("password" * 512, "password=token=" * 270, "://a:" * 800, "--a " * 1000, "key " * 1000,
                    'password="' + "\\" * 4000, "password: " + "a: " * 1300, " " * 4095 + "=", "\x1b[" + "0" * 4000):
            with self.subTest(bad[:20]):
                lines = node.Lines()
                began = time.monotonic()
                for _ in range(50):
                    lines.feed(bad.encode() + b"\n")
                self.assertLess(time.monotonic() - began, 5)

    def test_a_caller_that_hung_up(self):
        self.fake("df", "head -c 1000000 /dev/zero | tr '\\0' '\\n'")
        p = subprocess.Popen(self.command(), env=self.env("host-check df"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()
        err = p.stderr.read().decode()
        p.stderr.close()
        p.wait(60)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("Exception", err)
        self.assertIn("status=ok", self.log()[-1])

    def test_a_caller_that_does_not_read_its_answer(self):
        self.settings["WRITE_SECONDS"] = 1
        self.fake("df", "head -c 1000000 /dev/zero | tr '\\0' 'x' | fold -w 1000")
        p = subprocess.Popen(self.command(), env=self.env("host-check df"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.assertEqual(p.wait(30), -signal.SIGALRM)
        p.stdout.close()

    def test_a_caller_that_does_not_read_a_long_error(self):
        self.settings["WRITE_SECONDS"] = 1
        self.fake("qm", "head -c 200000 /dev/zero | tr '\\0' 'x' | fold -w 4000 >&2; exit 1")
        p = subprocess.Popen(self.command(), env=self.env("vm-check 210 df"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.assertEqual(p.wait(30), -signal.SIGALRM)
        p.stderr.close()

    def test_every_unseen_character_is_shown(self):
        for c in "\u034f\u115f\u1160\u17b4\u180b\u180f\u200d\u2060\u2800\u3164\ufe0f\uffa0\U000e0020\U000e0100":
            with self.subTest(hex(ord(c))):
                self.assertEqual(node.clean(f"a{c}b"), "a?b")


class Masking(NodeCase):
    def mask(self, *lines):
        mask = node.Mask()
        return [mask(node.clean(line)) for line in lines]

    def test_values_of_secret_looking_settings(self):
        for line, want in (
                ("10:00 app[7]: db password=hunter2 user=bob", "10:00 app[7]: db password=*** user=bob"),
                ('{"password":"a b\\"c","user":"bob"}', '{"password":***,"user":"bob"}'),
                ("{'client_secret': 'a b'}", "{'client_secret': ***}"),
                ('m="{\\"api_key\\":\\"xyz\\"}"', 'm="{\\"api_key\\":***'),
                ("credentials: password: hunter2 ok", "credentials: *** ok"),
                ("Authorization: Basic YTpi x", "Authorization: ***"),
                ("sent bearer abcdef123456 to it", "sent bearer *** to it"),
                ("api_key => xyz z", "api_key => *** z"),
                ("COMMAND=/usr/bin/mysql --password hunter2 -u x", "COMMAND=/usr/bin/mysql --password *** -u x"),
                ("GET https://bob:hunter2@h.example.com/x", "GET https://bob:***@h.example.com/x"),
                ("\x1b[36mtoken\x1b[0m=\x1b[1mabc\x1b[0m end", "token=*** end"),
                ('password="never closed here', "password=***"),
                ("username=x,password=ab,cd", "username=x,password=***"),
                ("WG_PSK: abc", "WG_PSK: ***")):
            with self.subTest(line):
                self.assertEqual(self.mask(line), [want])

    def test_what_is_no_secret_stays(self):
        for line in ("tests passed: 3", "systemd-ask-password-wall.service: Deactivated", "PWD=/home/bob",
                     "Accepted publickey for bob from 192.0.2.1 port 5", "keyboard: us", "a=b c: d"):
            with self.subTest(line):
                self.assertEqual(self.mask(line), [line])

    def test_a_value_on_the_next_line_and_private_keys(self):
        self.assertEqual(self.mask("password:", "", "  hunter2", "after"), ["password:", "", "***", "after"])
        begin, end = "-----BEGIN {}PRIVATE" + " KEY-----", "-----END {}PRIVATE" + " KEY-----"
        self.assertEqual(self.mask("x " + begin.format("RSA "), "abc", end.format("RSA "), "after"),
                         ["x ***", "***", "***", "after"])
        never_ends = self.mask(begin.format(""), *["x"] * (node.MAX_KEY_LINES + 1))
        self.assertEqual(never_ends[-2:], ["***", "x"])

    def test_known_gaps_that_the_docs_name(self):
        for line in ("the code is hunter2", "Failed password for hunter2 from 192.0.2.1", "auth=hunter2",
                     "mysql -p hunter2", "user password hunter2", "<password>hunter2</password>",
                     "https://hunter2@h.example.com/x", "cGFzc3dvcmQ9aHVudGVyMg"):
            with self.subTest(line):
                self.assertEqual(self.mask(line), [line])

    def test_every_command_masks(self):
        for words, name in (("ct-log 104 nginx", "pct"), ("ct-check 104 df", "pct"), ("host-check df", "df"),
                            ("klog", "journalctl")):
            with self.subTest(words):
                self.fake(name, "echo password=hunter2; echo token=hunter2 >&2")
                self.assertEqual(self.call(words), (0, "password=***\n", "token=***\n"))

    def test_klogs_text_cannot_be_used_to_guess_a_hidden_value(self):
        self.fake("journalctl", "echo one password=hunter2; echo two USB")
        self.assertEqual(self.call("klog 0 usb")[1], "two USB\n")
        for text in ("hunter2", "password=h", "password=hunter2"):
            with self.subTest(text):
                self.assertEqual(self.call(f"klog 0 {text}")[:2], (0, ""))

    def test_klog_keeps_the_newest_lines_and_says_so(self):
        self.fake("journalctl", "seq 1 2100")
        code, out, err = self.call("klog")
        self.assertEqual((code, out.splitlines()[0], out.splitlines()[-1]), (0, "101", "2100"))
        self.assertIn("100 earlier lines left out", err)


class Configuration(NodeCase):
    def all_refused(self, *says):
        for words in ("host-check df", "klog", "ct-log 104 nginx", "help"):
            with self.subTest(words):
                self.refused(words, 3, *says)

    def test_a_config_it_does_not_understand_refuses_every_call(self):
        check = "[checks.{}]\n{} = {}\n"
        for text in ("guests = [104", "guests = 104", 'guests = "104"', 'guests = ["104"]', "guests = [true]",
                     "guests = [99]", "guests = [-104]", "guests = [104.0]", 'guests = "ALL"', "guest = [104]",
                     "guests = [104]\nguests = [105]", "checks = 1", "[checks.nodes]", "[checks]\nhost = 1",
                     check.format("host", "df", '["/bin/df"]'), check.format("host", "Bad", '["/bin/df"]'),
                     check.format("host", '"a b"', '["/bin/df"]'), check.format("host", "x", "[]"),
                     check.format("host", "x", '"/bin/df -h"'), check.format("host", "x", '["df"]'),
                     check.format("host", "x", '["/bin/df", 1]'), check.format("host", "x", '["/bin/df", ""]'),
                     check.format("host", "x", '["/bin/df", "a\\nb"]'),
                     check.format("host", "x", '["/bin/sh", "-c", "id"]'),
                     check.format("ct", "x", '["/usr/bin/bash", "-c", "UNIT"]'),
                     check.format("vm", "x", '["/bin/x", "--unit=UNIT"]'),
                     check.format("vm", "x", '["/bin/x", "UNIT", "UNIT"]'), "#" + "x" * (64 << 10)):
            with self.subTest(text[:60]):
                self.config(text)
                self.refused("host-check df", 3, "labgate-node.toml", "Every call is refused")
        self.all_refused()

    def test_a_config_that_is_not_utf8(self):
        with open(self.path("labgate-node.toml"), "wb") as f:
            f.write(b"guests = [104] # \xff\n")
        self.all_refused("isn't valid TOML")

    def test_a_config_others_can_change(self):
        config = self.path("labgate-node.toml")
        for mode in (0o664, 0o646, 0o666):
            with self.subTest(oct(mode)):
                os.chmod(config, mode)
                self.all_refused("can be written by", "chmod go-w")
        os.chmod(config, 0o644)
        os.chown(config, 12345, 0)
        self.all_refused("isn't owned by root")

    def test_a_config_in_a_directory_others_can_change(self):
        os.makedirs(self.path("etc"))
        self.settings["CONFIG"] = self.path("etc", "c.toml")
        self.write("etc/c.toml", "guests = [104]\n")
        self.assertEqual(self.call("host-check df")[0], 0)
        self.write("ran", "")
        os.chmod(self.path("etc"), 0o1777)   # the sticky bit is no excuse
        self.all_refused("can be written by")
        os.chmod(self.path("etc"), 0o755)
        os.chown(self.path("etc"), 12345, 0)
        self.all_refused("isn't owned by root")

    def test_links_are_followed_only_where_root_made_them(self):
        real = self.write("real.toml", "guests = [104]\n")
        link = self.path("labgate-node.toml")
        os.remove(link)
        os.symlink("real.toml", link)
        self.assertEqual(self.call("ct-check 104 df")[0], 0)
        self.write("ran", "")
        os.lchown(link, 12345, 12345)
        self.all_refused("isn't root's")
        os.remove(link)
        os.makedirs(self.path("open"))
        os.symlink(real, self.path("open", "hop"))
        os.chmod(self.path("open"), 0o777)   # root's link to root's file, by way of a directory anyone can change
        os.symlink(self.path("open", "hop"), link)
        self.all_refused("can be written by")
        os.remove(link)
        os.symlink(link, link)
        self.all_refused("too many")

    def test_a_config_that_is_no_file(self):
        os.remove(self.path("labgate-node.toml"))
        os.mkdir(self.path("labgate-node.toml"))
        self.all_refused("isn't a regular file")
        os.rmdir(self.path("labgate-node.toml"))
        os.mkfifo(self.path("labgate-node.toml"))   # opening one would wait for ever
        self.all_refused("isn't a regular file")

    def test_the_program_itself_has_to_be_roots(self):
        os.chmod(self.program, 0o775)
        self.all_refused("can be written by")

    def test_the_example_config(self):
        with open(EXAMPLE, encoding="utf-8") as f:
            text = f.read()
        self.config(text)
        self.assertIn("guests open: none", self.call("help")[1])
        for line in ("guests = []\n", "# guests = \"all\"\n"):   # with every other commented-out line in use
            self.assertIn(line, text)
            text = text.replace(line, "")
        text = re.sub(r"(?m)^# ((?:guests|[a-z-]+) = [\[])", r"\1", text)
        self.assertEqual({k: list(v) for k, v in tomllib.loads(text)["checks"].items()},
                         {"host": ["disk-health", "timers"], "ct": ["nginx-config"], "vm": ["enabled"]})
        self.config(text)
        self.assertIn("guests open: 104 210\n", self.call("help")[1])


class OwnChecks(NodeCase):
    def test_they_run_exactly_as_written(self):
        self.write("bin/mine", f'#!/bin/sh\nprintf "%s\\n" "$@" > {self.path("mine")}\necho password=x\n', 0o755)
        self.config(f"guests = [104, 210]\n[checks.host]\nmine = ['{self.path('bin', 'mine')}', '$HOME; id', 'UNIT']\n"
                    "[checks.ct]\nnginx-config = ['/usr/sbin/nginx', '-t']\n"
                    "[checks.vm]\nenabled = ['/usr/bin/systemctl', 'is-enabled', '--', 'UNIT']\n")
        self.assertEqual(self.call("host-check mine reboot"), (0, "password=***\n", ""))
        self.assertEqual(self.read("mine"), "$HOME; id\nreboot.service\n")   # never a bare word a program might run
        self.call("ct-check 104 nginx-config")
        self.assertEqual(self.ran("pct"), [["exec", "104", "--", "/usr/sbin/nginx", "-t"]])
        self.call("vm-check 210 enabled nginx")
        self.assertEqual(self.ran("qm")[0][5:], ["--", "/usr/bin/systemctl", "is-enabled", "--", "nginx.service"])
        self.write("ran", "")
        self.refused("host-check mine", 2)
        self.refused("host-check mine --help", 2)
        self.refused("ct-check 104 nginx-config x", 2)
        self.refused("host-check nginx-config", 2)   # a container's check isn't the node's

    def test_a_program_others_can_change_is_not_run(self):
        mine = self.write("bin/mine", f"#!/bin/sh\necho x > {self.path('ran')}\n", 0o755)
        self.config(f"[checks.host]\nmine = ['{mine}']\n")
        for change in (lambda: os.chmod(mine, 0o775), lambda: (os.chmod(mine, 0o755), os.chown(mine, 12345, 0)),
                       lambda: (os.chown(mine, 0, 0), os.chmod(self.path("bin"), 0o777))):
            change()
            self.refused("host-check mine", 3)
        os.chmod(self.path("bin"), 0o755)
        os.remove(mine)
        self.refused("host-check mine", 4, "isn't installed")
        os.symlink(shutil.which("sh"), mine)
        self.refused("host-check mine", 3, "is a shell")


class AuditLines(NodeCase):
    def test_a_call_has_a_line_before_and_after(self):
        self.call("by=agent@192.0.2.20 ct-log 104 nginx 5")
        start, end = self.log()
        common = (r"from=192\.0\.2\.10 by=agent@192\.0\.2\.20 cmd=ct-log guest=104 unit=nginx\.service lines=5 ")
        first = re.fullmatch(r"event=call id=\S+-\w{1,8}-(\d+) " + common + "status=start", start)
        last = re.fullmatch(r"event=call id=\S+-\w{1,8}-(\d+) " + common + r"status=ok exit=0 seconds=\d+", end)
        self.assertEqual(int(last[1]), int(first[1]) + 1)

    def test_refusals_are_logged_without_the_callers_words(self):
        for words, reason in (("hunter2", "usage"), ("ct-log 104 'hunter2 x'", "usage"), ("klog 0 'hunter2!'", "usage"),
                              ("by=hunter2! klog", "usage"), ("ct-log 777 hunter2", "guest-closed"),
                              ("host-check hunter2", "usage"), ("ct-log 'hunter2", "usage")):
            with self.subTest(words):
                self.refused(words, 2 if reason == "usage" else 3)
                self.assertRegex(self.log()[-1], rf"^event=refused id=\S+ from=192\.0\.2\.10 .*reason={reason}$")
        self.call("klog 0 hunter2")
        self.assertIn("filter=yes", self.log()[-1])
        self.assertNotIn("hunter2", "\n".join(self.log()))

    def test_one_call_cannot_forge_a_line(self):
        env = {**self.env("klog"), "SSH_CONNECTION": 'x"\x1b[2J\\=event=call\u2028y 1 192.0.2.30 22'}
        subprocess.run(self.command(), env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
        self.assertEqual(len(self.log()), 2)
        self.assertIn(" from=x__[2J__event_call ", self.log()[0])
        self.assertEqual(node.token('a b"c=d\\e\nf\x1b' + "g" * 300)[:12], "a_b_c_d_e_f_")
        self.assertTrue(all(line.startswith("event=") and " id=" in line for line in self.log()), self.log())

    def test_a_log_that_cannot_be_numbered_stops_nothing(self):
        self.write("state", "a file, not a directory")
        self.assertEqual(self.call("host-check df")[0], 0)
        self.assertRegex(self.log()[-1], r"id=\S+-\? ")

    def test_a_signal_kills_the_program_and_is_logged(self):
        self.fake("pct", f"echo $$ > {self.path('pid')}; exec sleep 300")
        p = subprocess.Popen(self.command(), env=self.env("ct-check 104 df"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        until = time.monotonic() + 30
        while not self.read("pid").strip() and time.monotonic() < until:
            time.sleep(0.05)
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(30), 4)
        self.assertFalse(alive(int(self.read("pid"))))
        self.assertIn("reason=interrupted", self.log()[-1])


class AtOnce(NodeCase):
    FDS = "for f in /proc/$$/fd/*; do readlink $f; done"

    def test_the_slot_reaches_programs_on_the_node_but_never_a_container(self):
        self.fake("df", self.FDS)
        self.assertIn("/run/slot-0", self.call("host-check df")[1])
        self.fake("pct", self.FDS)
        out = self.call("ct-check 104 df")[1]
        self.assertIn("pipe:", out)
        self.assertNotIn("slot", out)
        known = ("pipe:", "/dev/null", self.path("bin", "pct"))   # and the shell's own script
        self.assertEqual([f for f in out.splitlines() if not f.startswith(known)], [])

    def test_a_call_keeps_its_slot_until_its_answer_is_read(self):
        self.fake("df", "head -c 1000000 /dev/zero | tr '\\0' 'x' | fold -w 1000")
        p = subprocess.Popen(self.command(), env=self.env("host-check df"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        until = time.monotonic() + 30
        while "status=ok" not in self.read("log") and time.monotonic() < until:
            time.sleep(0.05)
        with open(self.path("run", "slot-0"), "w", encoding="ascii") as f:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            p.stdout.read()
            p.stdout.close()
            self.assertEqual(p.wait(30), 0)
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_only_so_many_calls_run_at_once(self):
        os.makedirs(self.path("run"))
        held = []
        for n in range(node.MAX_AT_ONCE):
            f = open(self.path("run", f"slot-{n}"), "w", encoding="ascii")  # noqa: SIM115  # held open, as a call would
            self.addCleanup(f.close)
            fcntl.flock(f, fcntl.LOCK_EX)
            held.append(f)
        self.refused("host-check df", 4, "already running")
        held[2].close()
        self.assertEqual(self.call("host-check df")[0], 0)


class Docs(unittest.TestCase):
    def test_the_page_has_every_check_and_limit(self):
        with open(PAGE, encoding="utf-8") as f:
            page = f.read()
        for name in node.HOST_CHECKS:
            with self.subTest(name):
                self.assertIn(f"`{name}`", page)
        for text in (f"{node.MAX_LINES:,} lines", f"{node.CT_SECONDS} seconds", f"{node.VM_SECONDS} seconds",
                     f"{node.VM_SECONDS + node.VM_GRACE} seconds", f"{node.HOST_SECONDS} seconds", node.CONFIG):
            with self.subTest(text):
                self.assertIn(text, page)


if __name__ == "__main__":
    unittest.main()
