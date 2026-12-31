"""The plugin's labgate-setup skill against the installer: the flags, device types, questions, paths, key commands and
download commands it gives a user are the installer's (packaging/proxmox/labgate-install.sh) and the README's, and its
links lead somewhere. Then it's followed as a new user would, with dry runs of the installer on a terminal: every device
type, on a Proxmox VE node and on a Debian or Ubuntu machine (both faked), and the Docker keys file. Nothing is
installed or downloaded. Needs bash, ssh-keygen and sha256sum."""

import os
import pty
import re
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "plugin", "skills", "labgate-setup", "SKILL.md")
INSTALLER = os.path.join(ROOT, "packaging", "proxmox", "labgate-install.sh")
REPO_URL = "https://github.com/sethkor/labgate"
SECRET = "not-a-real-device-key"   # noqa: S105  typed at the hidden prompt, and never shown
PIN = "AB:" * 31 + "AB"
# The two a real run reads from the device, which a dry run doesn't
PINNED = ("unifi-access", "frigate")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def blocks(text):
    """The fenced blocks' text, each without its indent."""
    found = re.findall(r"^( *)```\w*\n(.*?)^\1```$", text, re.MULTILINE | re.DOTALL)
    return ["".join(line[len(indent):] if line.strip() else "\n" for line in body.splitlines(True))
            for indent, body in found]


def block(text, has):
    found = [b for b in blocks(text) if has in b]
    if len(found) != 1:
        raise AssertionError(f"{len(found)} blocks have {has!r}, not 1")
    return found[0]


def flag_rows(skill):
    """The flag table: what to type (one flag or more) -> when to."""
    return dict(re.findall(r"^\| `(--[^`]+)` \| (.+) \|$", skill, re.MULTILINE))


def device_types(skill):
    """The device table's types: its second column, but not that column's heading (a flag)."""
    return re.findall(r"^\| [^|]+ \| `([a-z][a-z-]*)` \| ", skill, re.MULTILINE)


def installer_flags(installer):
    options = installer.split("while [[ $# -gt 0 ]]; do", 1)[1].split("\ndone\n", 1)[0]
    return {f for names in re.findall(r"^ +([-a-z|]+)\)", options, re.MULTILINE) for f in names.split("|")}


def differences(skill, installer):
    """What the skill says that the installer doesn't, a line for each."""
    out = []
    run = block(skill, "bash labgate-install.sh")
    used = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", run.split("bash labgate-install.sh", 1)[1]))
    for flags in flag_rows(skill):
        used |= set(re.findall(r"(?<!\S)--[a-z][a-z-]*", flags))
    out += [f"no flag {f}" for f in sorted(used - installer_flags(installer))]

    types = re.search(r"^TYPES=\((.*)\)$", installer, re.MULTILINE)[1].split()
    rows = device_types(skill)
    out += [f"device type {t} is only in one" for t in sorted(set(types) ^ set(rows))]

    # Questions and answers it tells the user to look for, word for word
    text = " ".join(skill.split())
    out += [f"the installer never says {words!r}" for words in (
        "Is this a different machine from the one your agent runs on?", "Its URL",
        "Did Frigate make its own certificate?", "Use it?", "Slack webhook URL", "Go ahead?",
        "labgate is running", "didn't answer the check yet") if words not in text or words not in installer]
    # And what it takes from the installer: paths, the agent's Host entry, the keys file's options, the key commands
    for value in ("/etc/ssh/authorized_keys/labgate", "/var/lib/labgate", "/etc/labgate/labgate-api",
                  "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/labgate_gw_admin", "Host labgate-admin"):
        if value not in skill or value not in installer:
            out.append(f"{value!r} is only in one")
    entry = block(skill, "Host labgate\n").replace("gw.example.com", "$ADDR")
    identity = re.search(r'\bAGENT_IDENTITY="([^"]+)"', installer)[1]
    if f"\n{entry}" not in installer.replace("$AGENT_IDENTITY", identity):
        out.append("the Host labgate entry")
    make = re.search(r"ssh-keygen (-t \S+ -b \d+) -f ~/\.ssh/labgate_gw\n", installer)
    if not make or f"ssh-keygen -q {make[1]} " not in block(skill, "labgate-agent"):
        out.append("the agent's key command")
    lines = {role: options for options, role in
             re.findall(r'(restrict[a-z,]*),from=\\"[^"]+\\",command=\\"\$WRAPPER (\w+)\\"', installer)}
    for role in ("agent", "admin"):
        if not re.search(rf'^{lines.get(role)},from="[\d.]+",command="/usr/local/bin/labgate-ssh {role}" ',
                         block(skill, "restrict,"), re.MULTILINE):
            out.append(f"the {role} key's line")
    return out


def anchors(markdown):
    """A page's heading anchors, as GitHub makes them."""
    seen, out = {}, set()
    text = re.sub(r"^```.*?^```$", "", markdown, flags=re.MULTILINE | re.DOTALL)
    for title in re.findall(r"^#+ +(.+?) *$", text, re.MULTILINE):
        title = re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        n = seen[slug] = seen.get(slug, -1) + 1
        out.add(f"{slug}-{n}" if n else slug)
    return out


def on_terminal(command, cwd, env, answer):
    """bash -c COMMAND on a terminal, each question (output ending ": ") answered with answer(the question's line):
    its exit code, what it showed, and the questions that got more than Enter."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            os.execvpe("bash", ["bash", "-c", command], env)   # noqa: S606  fixed commands from the skill
        finally:
            os._exit(127)
    shown, since, told, end = b"", b"", [], time.monotonic() + 120
    while time.monotonic() < end:
        if not select.select([fd], [], [], 1)[0]:
            continue
        try:
            data = os.read(fd, 4096)
        except OSError:   # it ended
            break
        if not data:
            break
        shown += data
        since += data
        if since.endswith(b": "):
            question = since.decode(errors="replace").splitlines()[-1]
            reply = answer(question)
            if reply:
                told.append(question)
            os.write(fd, reply.encode() + b"\n")
            since = b""
    else:
        os.kill(pid, signal.SIGKILL)
    _, status = os.waitpid(pid, 0)
    os.close(fd)
    return os.waitstatus_to_exitcode(status), shown.decode(errors="replace").replace("\r\n", "\n"), told


def user(question):
    """What the skill tells the user to answer; Enter for the rest."""
    if question.startswith("Is this a different machine"):
        return "y"
    if question.startswith("The ") and "typing is hidden" in question:
        return SECRET
    return ""


class Text(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.skill, cls.installer = read(SKILL), read(INSTALLER)

    def test_front_matter(self):
        head = re.match(r"---\nname: (\S+)\ndescription: (.+)\n---\n", self.skill)
        self.assertIsNotNone(head, "a name and a one-line description, which decide when the skill is used")
        self.assertEqual(head[1], os.path.basename(os.path.dirname(SKILL)))
        self.assertLessEqual(len(head[2]), 1024)   # a skill's limit

    def test_it_agrees_with_the_installer(self):
        self.assertEqual(differences(self.skill, self.installer), [])

    def test_a_change_in_the_installer_is_noticed(self):
        """The check above, on installers changed in one place each: it must find every one."""
        run = block(self.skill, "bash labgate-install.sh")
        flags = set(re.findall(r"(?<!\S)--[a-z][a-z-]*", run + " ".join(flag_rows(self.skill)))) - {"--ignore-missing"}
        self.assertGreater(len(flags), 10)
        types = device_types(self.skill)
        self.assertEqual(len(types), 7)
        changes = [(rf"(?m)^( +|.*\|){f}(?=[|)])", r"\1--renamed") for f in sorted(flags)]
        changes += [(rf"(?m)^(TYPES=\(.*)\b{t}\b(?=[ )])", r"\1renamed") for t in types]
        changes += [(r"(?m)^TYPES=\(", "TYPES=(new-device "), ("Go ahead", "Continue"),
                    ("Its URL", "The URL"), ("Did Frigate make", "Has Frigate made"), (r"Use it\?", "Is it right?"),
                    ("Slack webhook URL", "Webhook"), ("a different machine", "another machine"),
                    ("labgate is running", "labgate runs"),
                    ("didn't answer the check yet", "failed"), ("-t ecdsa -b 384", "-t mldsa87-p384"),
                    (r"~/\.ssh/labgate_gw\b", "~/.ssh/labgate"), ("/var/lib/labgate", "/srv/labgate"),
                    ("/etc/ssh/authorized_keys/labgate", "/etc/ssh/labgate"), ("  User labgate", "  User gateway"),
                    ("restrict,pty,from", "restrict,from")]
        for old, new in changes:
            with self.subTest(change=old):
                changed = re.sub(old, new, self.installer)
                self.assertNotEqual(changed, self.installer)
                self.assertNotEqual(differences(self.skill, changed), [])

    def test_the_download_commands_are_the_readmes(self):
        readme = blocks(read(os.path.join(ROOT, "README.md")))
        self.assertIn(block(self.skill, "curl "), readme)
        start = block(self.skill, "bash labgate-install.sh").split(" \\\n")[0]
        self.assertIn(start + "\n", readme)

    def test_the_docker_part_is_the_docker_guides(self):
        guide = read(os.path.join(ROOT, "docs", "docker.md"))
        self.assertIn("from **Set it up**", " ".join(self.skill.split()))
        steps = guide.split("\n## Set it up\n", 1)[1].split("\n## ", 1)[0]
        steps = re.split(r"^\*\*\d+\. ", steps, flags=re.MULTILINE)[1:]
        self.assertIn("step 6 of its guide", " ".join(self.skill.split()))
        self.assertIn(" setkey ", steps[5])
        self.assertIn("agent's computer", steps[-1])   # its last step, the one that isn't the user's
        self.assertIn("`Port 2222`", self.skill)
        self.assertIn("  Port 2222\n", steps[-1])
        for words in ("`labgate/authorized_keys`", "`docker logs labgate`", "`docker restart labgate`"):
            self.assertIn(words, self.skill)
            self.assertIn(words.strip("`"), guide)

    def test_no_version_that_goes_stale(self):
        text = re.sub(r"\b\d+\.\d+\.\d+\.\d+\b", "", self.skill)   # addresses
        self.assertEqual(re.findall(r"\b\d+\.\d+\.\d+\b", text), [])

    def test_no_flag_that_takes_a_secret_or_drops_a_check(self):
        for flag in ("--device-key-file", "--slack-webhook", "--generate-agent-key", "--device-tls-insecure"):
            self.assertIn(flag, installer_flags(self.installer))
            self.assertNotIn(flag, self.skill)
        self.assertNotIn("--allow-old-keys", self.skill)   # install.sh's, for a weak SSH key

    def test_links_lead_somewhere(self):
        links = re.findall(r"\]\(([^)\s]+)\)", self.skill)
        self.assertGreater(len(links), 10)
        for link in links:
            with self.subTest(link=link):
                url, _, anchor = link.partition("#")
                if url in (f"{REPO_URL}/releases/latest", f"{REPO_URL}/discussions"):
                    continue
                if not url:
                    page = self.skill
                elif url == REPO_URL:
                    page = read(os.path.join(ROOT, "README.md"))
                else:
                    self.assertTrue(url.startswith(f"{REPO_URL}/blob/main/"))
                    page = read(os.path.join(ROOT, url.removeprefix(f"{REPO_URL}/blob/main/")))
                if anchor:
                    self.assertIn(anchor, anchors(page))


class Followed(unittest.TestCase):
    """The skill's commands, run in order as a user pastes them, the installer's with --dry-run."""

    @classmethod
    def setUpClass(cls):
        cls.skill = read(SKILL)
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.home = os.path.join(cls.tmp.name, "home")
        release = os.path.join(cls.tmp.name, "release")
        cls.host = os.path.join(cls.tmp.name, "host")   # where the user downloads the installer
        for d in (cls.home, release, cls.host):
            os.mkdir(d)
        cls.env = {**os.environ, "HOME": cls.home}
        # The computers' keys, by the skill's own commands (the admin's with no passphrase, as nobody types one here)
        cls.make = block(cls.skill, "labgate-agent")
        subprocess.run(["bash", "-c", cls.make], env=cls.env, check=True, capture_output=True, timeout=60)
        admin = block(cls.skill, "~/.ssh/labgate_gw_admin\n").strip()
        subprocess.run(["bash", "-c", f"{admin} -q -N ''"], env=cls.env, check=True, capture_output=True, timeout=60)
        cls.keys = {f"{who}_PUBLIC_KEY": " ".join(read(os.path.join(cls.home, ".ssh", name)).split()[:2])
                    for who, name in (("AGENT", "labgate_gw.pub"), ("ADMIN", "labgate_gw_admin.pub"))}
        # A release as release.yml makes it, and a curl that serves it
        subprocess.run(["bash", os.path.join(ROOT, "tools", "pin-installer.sh"), "v9.9.9", "0" * 64, INSTALLER,
                        os.path.join(release, "labgate-install.sh")], check=True, capture_output=True, timeout=60)
        with open(os.path.join(release, "SHA256SUMS"), "w", encoding="utf-8") as f:
            subprocess.run(["sha256sum", "labgate-install.sh"], cwd=release, check=True, stdout=f, timeout=60)
            f.write("0" * 64 + "  labgate-v9.9.9.tar.gz\n")   # not downloaded here: --ignore-missing
        cls.bin = {"machine": os.path.join(cls.tmp.name, "machine"), "node": os.path.join(cls.tmp.name, "node")}
        curl = (f'#!/bin/sh\ncase $2 in {REPO_URL}/releases/download/v9.9.9/*) cp "{release}/${{2##*/}}" . ;;\n'
                '*) exit 1 ;; esac\n')
        for where, tools in (("machine", {"curl": curl}), ("node", {"curl": curl, "pct": "#!/bin/sh\nexit 1\n"})):
            os.mkdir(cls.bin[where])
            for name, text in tools.items():
                path = os.path.join(cls.bin[where], name)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                os.chmod(path, 0o755)
        download = block(cls.skill, "curl ").replace("X.Y.Z", "9.9.9")
        got = subprocess.run(["bash", "-e", "-c", download], cwd=cls.host, env=cls.on("machine"), check=True,
                             capture_output=True, text=True, timeout=60)
        if "labgate-install.sh: OK" not in got.stdout:
            raise AssertionError(got.stdout + got.stderr)

    @classmethod
    def on(cls, where, system="debian 13"):
        """The environment there: a Proxmox VE node (it has pct), or a plain machine running system."""
        name, version = system.split()
        path = os.path.join(cls.tmp.name, f"os-release-{name}-{version}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f'ID={name}\nVERSION_ID="{version}"\n')
        return {**cls.env, "PATH": cls.bin[where] + os.pathsep + os.environ["PATH"], "LABGATE_OS_RELEASE": path}

    def command(self, *extra, device="proxmox-ve", admin=True):
        """The skill's install command, filled in for one device type."""
        text = block(self.skill, "bash labgate-install.sh")
        lines = [line.removesuffix(" \\") for line in text.rstrip("\n").split("\n")]
        if not admin:
            lines = [line for line in lines if "--admin-" not in line]
        if not device.startswith("proxmox-"):
            lines = [line for line in lines if "--device-token-id" not in line]
        text = " \\\n".join(lines).replace("--device-type proxmox-ve", f"--device-type {device}")
        for name, key in self.keys.items():
            text = text.replace(name, key)
        if device in PINNED:
            extra += ("--device-cert-sha256", PIN)
        return " ".join([text, *extra, "--dry-run"])

    def dry_run(self, where, command, system="debian 13"):
        if where == "machine" and (shutil.which("pct") or os.path.isdir("/etc/pve")):
            self.skipTest("this is a Proxmox VE node")
        rc, out, told = on_terminal(command, self.host, self.on(where, system), user)
        self.assertEqual(rc, 0, out)
        self.assertNotIn(SECRET, out)
        # Only what the skill says needs an answer got one
        self.assertEqual(len(told), 2 if where == "machine" else 1, out)
        agent = self.keys["AGENT_PUBLIC_KEY"]
        self.assertIn(f'restrict,from="192.0.2.10",command="/usr/local/bin/labgate-ssh agent" {agent} agent', out)
        self.assertIn("container 900" if where == "node" else "install labgate on this machine", out)
        return out

    def test_the_key_is_never_overwritten(self):
        ssh = os.path.join(self.home, ".ssh")
        before = {n: read(os.path.join(ssh, n)) for n in os.listdir(ssh)}
        again = subprocess.run(["bash", "-c", self.make], env=self.env, check=True, capture_output=True, text=True,
                               timeout=60)
        self.assertEqual(again.stdout, "already there: nothing made\n")
        self.assertEqual({n: read(os.path.join(ssh, n)) for n in os.listdir(ssh)}, before)

    def test_every_device_type_on_a_node_and_on_a_machine(self):
        types = device_types(self.skill)
        for device in types:
            for where, extra in (("node", ()), ("machine", ("--shared-host",))):
                with self.subTest(device=device, where=where):
                    out = self.dry_run(where, self.command(*extra, device=device))
                    self.assertIn(f"add {device} ({device}) at https://pve.example.com", out)
                    self.assertIn('restrict,pty,from="192.0.2.20",command="/usr/local/bin/labgate-ssh admin" ', out)

    def test_every_system_it_names(self):
        for system, says in (("debian 12", "Debian 12 or 13"), ("debian 13", "Debian 12 or 13"),
                             ("ubuntu 24.04", "Ubuntu Server 24.04 or 26.04 LTS"),
                             ("ubuntu 26.04", "Ubuntu Server 24.04 or 26.04 LTS")):
            with self.subTest(system=system):
                self.assertIn(says, " ".join(self.skill.split()))
                self.dry_run("machine", self.command("--dedicated-host"), system)

    def test_every_row_of_the_flag_table(self):
        for flags, when in flag_rows(self.skill).items():
            with self.subTest(flags=flags):
                here = when.startswith("Installing on another machine")
                device = "frigate" if "Frigate" in when else "proxmox-ve"
                extra = [] if flags in block(self.skill, "bash labgate-install.sh") else [flags]
                if not here and "--ip " not in flags:   # goes with either
                    self.dry_run("machine", self.command(*extra, "--shared-host", device=device,
                                                         admin=flags != "--no-admin-key"))
                self.dry_run("machine" if here else "node",
                             self.command(*extra, device=device, admin=flags != "--no-admin-key"))

    def test_the_docker_keys_file(self):
        text = block(self.skill, "restrict,")
        for name, key in self.keys.items():
            text = text.replace(name, key)
        path = os.path.join(self.tmp.name, "authorized_keys")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        done = subprocess.run(["bash", os.path.join(ROOT, "install.sh"), "--check-keys", "--keys", path],
                              check=False, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
