"""tools/scan-site-data.sh: finds what it should, passes what it should.

The fixtures are built at run time from pieces, so this file itself holds no address, MAC or token for the
scanner to find when it scans the repo.
"""

import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "..", "tools", "scan-site-data.sh")


def dotted(*parts):
    return ".".join(str(p) for p in parts)


def joined(sep, *parts):
    return sep.join(str(p) for p in parts)


def coloned(*parts):
    return ":".join(parts)


class ScanSiteData(unittest.TestCase):
    def git(self, d, *args, stdin=None):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
        return subprocess.run(["git", "-C", d, *args], check=True, env=env, capture_output=True, text=True,
                              input=stdin).stdout.strip()

    def scan(self, content, *args, history=False):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "f.txt"), "w") as f:
                f.write(content)
            if history:
                env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                           GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")
                for c in (["init", "-q"], ["add", "f.txt"], ["commit", "-qm", "one"], ["rm", "-q", "f.txt"],
                          ["commit", "-qm", "two"]):
                    subprocess.run(["git", "-C", d, *c], check=True, env=env)
            r = subprocess.run(["bash", SCAN, *args, d], check=False, capture_output=True, text=True)
            return r.returncode, r.stdout

    def assertHit(self, content, category, *args):
        code, out = self.scan(content, *args)
        self.assertEqual(code, 1, out)
        self.assertIn(category, out)

    def assertClean(self, content, *args):
        code, out = self.scan(content, *args)
        self.assertEqual(code, 0, out)

    def test_private_ipv4(self):
        for ip in (dotted(10, 1, 2, 3), dotted(172, 20, 0, 1), dotted(192, 168, 7, 9), dotted(100, 64, 0, 1)):
            self.assertHit(f"host {ip} here\n", "private-ipv4")

    def test_public_ipv4(self):
        self.assertHit(f"wan {dotted(8, 8, 4, 4)}\n", ": ipv4:")

    def test_documentation_ipv4_allowed(self):
        self.assertClean(" ".join([dotted(192, 0, 2, 10), dotted(198, 51, 100, 1), dotted(203, 0, 113, 5),
                                   dotted(127, 0, 0, 1), dotted(0, 0, 0, 0), dotted(255, 255, 255, 0)]) + "\n")

    def test_not_an_address(self):
        self.assertClean(f"version {dotted(1, 2, 3, 4, 5)} and {dotted(999, 1, 1, 1)}\n")

    def test_ipv4_beside_letters_and_underscores(self):
        ip = dotted(10, 1, 2, 3)
        for text in (f"host_{ip}", f"{ip}_gw", f"v{ip}", f"{ip}x"):
            with self.subTest(text=text):
                self.assertHit(text + "\n", "private-ipv4")
        self.assertHit(f"wan_{dotted(8, 8, 4, 4)}_gw\n", ": ipv4:")

    def test_ipv4_joined_by_dashes_or_underscores(self):
        dashed = joined("-", 10, 0, 1, 5)
        for text in (f"ip-{dashed}.ec2.internal", f"IP{dashed}", f"host-{dashed}", f"a1-ip-{dashed}",
                     f"gw_{joined('_', 192, 168, 7, 9)}_lan", f"ip-{dashed}-2", f"web-01-ip-{dashed}",
                     # A date or a grouped integer that makes a private address can't be told from one
                     joined("-", 10, 12, 26, 14), joined("_", 10, 100, 200, 100)):
            with self.subTest(text=text):
                self.assertHit(text + "\n", "private-ipv4")
        self.assertHit(f"ec2-{joined('-', 8, 8, 4, 4)}.compute.example.com\n", ": ipv4:")

    def test_zero_padded_ipv4(self):
        self.assertHit(dotted("010", "001", "002", "003") + "\n", "private-ipv4")
        self.assertHit(dotted("008", "008", "004", "004") + "\n", ": ipv4:")
        self.assertClean(dotted("192", "000", "002", "010") + "\n")

    def test_numbers_that_are_not_addresses(self):
        """Hashes, UUIDs, commit SHAs and AWS account numbers stay clean, and so do versions, dates and grouped integers
        that don't make a private address, and the documentation ranges in every form."""
        for text in ("v1.2.3.4 1.2.3.4rc1 tool1.2.3.4", "01.02.03.04", "1-2-3-4 and 2026-12-27-01", "10_000_000_000",
                     "v0.1.2.3", "0-5-10-15 0_1_2_3", "on the Mac: 0123456789ab", "this Mac (0123456789ab)",
                     "ip-192-0-2-10 host_192.0.2.10 198.51.100.1_gw v203.0.113.5 ec2-203-0-113-5",
                     "123e4567-e89b-12d3-a456-426614174000", "e3b0c44298fc" + "1c149afbf4c8996fb924",
                     "commit 0123456789ab", "account 123456789012", "on the Mac: 123456789012",
                     "mac 0123456789abcdef", "bc2411" + "0123456789abcdef", "1234.5678.9012", "dead.beef.cafe",
                     "HMAC: 0123456789ab"):
            with self.subTest(text=text):
                self.assertClean(text + "\n")

    def test_ipv6(self):
        self.assertHit("ula " + coloned("fd12", "3456", "789a", "", "1") + "\n", "private-ipv6")
        self.assertClean("docs " + "2001:db8::1 and a[1::2]\n")

    def test_mac(self):
        self.assertHit("mac " + coloned("bc", "24", "11", "aa", "bb", "cc") + "\n", "mac")
        self.assertClean("doc mac " + coloned("00", "00", "5e", "00", "53", "01") + "\n")

    def test_mac_other_forms(self):
        bare = "02ab" + "34cd" + "56ef"
        for text in (f"mac_{coloned('02', 'ab', '34', 'cd', '56', 'ef')}_gw", ".".join((bare[:4], bare[4:8], bare[8:])),
                     f"mac={bare}", f'"macAddress": "{bare}"', f'"wlanMac":"{bare.upper()}"', f"MAC address is {bare}",
                     f"bssid {bare}", f"mac=0x{bare}", f"Mac: {bare}", f"the MAC: {bare}", f"the Mac address: {bare}",
                     "0x" + "bc24" + "11" + "aabbcc", "vm " + "bc24" + "11" + "aabbcc", "5254" + "00" + "123456"):
            with self.subTest(text=text):
                self.assertHit(text + "\n", ": mac:")
        self.assertClean("mac 00005e005301 or 0000.5e00.5301, mac=000000000000 mac=ffffffffffff\n")

    def test_utf16_and_binary_files(self):
        """A file with NULs in it is scanned: UTF-16 text (with or without a byte order mark) and a binary's bytes."""
        ip = dotted(10, 6, 6, 6)
        for data in (*(f"a\nhost {ip}\n".encode(e) for e in ("utf-16", "utf-16-le", "utf-16-be")),
                     b"\0\1\n\0" + ip.encode() + b"\0"):
            with self.subTest(data=data), tempfile.TemporaryDirectory() as d:
                self.git(d, "init", "-q")
                with open(os.path.join(d, "f.bin"), "wb") as f:
                    f.write(data)
                r = subprocess.run(["bash", SCAN, d], check=False, capture_output=True, text=True)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertEqual(r.stdout, f"f.bin:2: private-ipv4: {ip}\n")
                self.git(d, "add", "f.bin")
                self.git(d, "commit", "-qm", "one")
                self.git(d, "rm", "-q", "f.bin")
                self.git(d, "commit", "-qm", "two")
                r = subprocess.run(["bash", SCAN, "--history", d], check=False, capture_output=True, text=True)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(f"private-ipv4: {ip}\n", r.stdout)

    def test_utf16_names_with_accents(self):
        """A denylisted name that isn't ASCII is found in UTF-16 text: in the tree, and in a patch, whose lines have no
        byte order mark. A mark on bytes that aren't UTF-16 hides nothing."""
        name, ip = "caf\u00e9-\u0142\u00f3d\u017a", dotted(10, 6, 6, 7)
        with tempfile.TemporaryDirectory() as top:
            d, deny = os.path.join(top, "tree"), os.path.join(top, "deny")
            os.mkdir(d)
            with open(deny, "w", encoding="utf-8") as f:
                f.write(name + "\n")
            self.git(d, "init", "-q")

            def scan(*args):
                r = subprocess.run(["bash", SCAN, *args, "--denylist", deny, d], check=False, capture_output=True,
                                   encoding="utf-8")
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                return r.stdout

            for i, codec in enumerate(("utf-16-le", "utf-16-be")):
                with self.subTest(codec=codec):
                    path = os.path.join(d, f"f{i}")
                    with open(path, "wb") as f:
                        # U+010D's low byte is a carriage return: only the mark tells where the lines are
                        f.write(f"\ufeffa \u010d\nat {name}\n".encode(codec))
                    self.assertEqual(scan(), f"f{i}:2: site-pattern: {name}\n")
                    self.git(d, "add", f"f{i}")
                    self.git(d, "commit", "-qm", "add")
                    self.git(d, "rm", "-q", f"f{i}")
                    self.git(d, "commit", "-qm", "remove")
                    commit = self.git(d, "rev-parse", "HEAD")[:12]
                    self.assertIn(f"history {commit}: site-pattern: {name}\n", scan("--history"))
            with open(os.path.join(d, "g"), "wb") as f:
                f.write(b"\xff\xfe\nat " + ip.encode() + b"\n")
            self.assertEqual(scan(), f"g:2: private-ipv4: {ip}\n")

    def test_symlinks(self):
        """Where a symlink points is scanned, dangling or to a directory, in a git tree or not; what's there isn't."""
        ip = dotted(10, 7, 7, 7)
        for in_git in (True, False):
            with self.subTest(in_git=in_git), tempfile.TemporaryDirectory() as top:
                d, outside = os.path.join(top, "tree"), os.path.join(top, "outside")
                os.mkdir(d)
                os.mkdir(outside)
                with open(os.path.join(outside, "f"), "w") as f:
                    f.write(ip + "\n")
                if in_git:
                    self.git(d, "init", "-q")
                os.symlink("../outside/f", os.path.join(d, "file"))
                os.symlink("../outside", os.path.join(d, "dir"))
                r = subprocess.run(["bash", SCAN, d], check=False, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                os.symlink(f"/srv/{ip}/x", os.path.join(d, "dangling"))
                os.mkdir(os.path.join(top, ip))
                os.symlink(f"../{ip}", os.path.join(d, "to-dir"))
                r = subprocess.run(["bash", SCAN, d], check=False, capture_output=True, text=True)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertEqual(r.stdout, "".join(f"{n}:1: private-ipv4: {ip}\n" for n in ("dangling", "to-dir")))

    def test_key_material(self):
        self.assertHit("-----" + "BEGIN OPENSSH PRIVATE KEY" + "-----\n", "pem-block")
        self.assertHit("ssh-" + "ed25519 AAAA" + "C3NzaC1lZDI1NTE5AAAAIExample" + " me\n", "ssh-public-key")
        for kind in ("ssh-rsa", "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa87-p384",
                     "ssh-mldsa87-p384-cert", "ssh-rsa-cert-v01@openssh.com", "ecdsa-sha2-nistp384",
                     "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp384@openssh.com",
                     "sk-ssh-ed25519-cert-v01@openssh.com"):
            with self.subTest(kind=kind):
                self.assertHit(kind + " AAAA" + "B" * 40 + "\n", "ssh-public-key")

    def test_tokens_redacted(self):
        tok = "gh" + "p_" + "A" * 36
        code, out = self.scan(f"token {tok}\n")
        self.assertEqual(code, 1, out)
        self.assertIn("github-token", out)
        self.assertNotIn(tok, out)
        for t in ("xo" + "xb-" + "1" * 12, "github" + "_pat_" + "B" * 30, "op" + "s_" + "eyJ" + "C" * 30):
            self.assertHit(f"{t}\n", "token" if "pat" not in t else "github-pat")

    def test_proxmox_token_and_a_long_word(self):
        tok = "bot@pve!ci=" + "01234567-89ab-cdef-0123-456789abcdef"
        for text in (tok, f"PVEAPIToken={tok}", f'"{tok}"', f"x@{tok}", f"a.b-c_{tok}"):
            with self.subTest(text=text):
                code, out = self.scan(text + "\n")
                self.assertEqual(code, 1, out)
                self.assertIn("proxmox-token", out)
                self.assertNotIn(tok, out)
        # Trying the pattern from every character of a long run took minutes for this one
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "f"), "w") as f:
                f.write("a" * 300_000 + "\n")
            r = subprocess.run(["bash", SCAN, d], check=False, capture_output=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_1password_token_starts_a_word(self):
        tok = "op" + "s_" + "eyJ" + "C" * 30
        for before in ("", " ", "=", '"', "'", ":", "/", "-"):
            with self.subTest(before=before):
                self.assertHit(f"x{before}{tok}\n" if before else f"{tok}\n", "1password-token")
        for name in ("test_a_cancel_stop" + "s_the_call_on_its_own_gateway", "the_" + "ops_" + "e" * 30):
            with self.subTest(name=name):
                self.assertClean(f"def {name}(self):\n")

    def test_site_denylist(self):
        with tempfile.NamedTemporaryFile("w", suffix=".deny", delete=False) as f:
            f.write("# comment\n" + r"\bgw-" + "lab" + r"\b" + "\n")
        try:
            self.assertHit("ssh " + "gw-" + "lab now\n", "site-pattern", "--denylist", f.name)
            self.assertClean("ssh " + "gw-" + "laboratory now\n", "--denylist", f.name)
        finally:
            os.unlink(f.name)

    def test_allowlist(self):
        ip = dotted(10, 9, 9, 9)
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("^" + ip.replace(".", r"\.") + "$\n")
        try:
            self.assertClean(f"{ip}\n", "--allow", f.name)
        finally:
            os.unlink(f.name)

    def test_history_finds_removed_lines(self):
        code, out = self.scan(f"gone {dotted(10, 3, 3, 3)}\n", "--history", history=True)
        self.assertEqual(code, 1, out)
        self.assertIn("history ", out)

    def test_history_scans_tag_messages(self):
        """An annotated tag's message is scanned, but not its signature; text inside the signature's lines is."""
        ip, tok = dotted(10, 8, 8, 8), "gh" + "p_" + "A" * 36
        begin, end = ("-----" + f"{w} SSH SIGNATURE" + "-----\n" for w in ("BEGIN", "END"))
        with tempfile.TemporaryDirectory() as d:
            self.git(d, "init", "-q")
            self.git(d, "commit", "-q", "--allow-empty", "-m", "one")
            head = self.git(d, "rev-parse", "HEAD")

            def tag(name, message):
                obj = self.git(d, "mktag", stdin=f"object {head}\ntype commit\ntag {name}\n"
                               f"tagger t <t@example.org> 0 +0000\n\n{message}")
                self.git(d, "update-ref", f"refs/tags/{name}", obj)

            def scan(*args):
                r = subprocess.run(["bash", SCAN, *args, d], check=False, capture_output=True, text=True)
                return r.returncode, r.stdout

            self.git(d, "tag", "light")
            sig = f"{begin}{'U1NIU0lH' + 'A' * 62}\n{'B' * 70}\nAAAA+/==\n{end}"
            tag("v1", f"one\n\nclean\n{sig}")
            pgp = sig.replace("SSH", "PGP").replace("-----\n", "-----\n\n", 1).replace("==\n", "==\n=Ab+/\n")
            tag("v1-pgp", f"one\n\nclean\n{pgp}")
            self.assertEqual(scan("--history"), (0, ""))
            # Not the signature: a block before the end, and one with a line too short to be a signature's
            for message in (f"{sig}\nthen the notes\n", f"{sig}{sig}",
                            f"{begin}{'A' * 70}\nword\n{'A' * 70}\n{'A' * 9}\n{end}"):
                with self.subTest(message=message):
                    tag("fake", f"one\n\n{message}")
                    code, out = scan("--history")
                    self.assertEqual(code, 1, out)
                    self.assertEqual(out.count("tags/fake: pem-block: "), 1, out)
            self.git(d, "tag", "-d", "fake")
            tag("v2", f"two\n\nmoved {ip}\nwith {tok}\n")
            code, out = scan("--history")
            self.assertEqual(code, 1, out)
            self.assertIn(f"tags/v2: private-ipv4: {ip}\n", out)
            self.assertIn("tags/v2: github-token: ", out)
            self.assertNotIn(tok, out)
            self.assertEqual(scan()[0], 0, "the tree alone")
            self.git(d, "tag", "-d", "v2")
            tag("v3", f"three\n\nclean\n{begin}U1NIU0lH\nhost {ip}\n{end}")
            code, out = scan("--history")
            self.assertEqual(code, 1, out)
            self.assertIn(f"tags/v3: private-ipv4: {ip}\n", out)

    def test_history_unusual_tags(self):
        """A tag's name can hold any bytes; a tag of a tag has both messages scanned; a tag on a file or a tree, whose
        content git log doesn't show, is reported."""
        ip = dotted(10, 8, 8, 9)
        with tempfile.TemporaryDirectory() as d:
            self.git(d, "init", "-q")
            self.git(d, "commit", "-q", "--allow-empty", "-m", "one")
            head = self.git(d, "rev-parse", "HEAD")

            def mktag(target, kind, message):
                return self.git(d, "mktag", stdin=f"object {target}\ntype {kind}\ntag t\n"
                                f"tagger t <t@example.org> 0 +0000\n\n{message}\n")

            inner = mktag(head, "commit", f"at {ip}")
            outer = mktag(inner, "tag", "clean")
            blob = self.git(d, "hash-object", "-w", "--stdin", stdin="x\n")
            tree = self.git(d, "write-tree")
            refs = {b"a\xc2\x85b": inner, b"c\xe2\x80\xa8d": inner, b"e\xff": inner, b"nested": outer, b"on-blob": blob,
                    b"on-tree": mktag(tree, "tree", "clean")}
            # Written as packed refs, since not every file system takes these names
            with open(os.path.join(d, ".git", "packed-refs"), "wb") as f:
                f.write(b"".join(sha.encode() + b" refs/tags/" + name + b"\n" for name, sha in sorted(refs.items())))
            r = subprocess.run(["bash", SCAN, "--history", d], check=False, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertEqual(sorted(r.stdout.splitlines()), sorted(
                [f"tags/{n}: private-ipv4: {ip}" for n in (r"a\xc2\x85b", r"c\xe2\x80\xa8d", r"e\xff", "nested")]
                + [f"tags/on-{k}: unscanned: it leads to a {k}, not a commit" for k in ("blob", "tree")]))

    def test_usage_errors_exit_2_not_1(self):
        """1 means a finding; a usage error (an unreadable or bad list, --history outside a work tree) is 2."""
        with tempfile.TemporaryDirectory() as d:
            missing = os.path.join(d, "missing.deny")
            bad = os.path.join(d, "bad.deny")
            with open(bad, "w") as f:
                f.write("(unclosed\n")
            for args in (("--denylist", missing), ("--denylist", bad), ("--allow", bad), ("--history",)):
                with self.subTest(args=args):
                    r = subprocess.run(["bash", SCAN, *args, d], check=False, capture_output=True, text=True)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertTrue(r.stderr.startswith("scan-site-data: "), r.stderr)

    def test_history_sees_through_gitattributes_and_merges(self):
        """A -diff attribute can't hide a patch (--text), and a merge's own change is scanned (--cc)."""
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")

            def git(*c, check=True):
                subprocess.run(["git", "-C", d, *c], check=check, env=env, capture_output=True)

            def write(name, text):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)

            git("init", "-q", "-b", "main")
            write(".gitattributes", "*.lock -diff\n")
            write("a.lock", f"gone {dotted(10, 4, 4, 4)}\n")
            write("m.txt", "base\n")
            git("add", ".")
            git("commit", "-qm", "one")
            git("checkout", "-qb", "side")
            write("m.txt", "side\n")
            git("commit", "-qam", "side")
            git("checkout", "-q", "main")
            write("m.txt", "main\n")
            git("commit", "-qam", "main")
            # The merge's own line is left on a branch main never gets, so no later commit's patch removes it:
            # only the merge's combined diff (--cc) shows it
            git("checkout", "-qb", "merged")
            git("merge", "-q", "side", "-m", "merge", check=False)   # conflicts on m.txt, resolved below
            write("m.txt", f"merged {dotted(10, 5, 5, 5)}\n")
            git("commit", "-qam", "merge")
            git("checkout", "-q", "main")
            write("a.lock", "clean\n")
            git("commit", "-qam", "clean")
            r = subprocess.run(["bash", SCAN, "--history", d], check=False, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(dotted(10, 4, 4, 4), r.stdout)
            self.assertIn(dotted(10, 5, 5, 5), r.stdout)


if __name__ == "__main__":
    unittest.main()
