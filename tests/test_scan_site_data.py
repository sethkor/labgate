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


def coloned(*parts):
    return ":".join(parts)


class ScanSiteData(unittest.TestCase):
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

    def test_ipv6(self):
        self.assertHit("ula " + coloned("fd12", "3456", "789a", "", "1") + "\n", "private-ipv6")
        self.assertClean("docs " + "2001:db8::1 and a[1::2]\n")

    def test_mac(self):
        self.assertHit("mac " + coloned("bc", "24", "11", "aa", "bb", "cc") + "\n", "mac")
        self.assertClean("doc mac " + coloned("00", "00", "5e", "00", "53", "01") + "\n")

    def test_key_material(self):
        self.assertHit("-----" + "BEGIN OPENSSH PRIVATE KEY" + "-----\n", "pem-block")
        self.assertHit("ssh-" + "ed25519 AAAA" + "C3NzaC1lZDI1NTE5AAAAIExample" + " me\n", "ssh-public-key")

    def test_tokens_redacted(self):
        tok = "gh" + "p_" + "A" * 36
        code, out = self.scan(f"token {tok}\n")
        self.assertEqual(code, 1, out)
        self.assertIn("github-token", out)
        self.assertNotIn(tok, out)
        for t in ("xo" + "xb-" + "1" * 12, "github" + "_pat_" + "B" * 30, "op" + "s_" + "eyJ" + "C" * 30):
            self.assertHit(f"{t}\n", "token" if "pat" not in t else "github-pat")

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
