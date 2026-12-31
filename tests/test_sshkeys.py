"""lib/labgate/sshkeys.py: which keys check says to replace, and that it names them by line and role only."""

import base64
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from labgate import sshkeys


def part(b):
    return len(b).to_bytes(4, "big") + b


def rsa(bits, tail=b"", name=b"ssh-rsa"):
    n = ((1 << (bits - 1)) | 1).to_bytes(bits // 8 + 1, "big")   # with the leading 0 byte an mpint has
    return "ssh-rsa " + base64.b64encode(part(name) + part(b"\1\0\1") + part(n) + tail).decode()


def opts(role, more=""):
    return f'restrict,{more}from="192.0.2.10,192.0.2.11",command="/usr/local/bin/labgate-ssh {role}"'


class KeyLines(unittest.TestCase):
    def lines(self, *keys):
        with tempfile.NamedTemporaryFile("w", suffix=".keys") as f:
            f.write("\n".join(keys) + "\n")
            f.flush()
            return sshkeys.key_lines(f.name)

    def test_nothing_to_replace(self):
        good = ("ecdsa-sha2-nistp384 AAAA", "ecdsa-sha2-nistp521 AAAA", rsa(3072), rsa(4096), "ssh-mldsa87-p384 AAAA",
                "ssh-mldsa44-ed25519 AAAA", "sk-ssh-ed25519@openssh.com AAAA",
                "sk-ecdsa-sha2-nistp256@openssh.com AAAA")
        self.assertEqual(self.lines(*(f"{opts('agent')} {k} me@host" for k in good)), [])

    def test_old_curves_in_one_line_with_line_and_role(self):
        got = self.lines("# keys", "", f"{opts('agent')} ssh-ed25519 AAAAsecret me@private-host",
                         f"{opts('admin', 'pty,')}\tecdsa-sha2-nistp256 AAAAsecret", "ssh-ed25519 AAAA")
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0].startswith("ssh keys to replace by the end of 2027: line 3 (agent) Ed25519, "
                                          "line 4 (admin) P-256, line 5 Ed25519. They still work"), got)
        for private in ("AAAA", "private-host", "192.0.2"):
            self.assertNotIn(private, got[0])

    def test_only_labgates_own_role_is_said(self):
        for cmd in ("/bin/x --password hunter2", "/bin/x labgate-ssh-not hunter2",
                    "/usr/local/bin/labgate-ssh a hunter2"):
            got = self.lines(f'restrict,command="{cmd}" ssh-ed25519 AAAA')
            self.assertIn("line 1 Ed25519.", got[0], cmd)
            self.assertNotIn("hunter2", got[0])

    def test_weak_keys_warn_first(self):
        got = self.lines(f"{opts('agent')} ssh-ed25519 AAAA", f"{opts('admin')} {rsa(2048)}",
                         f"{opts('agent')} ssh-dss AAAA", f"{opts('agent')} {rsa(3071)}")
        self.assertEqual([g.split(":")[0] for g in got[:3]], ["ssh keys WARNING"] * 3)
        self.assertIn("line 2 (admin) is an RSA key of 2048 bits, under 3072", got[0])
        self.assertIn("line 3 (agent) is a DSA key, which OpenSSH no longer accepts: take its line out", got[1])
        self.assertIn("line 4 (agent) is an RSA key of 3071 bits", got[2])
        self.assertIn("line 1 (agent) Ed25519", got[3])

    def test_rsa_that_sshd_refuses(self):
        for bits, says in ((1023, "which OpenSSH no longer accepts: take its line out"),
                           (1024, "under 3072: replace it")):
            self.assertIn(f"an RSA key of {bits} bits, {says}", self.lines(f"{opts('agent')} {rsa(bits)}")[0])

    def test_rsa_that_cant_be_read(self):
        for bad in ("ssh-rsa ****", "ssh-rsa AAAA", rsa(4096)[:-40], rsa(4096, tail=b"\0"), rsa(4096, name=b"ssh-dss")):
            self.assertIn("an RSA key that can't be read", "".join(self.lines(f"{opts('agent')} {bad}")), bad)

    def test_not_a_key_line(self):
        """A comment, or a key type's name inside an option's value, isn't a key."""
        self.assertEqual(self.lines("  # ssh-ed25519 AAAA", 'command="x ssh-ed25519 AAAA y" ecdsa-sha2-nistp384 AAAA',
                                    r'command="a \" ssh-ed25519 AAAA" ecdsa-sha2-nistp384 AAAA', "restrict", '"'), [])

    def test_no_file_says_nothing_and_an_unreadable_one_says_so(self):
        self.assertEqual(sshkeys.key_lines("/nonexistent/labgate"), [])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(sshkeys.key_lines(d), ["ssh keys: can't be checked: Is a directory"])

    def test_the_file_is_the_users_own(self):
        with mock.patch.object(sshkeys.os, "geteuid", return_value=1234):
            with mock.patch.object(sshkeys.pwd, "getpwuid", return_value=mock.Mock(pw_name="gw")):
                self.assertEqual(sshkeys.keys_file(), "/etc/ssh/authorized_keys/gw")
            with mock.patch.object(sshkeys.pwd, "getpwuid", side_effect=KeyError):
                self.assertEqual(sshkeys.key_lines(), [])

    def test_root_reads_the_gateway_users_file(self):
        with mock.patch.object(sshkeys.os, "geteuid", return_value=0):
            self.assertEqual(sshkeys.keys_file(), "/etc/ssh/authorized_keys/labgate")

    def test_install_sh_has_the_same_limit_and_place(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn(f"\nMIN_RSA_BITS={sshkeys.MIN_RSA_BITS} ", text)
        self.assertIn(f"\nUSER_NAME={sshkeys.USER}\n", text)
        self.assertIn(f"\nKEYS_DEST={sshkeys.KEYS_DIR}/$USER_NAME\n", text)


if __name__ == "__main__":
    unittest.main()
