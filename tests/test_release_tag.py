"""tools/verify-release-tag.sh: what release.yml refuses to publish.

Each test builds a small repo in a temporary directory: main with a merged PR (a merge commit whose second parent is
a branch commit), throwaway SSH keys, and tags made with `git tag -s`. Nothing touches this checkout's own tags.
"""

import base64
import os
import shutil
import subprocess
import tempfile
import unittest

MIN_RSA_BITS = 3072
HERE = os.path.dirname(os.path.abspath(__file__))
VERIFY = os.path.join(HERE, "..", "tools", "verify-release-tag.sh")
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org", "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.org", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen (openssh-client)")
class VerifyReleaseTag(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = os.path.join(t.name, "repo")
        os.mkdir(self.d)
        self.keys = {}
        for name in ("release", "other"):
            k = os.path.join(t.name, name)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", k], check=True)
            with open(k + ".pub", encoding="utf-8") as f:
                self.keys[name] = (k, f.read().split()[:2])
        self.signers = os.path.join(t.name, "allowed_signers")
        self.allow("release")
        self.git("init", "-q", "-b", "main")
        self.commit("0.1.0", "one")
        self.git("checkout", "-q", "-b", "pr")
        self.commit("0.1.0", "on the branch")
        self.branch_commit = self.head()
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "Merge pull request from pr", "pr")
        self.merge = self.head()

    def git(self, *args):
        return subprocess.run(["git", "-C", self.d, *args], check=True, env=ENV, capture_output=True,
                              text=True).stdout.strip()

    def head(self):
        return self.git("rev-parse", "HEAD")

    def commit(self, version, msg):
        with open(os.path.join(self.d, "VERSION"), "w", encoding="utf-8") as f:
            f.write(version + "\n")
        with open(os.path.join(self.d, "f"), "a", encoding="utf-8") as f:
            f.write(msg + "\n")
        self.git("add", "VERSION", "f")
        self.git("commit", "-q", "-m", msg)

    def allow(self, *names, text=None):
        with open(self.signers, "w", encoding="utf-8") as f:
            f.write("# who may sign a release\n")
            f.write(text if text is not None else
                    "".join(f'{n} namespaces="git" {" ".join(self.keys[n][1])}\n' for n in names))

    def tag(self, tag, at=None, key="release", sign="signed", summary="Fixed a thing."):
        how = {"signed": ["-s"], "annotated": ["-a"], "lightweight": []}[sign]
        msg = ["-m", f"labgate {tag}"] + (["-m", summary] if summary else [])
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.keys[key][0]}", "tag", *how,
                 *(msg if how else []), tag, at or self.merge)

    def verify(self, tag):
        r = subprocess.run(["bash", VERIFY, tag, self.signers, "main"], cwd=self.d, env=ENV, capture_output=True,
                           text=True, check=False)
        return r.returncode, r.stdout + r.stderr

    def assertRefused(self, tag, why):
        code, out = self.verify(tag)
        self.assertEqual(code, 1, out)
        self.assertIn(why, out)

    def test_a_signed_tag_of_a_merge_on_main_passes(self):
        self.tag("v0.1.0")
        code, out = self.verify("v0.1.0")
        self.assertEqual(code, 0, out)
        self.assertIn(f"v0.1.0: signed by an allowed key, VERSION 0.1.0, {self.merge[:12]} on main", out)

    def test_any_allowed_key_passes(self):
        self.allow("other", "release")
        self.tag("v0.1.0", key="other")
        self.assertEqual(self.verify("v0.1.0")[0], 0)

    def test_an_unsigned_annotated_tag_is_refused(self):
        self.tag("v0.1.0", sign="annotated")
        self.assertRefused("v0.1.0", "isn't signed by a key in")

    def test_a_lightweight_tag_is_refused(self):
        self.tag("v0.1.0", sign="lightweight")
        self.assertRefused("v0.1.0", "isn't an annotated tag")

    def test_a_key_not_in_the_file_is_refused(self):
        self.tag("v0.1.0", key="other")
        self.assertRefused("v0.1.0", "isn't signed by a key in")

    def test_no_allowed_signer_is_refused(self):
        self.tag("v0.1.0")
        self.allow(text="")
        self.assertRefused("v0.1.0", "no allowed signer in")
        os.remove(self.signers)
        self.assertRefused("v0.1.0", "no allowed signer in")

    def test_a_commit_only_on_the_branch_is_refused(self):
        self.tag("v0.1.0", at=self.branch_commit)
        self.assertRefused("v0.1.0", "isn't on main's first-parent history")

    def test_the_tag_must_match_version(self):
        self.tag("v0.2.0")
        self.assertRefused("v0.2.0", "its VERSION says 0.1.0")

    def test_the_tag_must_be_a_version(self):
        for tag, why in (("v0.0.0", "0.0.0 means unreleased"), ("v1.0", "isn't vX.Y.Z"), ("0.1.0", "isn't vX.Y.Z")):
            with self.subTest(tag=tag):
                self.assertRefused(tag, why)

    def test_a_tag_without_a_summary_is_refused(self):
        # Only the first line: the body (what release.yml publishes) is empty, and the signature isn't a summary
        self.tag("v0.1.0", summary="")
        self.assertRefused("v0.1.0", "has no summary of changes")
        self.git("tag", "-d", "v0.1.0")
        self.tag("v0.1.0", summary=" ")
        self.assertRefused("v0.1.0", "has no summary of changes")

    def test_a_summary_without_a_blank_line_before_it_is_refused(self):
        # git reads every line before the first blank one as the subject, so this message has no body
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.keys['release'][0]}", "tag", "-s",
                 "-m", "labgate v0.1.0\nFixed a thing.", "v0.1.0", self.merge)
        self.assertRefused("v0.1.0", "after the first line and a blank line")

    def test_a_missing_tag_is_refused(self):
        self.assertRefused("v0.1.0", "isn't an annotated tag")


def may_sign(kind, blob):
    """Whether a public key (its type and base64, as in a .pub file) may sign releases: Ed25519, P-384, or RSA
    from MIN_RSA_BITS bits. The type and the size are read from the key itself."""
    try:
        data, fields = base64.b64decode(blob, validate=True), []
        while data:
            size = int.from_bytes(data[:4], "big")
            if len(data) < 4 + size:
                return False   # copied in part
            fields.append(data[4:4 + size])
            data = data[4 + size:]
    except ValueError:
        return False
    if not fields or fields[0] != kind.encode():
        return False
    if kind == "ssh-rsa":   # its type, exponent and modulus
        return len(fields) == 3 and int.from_bytes(fields[2], "big").bit_length() >= MIN_RSA_BITS
    return kind in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp384")


class AllowedSigners(unittest.TestCase):
    def test_the_repos_signers_file_is_well_formed(self):
        """main's .github/allowed_signers, which release.yml reads: each key line ssh-keygen's format, namespace git.
        At least one key, or verify-release-tag.sh refuses every tag (test_no_allowed_signer_is_refused)."""
        with open(os.path.join(HERE, "..", ".github", "allowed_signers"), encoding="utf-8") as f:
            keys = [line.split() for line in f if line.strip() and not line.startswith("#")]
        self.assertTrue(keys, "no signing key: every release tag would be refused")
        for k in keys:
            with self.subTest(principal=k[0]):
                self.assertEqual(len(k), 4, k)
                self.assertEqual(k[1], 'namespaces="git"')
                self.assertTrue(may_sign(k[2], k[3]), f"{k[2]}: not Ed25519, P-384, or RSA from {MIN_RSA_BITS} bits")

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen (openssh-client)")
    def test_which_keys_may_sign(self):
        for args, want in ((["ed25519"], True), (["rsa", "-b", "2048"], False), (["rsa", "-b", "3072"], True),
                           (["rsa", "-b", "4096"], True), (["ecdsa", "-b", "384"], True),
                           (["ecdsa", "-b", "256"], False)):
            with self.subTest(key=args), tempfile.TemporaryDirectory() as t:
                k = os.path.join(t, "k")
                subprocess.run(["ssh-keygen", "-q", "-t", *args, "-N", "", "-f", k], check=True)
                with open(k + ".pub", encoding="utf-8") as f:
                    kind, blob = f.read().split()[:2]
                self.assertEqual(may_sign(kind, blob), want)
                self.assertFalse(may_sign(kind, blob[:40]), "copied in part")
                self.assertFalse(may_sign("ssh-dss", blob), "another kind's name")


if __name__ == "__main__":
    unittest.main()
