"""The aws plugin (packaging/aws/aws.py) and its renewal (packaging/aws/labgate-aws-ca.sh), with no AWS account: a
stand-in aws CLI that logs its words and answers a few calls, on a gateway (tests/stubhttp.py's) with the plugin in
lib/plugins/. Every refused call must leave the stand-in unrun. The renewal runs for real with openssl: a CA, a CSR
from the gateway through role aws-renew, the certificate signed and installed, and the CLI's config naming the new
pair. Needs python3-yaml and openssl (OpenSSL 3), as the other suites."""

import fcntl
import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.dont_write_bytecode = True

import stubhttp

PLUGIN = os.path.join(ROOT, "packaging", "aws", "aws.py")
CA_SCRIPT = os.path.join(ROOT, "packaging", "aws", "labgate-aws-ca.sh")
STARTER = os.path.join(ROOT, "packaging", "aws", "aws-reads.json")
ID = "111111111111"
UUID = "0f0e0d0c-0b0a-4909-8807-060504030201"
ANCHOR = f"arn:aws:rolesanywhere:us-east-1:{ID}:trust-anchor/{UUID}"
PROFILE = f"arn:aws:rolesanywhere:us-east-1:{ID}:profile/{UUID}"

# The stand-in CLI: logs its words and its config file, answers by its words
FAKE_AWS = r'''#!/usr/bin/env python3
import gzip, json, os, sys
args = sys.argv[1:]
with open(LOG, "a") as f:
    f.write(json.dumps({"argv": args, "profile": os.environ.get("AWS_PROFILE"),
                        "config": open(os.environ["AWS_CONFIG_FILE"]).read(),
                        "env": sorted(os.environ)}) + "\n")
S3 = json.load(open(LOG + ".s3")) if os.path.exists(LOG + ".s3") else {}   # {key: text, or a trail file's records}
if args[:2] == ["s3api", "list-objects-v2"] and S3.get("deny"):
    print("AccessDenied", file=sys.stderr)
    sys.exit(254)
elif args[:2] == ["s3api", "list-objects-v2"] and "--prefix" in args and "AWSLogs/" in args[args.index("--prefix") + 1]:
    after = args[args.index("--start-after") + 1] if "--start-after" in args else ""
    print(json.dumps([[k, 100] for k in sorted(S3) if k.startswith(args[args.index("--prefix") + 1]) and k > after]
                     or None))
elif args[:2] == ["s3", "cp"] and "--recursive" in args:
    folder, dest = args[2].split("/", 3)[3], args[3]
    os.makedirs(dest)
    for name in [args[i + 1] for i, w in enumerate(args) if w == "--include"]:
        with gzip.open(os.path.join(dest, name), "wt") as f:
            f.write(S3[folder + name] if isinstance(S3[folder + name], str) else
                    json.dumps({"Records": S3[folder + name]}))
elif args[:2] == ["s3", "cp"]:
    sys.stdout.write(S3[args[2].split("/", 3)[3]])
elif args[:2] == ["sts", "get-caller-identity"]:
    print(json.dumps({"Account": "111111111111", "Arn": "arn:aws:sts::111111111111:assumed-role/reader/labgate"}))
elif (args[:2] in (["ec2", "describe-regions"], ["codebuild", "batch-get-projects"], ["logs", "get-log-events"])
      and "--max-items" in args):
    print("Unknown options: --max-items, 1000", file=sys.stderr)
    sys.exit(252)
elif args[:2] == ["s3api", "list-buckets"] and "--query" in args and "BIG" in args:
    sys.stdout.write("x" * (1024 * 1024 + 10))
elif args[:2] == ["s3", "ls"] and "s3://big" in args:
    sys.stdout.write("x" * (1024 * 1024 + 10))
elif args[:2] == ["s3", "ls"]:
    print("2026-01-01 00:00:00 a-bucket")
else:
    print(json.dumps({"ok": args[:2]}))
'''


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def have_openssl3():
    try:
        out = subprocess.run(["openssl", "version"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return False
    return out.startswith("OpenSSL 3")


class AwsPlugin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        self.log = os.path.join(self.tmp, "aws.log")
        self.cli = os.path.join(self.bin, "aws")
        with open(self.cli, "w") as f:
            f.write(FAKE_AWS.replace("LOG", repr(self.log)))
        os.chmod(self.cli, 0o755)

    def gateway(self, extra="", targets=""):
        d = os.path.join(self.tmp, f"gw{len([n for n in os.listdir(self.tmp) if n.startswith('gw')])}")
        os.mkdir(d)
        text = (f"notify: none\n{targets}plugins:\n  aws:\n    accounts:\n"
                f"      prod: arn:aws:iam::{ID}:role/reader\n      dev: arn:aws:iam::{ID}:role/reader\n"
                f"    regions: [us-east-1, eu-west-1]\n    trust_anchor_arn: {ANCHOR}\n    profile_arn: {PROFILE}\n"
                f"    role_arn: arn:aws:iam::{ID}:role/gateway-entry\n    cli: {self.cli}\n"
                f"    signing_helper: {self.bin}/aws_signing_helper\n{extra}")
        gw = stubhttp.Gateway(d, text, {"HL_TARGETS": "aws"})
        dst = os.path.join(gw.dir, "lib", "plugins", "aws.py")
        shutil.copy(PLUGIN, dst)
        os.chmod(dst, 0o644)
        return gw

    def pair(self, gw):
        """A key pair as aws-cert install leaves it (no openssl needed: the plugin only reads the paths)."""
        pki = os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki")
        name = "pair-20260101T000000Z-0123abcd"
        os.makedirs(os.path.join(pki, name), 0o700)
        os.chmod(os.path.dirname(pki), 0o700)
        os.chmod(pki, 0o700)
        for f in ("cert.pem", "key.pem"):
            with open(os.path.join(pki, name, f), "w") as fh:
                fh.write("x\n")
        os.symlink(name, os.path.join(pki, "current"))
        return os.path.join(pki, name)

    def runs(self):
        if not os.path.exists(self.log):
            return []
        return [json.loads(line) for line in read(self.log).splitlines()]

    def refused(self, gw, *words, code=3, why=None, role="agent"):
        rc, out, err, audit = gw.run("aws", *words, role=role)
        self.assertEqual(rc, code, (words, out, err))
        if why:
            self.assertIn(why, err, words)
        self.assertEqual(self.runs(), [], words)
        return err, audit

    # --- calls that go -----------------------------------------------------------------------------------------

    def test_accounts_runs_nothing(self):
        gw = self.gateway()
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertEqual(doc["accounts"], ["dev", "prod"])
        self.assertEqual(doc["regions"], ["us-east-1", "eu-west-1"])
        self.assertIn("iam", doc["services"])
        self.assertEqual(self.runs(), [])

    def test_read_goes_with_the_gateways_options(self):
        gw = self.gateway()
        pair = self.pair(gw)
        rc, out, err, audit = gw.run("aws", "prod", "iam", "list-roles", "--query", "Roles[].RoleName")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), {"ok": ["iam", "list-roles"]})
        (run,) = self.runs()
        self.assertEqual(run["argv"], ["iam", "list-roles", "--region", "us-east-1", "--output", "json", "--query",
                                       "Roles[].RoleName", "--max-items", "1000"])
        self.assertEqual(run["profile"], "acct-prod")
        cfg = run["config"]
        self.assertIn(f"credential_process = {self.bin}/aws_signing_helper credential-process --certificate "
                      f"{pair}/cert.pem --private-key {pair}/key.pem --trust-anchor-arn {ANCHOR} "
                      f"--profile-arn {PROFILE} --role-arn arn:aws:iam::{ID}:role/gateway-entry", cfg)
        self.assertIn(f"[profile acct-prod]\nrole_arn = arn:aws:iam::{ID}:role/reader\nsource_profile = gateway", cfg)
        # nothing of labgate-api's environment reaches the CLI
        self.assertEqual(run["env"], sorted(["PATH", "HOME", "LANG", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
                                             "AWS_PROFILE", "AWS_PAGER", "AWS_CLI_AUTO_PROMPT",
                                             "AWS_EC2_METADATA_DISABLED"]))
        self.assertIn("prod/iam/list-roles", audit)

    def test_json_parameters_word(self):
        gw = self.gateway()
        self.pair(gw)
        rc, _, err, _ = gw.run("aws", "dev", "iam", "get-role", '{"role-name": "x", "max-items": 5}',
                               "--region", "eu-west-1")
        self.assertEqual(rc, 0, err)
        (run,) = self.runs()
        self.assertEqual(run["argv"][:4], ["iam", "get-role", "--role-name", "x"])
        self.assertIn("eu-west-1", run["argv"])
        i = run["argv"].index("--max-items")
        self.assertEqual(run["argv"][i + 1], "5")
        self.assertEqual(run["argv"].count("--max-items"), 1)

    def test_the_mcp_adapters_shape(self):
        """Its flags first, then --, the words and the JSON parameters word."""
        gw = self.gateway()
        self.pair(gw)
        rc, _, err, _ = gw.run("aws", "--query", "Role.RoleName", "--region", "eu-west-1", "--", "prod", "iam",
                               "get-role", '{"role-name": "x"}')
        self.assertEqual(rc, 0, err)
        (run,) = self.runs()
        self.assertEqual(run["argv"][:4], ["iam", "get-role", "--role-name", "x"])
        self.assertEqual(run["argv"][run["argv"].index("--region") + 1], "eu-west-1")
        self.assertEqual(run["argv"][run["argv"].index("--query") + 1], "Role.RoleName")

    def test_max_items_retried_without_it(self):
        gw = self.gateway()
        self.pair(gw)
        rc, _, err, _ = gw.run("aws", "prod", "ec2", "describe-regions")
        self.assertEqual(rc, 0, err)
        first, second = self.runs()
        self.assertIn("--max-items", first["argv"])
        self.assertNotIn("--max-items", second["argv"])

    def test_s3_ls_is_text_without_max_items(self):
        gw = self.gateway()
        self.pair(gw)
        rc, out, err, _ = gw.run("aws", "prod", "s3", "ls")
        self.assertEqual(rc, 0, err)
        self.assertIn("a-bucket", out)
        self.assertNotIn("--max-items", self.runs()[0]["argv"])
        rc, _, err, _ = gw.run("aws", "prod", "s3", "ls", "--output", "text")   # what it answers in anyway
        self.assertEqual(rc, 0, err)

    def test_s3_ls_refuses_what_it_would_drop(self):
        gw = self.gateway()
        self.pair(gw)
        for words, why in ((("--query", "Buckets[].Name"), "takes no --query"),
                           (("--output", "json"), "answers in text only"),
                           (("--max-items", "5"), "takes no --max-items")):
            self.refused(gw, "prod", "s3", "ls", *words, code=2, why=why)

    def test_versions_one_s3_page(self):
        """list-object-versions with S3's own page size: --no-paginate in place of --max-items, the rest as given."""
        gw = self.gateway()
        self.pair(gw)
        head = ["s3api", "list-object-versions"]
        tail = ["--region", "us-east-1", "--output", "json"]
        for own in (["--bucket", "b", "--max-keys", "1000"],
                    ["--bucket", "b", "--max-keys=1"],
                    ["--bucket", "b", "--max-keys", "500", "--key-marker", "k", "--version-id-marker", "v"]):
            rc, _, err, _ = gw.run("aws", "prod", *head, *own)
            self.assertEqual(rc, 0, err)
            self.assertEqual(self.runs()[-1]["argv"], head + own + tail + ["--no-paginate"])
        rc, _, err, _ = gw.run("aws", "prod", *head, '{"bucket": "b", "max-keys": 1000}', "--query", "IsTruncated")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.runs()[-1]["argv"], head + ["--bucket", "b", "--max-keys", "1000"] + tail +
                         ["--query", "IsTruncated", "--no-paginate"])
        self.assertEqual(len(self.runs()), 4)

    def test_versions_near_misses_keep_max_items(self):
        gw = self.gateway()
        self.pair(gw)
        versions = ("s3api", "list-object-versions", "--bucket", "b")
        cases = [
            (versions, "1000"),
            ((*versions, "--starting-token", "t"), "1000"),
            ((*versions, "--max-keys"), "1000"),
            ((*versions, "--max-keys="), "1000"),
            ((*versions, "--max-keys", "0"), "1000"),
            ((*versions, "--max-keys", "1001"), "1000"),
            ((*versions, "--max-keys", "-5"), "1000"),
            ((*versions, "--max-keys", "ten"), "1000"),
            ((*versions, "--max-keys", "5", "--max-keys", "5"), "1000"),
            ((*versions, "--max-keys", "5", "--max-keys=1001"), "1000"),
            ((*versions, "--max-keys", "5", "--max-items", "7"), "7"),
            (("s3api", "list-objects-v2", "--bucket", "b", "--max-keys", "5"), "1000"),
        ]
        for words, items in cases:
            with self.subTest(words=words):
                rc, _, err, _ = gw.run("aws", "prod", *words)
                self.assertEqual(rc, 0, err)
                argv = self.runs()[-1]["argv"]
                self.assertEqual(argv[-2:], ["--max-items", items])
                self.assertNotIn("--no-paginate", argv)

    def test_text_answers_are_not_run_through_jq(self):
        gw = self.gateway()
        self.pair(gw)
        rc, out, err, _ = gw.run("aws", "prod", "s3", "ls", "--jq", ".x")
        self.assertEqual((rc, out.strip()), (5, "2026-01-01 00:00:00 a-bucket"), err)
        self.assertIn("the answer isn't JSON", err)

    def test_whoami(self):
        gw = self.gateway()
        self.pair(gw)
        rc, out, err, _ = gw.run("aws", "whoami", "--jq", ".Arn")
        self.assertEqual(rc, 0, err)
        self.assertIn("assumed-role/reader", out)
        self.assertEqual(self.runs()[0]["profile"], "gateway")
        rc, _, err, _ = gw.run("aws", "whoami", "prod")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.runs()[1]["profile"], "acct-prod")

    def test_journal_line_names_the_options(self):
        gw = self.gateway()
        self.pair(gw)
        rc, _, err, audit = gw.run("aws", "prod", "iam", "get-role", "--role-name", "reader", "--query", "Role.Arn",
                                   "--region", "eu-west-1")
        self.assertEqual(rc, 0, err)
        self.assertIn("path=prod/iam/get-role_--role-name_reader_--region_eu-west-1_--query_Role.Arn", audit)
        rc, _, err, audit = gw.run("aws", "prod", "s3api", "list-objects-v2", "--bucket", "b", "--prefix",
                                   "p" * 100)
        self.assertEqual(rc, 0, err)
        self.assertIn("--prefix_" + "p" * 60 + "…", audit)
        self.assertNotIn("p" * 61, audit)

    def test_output_past_the_limit_is_cut(self):
        gw = self.gateway()
        self.pair(gw)
        rc, _, err, audit = gw.run("aws", "prod", "s3api", "list-buckets", "--query", "BIG")
        self.assertEqual(rc, 3, err)
        self.assertIn("1 MiB", err)
        # it reached AWS: its call line, with its options, before the refusal
        calls = audit.splitlines()
        cut = [i for i, x in enumerate(calls) if "status=cut:output" in x]
        refused = [i for i, x in enumerate(calls) if "reason=aws-limit" in x]
        self.assertEqual(len(cut), 1, audit)
        self.assertIn("path=prod/s3api/list-buckets_--query_BIG", calls[cut[0]])
        self.assertTrue(refused and cut[0] < refused[0], audit)
        self.assertIn("--query, --max-items or a prefix", err)
        rc, _, err, _ = gw.run("aws", "prod", "s3", "ls", "s3://big")   # never told to use an option it refuses
        self.assertEqual(rc, 3, err)
        self.assertIn("a narrower prefix", err)
        self.assertNotIn("--query", err)
        self.assertNotIn("--max-items", err)

    # --- calls that are refused, nothing run ---------------------------------------------------------------------

    def test_refused_words(self):
        gw = self.gateway()
        self.pair(gw)
        cases = [
            (("prod", "secretsmanager", "get-secret-value", "--secret-id", "x"), "isn't one of"),
            (("prod", "s3api", "get-object", "--bucket", "b", "--key", "k", "out.txt"), "deny list"),
            (("prod", "ec2", "describe-instance-attribute", "--instance-id", "i-1"), "deny list"),
            (("prod", "ec2", "describe-launch-template-versions"), "deny list"),
            (("prod", "ecs", "describe-task-definition"), "deny list"),
            (("prod", "rds", "describe-db-log-files"), "isn't one of rds's"),
            (("prod", "iam", "create-role"), "only describe-*"),
            (("prod", "iam", "list-roles", "--profile", "other"), "--profile isn't allowed"),
            (("prod", "iam", "list-roles", "--endpoint-url", "x"), "--endpoint-url"),
            (("prod", "iam", "list-roles", "--prof", "x"), "abbreviation"),
            (("prod", "iam", "list-roles", "--debug"), "--debug"),
            (("prod", "iam", "get-role", "--role-name", "file://etc/passwd"), "file://"),
            (("prod", "iam", "get-role", "--role-name", "HTTPS://x"), "https://"),
            (("prod", "iam", "get-role", "--x=--debug"), "starting with -"),
            (("prod", "iam", "list-roles", "--query=--debug"), "--query: a value starting with -"),
            (("prod", "iam", "list-roles", "--query", "-d"), "--query: a value starting with -"),
            (("prod", "iam", "list-roles", "-d"), "single-dash"),
            (("prod", "iam", "list-roles", "--region", "ap-south-1"), "isn't one of us-east-1"),
            (("prod", "iam", "list-roles", "--output", "yaml"), "only json or text"),
            (("prod", "iam", "list-roles", "--max-items", "5000"), "1 to 1000"),
            (("prod", "iam", "list-roles", "help"), "help isn't a call"),
            (("prod", "iam", "list-roles", "a\x1bb"), "control character"),
        ]
        for words, why in cases:
            self.refused(gw, *words, why=why)
        self.refused(gw, "nope", "iam", "list-roles", code=2, why="isn't an account here")
        self.refused(gw, "prod", "iam", code=2, why="takes <account>")
        self.refused(gw, "whoami", "nope", code=2, why="whoami takes")

    def test_admin_may_not_call_aws(self):
        gw = self.gateway()
        self.pair(gw)
        _, audit = self.refused(gw, "accounts", role="admin", why="may run check and help")
        self.assertIn("aws-role", audit)
        rc, out, err, _ = gw.run("check", role="admin")
        self.assertEqual(rc, 0, err)
        self.assertRegex(" ".join(out.split()), r"aws ok, arn:aws:sts::111111111111:assumed-role/reader/labgate, "
                                                r"2 accounts")

    def test_no_certificate_yet(self):
        gw = self.gateway()
        _, audit = self.refused(gw, "whoami", why="no certificate yet")
        self.assertIn("reason=aws-not-configured", audit)
        _, out, _, _ = gw.run("check", role="admin")
        self.assertIn("no certificate yet", out)

    def test_not_configured(self):
        """An ARN missing from labgate.yaml, or a CLI home others can read: refused before the CLI runs."""
        for key in ("trust_anchor_arn", "profile_arn", "role_arn"):
            with self.subTest(key=key):
                gw = self.gateway()
                self.pair(gw)
                text, n = re.subn(rf"(?m)^    {key}: .*\n", "", read(gw.config))
                self.assertEqual(n, 1)
                with open(gw.config, "w") as f:
                    f.write(text)
                _, audit = self.refused(gw, "prod", "iam", "list-roles", why=f"no plugins.aws.{key} in ")
                self.assertIn("reason=aws-not-configured", audit)
        gw = self.gateway()
        self.pair(gw)
        home = os.path.join(gw.home, ".local", "state", "labgate", "aws", "cli-home")
        os.mkdir(home)
        os.chmod(home, 0o755)
        _, audit = self.refused(gw, "prod", "iam", "list-roles", why="isn't the gateway user's own and 0700")
        self.assertIn("reason=aws-not-configured", audit)
        os.chmod(home, 0o700)
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)

    def test_two_calls_at_once_then_busy(self):
        """The cap: with one of the two slots held a call goes; with both it's refused, nothing run."""
        gw = self.gateway()
        self.pair(gw)
        plugin = os.path.join(gw.dir, "lib", "plugins", "aws.py")
        text, n = re.subn(r"(?m)^BUSY_WAIT = 30 ", "BUSY_WAIT = 0 ", read(plugin))   # not 30 s of the suite's time
        self.assertEqual(n, 1)
        with open(plugin, "w") as f:
            f.write(text)
        held = []
        for n in (0, 1):
            fd = os.open(os.path.join(gw.home, ".local", "state", "labgate", f"aws-slot-{n}"),
                         os.O_RDWR | os.O_CREAT, 0o600)
            self.addCleanup(os.close, fd)
            held.append(fd)
        fcntl.flock(held[0], fcntl.LOCK_EX)
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)
        os.unlink(self.log)
        fcntl.flock(held[1], fcntl.LOCK_EX)
        _, audit = self.refused(gw, "prod", "iam", "list-roles", why="2 calls already running")
        self.assertIn("reason=aws-busy", audit)
        fcntl.flock(held[0], fcntl.LOCK_UN)
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)

    def test_not_with_device_targets(self):
        gw = self.gateway(targets="targets:\n  unifi-network:\n    url: https://unifi.example.com\n")
        self.pair(gw)
        _, audit = self.refused(gw, "accounts", why="its own instance")
        self.assertIn("aws-mixed", audit)
        _, out, _, _ = gw.run("check", role="admin")
        self.assertIn("WARNING: this gateway also has unifi-network", out)
        self.assertEqual(self.runs(), [])

    def test_not_with_another_plugins_role(self):
        gw = self.gateway()
        self.pair(gw)
        other = os.path.join(gw.dir, "lib", "plugins", "other.py")
        with open(other, "w") as f:
            f.write("from labgate.plugins import Role\nPLUGIN_API = 1\n\n\ndef register(api):\n"
                    "    api.role('vault', Role(('vault-only', 'vault runs hello only'), "
                    "commands={'hello': lambda a, v: (200, {})}))\n")
        os.chmod(other, 0o644)
        _, audit = self.refused(gw, "accounts", why="role vault")
        self.assertIn("aws-mixed", audit)
        _, out, _, _ = gw.run("check", role="admin")
        self.assertIn("WARNING: this gateway also has role vault", out)

    def test_bad_settings_stop_the_call(self):
        gw = self.gateway(extra="    session_name: 'a b'\n")
        rc, _, err, _ = gw.run("aws", "accounts")
        self.assertNotEqual(rc, 0)
        self.assertIn("plugins.aws.session_name", err)
        gw = self.gateway()
        with open(gw.config) as f:
            text = f.read().replace("regions: [us-east-1, eu-west-1]", "regions: [nowhere]")
        with open(gw.config, "w") as f:
            f.write(text)
        rc, _, err, _ = gw.run("aws", "accounts")
        self.assertNotEqual(rc, 0)
        self.assertIn("isn't a region name", err)

    def test_help_json_lists_the_verbs(self):
        gw = self.gateway()
        rc, out, err, _ = gw.run("help", "--json")
        self.assertEqual(rc, 0, err)
        (t,) = [t for t in json.loads(out)["targets"] if t["name"] == "aws"]
        self.assertEqual(sorted(v["name"] for v in t["verbs"]), ["accounts", "read", "whoami"])
        self.assertTrue(all(v["effect"] == "read" for v in t["verbs"]))
        (verb,) = [v for v in t["verbs"] if v["name"] == "read"]
        self.assertIn("s3 ls (text only: it takes no query, max_items or output json)", verb["description"])
        # the MCP adapter doesn't send a value that's the default, so output json would never reach s3 ls's refusal
        (output,) = [p for p in verb["params"] if p["name"] == "output"]
        self.assertNotIn("default", output)

    # --- the hardened option: plugins.aws.reads_file -----------------------------------------------------------

    def reads_file(self, doc, name="aws-reads.json"):
        """doc (a dict, or text as it is) written where a reads_file may name it, root's or ours, mode 644."""
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))
        os.chmod(path, 0o644)
        return path

    def test_reads_file_narrows_calls(self):
        path = self.reads_file({"Statement": [
            {"Sid": "Iam", "Why": "roles and users", "Action": ["iam:List*", "iam:GetRole"]},
            # IAM's names ignore case: rds describe-db-instances is rds:DescribeDBInstances
            {"Sid": "Databases", "Why": "databases", "Action": ["rds:DescribeDBInstances"]},
            {"Sid": "Buckets", "Why": "bucket names", "Action": ["s3:ListAllMyBuckets"]},
            {"Sid": "Params", "Why": "a service the plugin doesn't call", "Action": ["ssm:DescribeParameters"]}]})
        gw = self.gateway(extra=f"    reads_file: {path}\n")
        self.pair(gw)
        cases = [
            (("prod", "iam", "get-user"), "needs iam:GetUser, which " + path + " doesn't list"),
            (("prod", "ec2", "describe-instances"), "needs ec2:DescribeInstances"),
            (("prod", "rds", "describe-db-clusters"), "needs rds:DescribeDbClusters"),
            # s3 ls needs both s3:ListAllMyBuckets and s3:ListBucket: the file lists only the first
            (("prod", "s3", "ls"), "needs s3:ListBucket"),
            # every check the plugin had still applies: the services, the operation rule, the deny list
            (("prod", "ssm", "describe-parameters"), "isn't one of"),
            (("prod", "iam", "create-role"), "only describe-*"),
            (("prod", "ecs", "describe-task-definition"), "deny list"),
        ]
        for words, why in cases:
            _, audit = self.refused(gw, *words, why=why)
            self.assertIn("aws-not-allowed", audit)
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["reads"],
                         ["iam:List*", "iam:GetRole", "rds:DescribeDBInstances", "s3:ListAllMyBuckets",
                          "ssm:DescribeParameters"])
        for words in (("prod", "iam", "list-roles"), ("prod", "iam", "get-role", "--role-name", "x"),
                      ("prod", "rds", "describe-db-instances"), ("prod", "s3api", "list-buckets")):
            rc, out, err, _ = gw.run("aws", *words)
            self.assertEqual(rc, 0, (words, err))
        self.assertEqual([r["argv"][:2] for r in self.runs()],
                         [["iam", "list-roles"], ["iam", "get-role"], ["rds", "describe-db-instances"],
                          ["s3api", "list-buckets"]])
        rc, out, err, _ = gw.run("check", role="admin")
        self.assertEqual(rc, 0, err)
        self.assertIn(f"5 reads listed in {path}", " ".join(out.split()))

    def test_without_reads_file_nothing_changes(self):
        gw = self.gateway()
        self.pair(gw)
        rc, out, err, _ = gw.run("aws", "prod", "ec2", "describe-instances")
        self.assertEqual(rc, 0, err)
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertNotIn("reads", json.loads(out))

    def test_a_bad_reads_file_stops_every_call(self):
        def doc(*actions, sid="A", why="a reason", **extra):
            return {"Statement": [dict({"Sid": sid, "Why": why, "Action": list(actions)}, **extra)]}
        cases = [
            ("{not json", "not JSON"),
            ({"Statements": []}, 'one key, "Statement"'),
            ({"Statement": [], "Version": "2012-10-17"}, 'one key, "Statement"'),
            ({"Statement": []}, "1 to 100 statements"),
            (doc("iam:GetRole", Effect="Allow"), "Sid, Why and Action, and nothing else"),
            (doc("iam:GetRole", sid="a-b"), "Sid is 1 to 64"),
            ({"Statement": [doc("iam:GetRole")["Statement"][0]] * 2}, "Sid A given twice"),
            (doc("iam:GetRole", why=" "), "Why is one line"),
            (doc("iam:GetRole", why="a\nb"), "Why is one line"),
            ({"Statement": [{"Sid": "A", "Why": "x", "Action": "iam:GetRole"}]}, "Action is a list"),
            (doc(), "Action is a list"),
            ('{"Statement": [{"Sid": "A", "Why": "x", "Action": ["iam:GetRole"], "Action": ["iam:GetUser"]}]}',
             "Action given twice"),
            (doc("*"), "isn't a read this file may list"),
            (doc("s3:*"), "isn't a read this file may list"),
            (doc("s3:Get**"), "isn't a read this file may list"),
            (doc("iam:CreateRole"), "isn't a read this file may list"),
            (doc("iam:G*"), "isn't a read this file may list"),
            (doc("s3:LookupEvents"), "isn't a read this file may list"),
            (doc("iam:GetRole", "iam:GetROLE"), "listed twice"),
            (doc("iam:GetRole", sid="DenyEverythingNotListed"), "the docs' Terraform adds"),
            # the deny list, globs either way
            (doc("ssm:GetParameter"), "matches ssm:GetParameter*"),
            (doc("ssm:GetParametersByPath"), "matches ssm:GetParameter*"),
            (doc("ssm:Get*"), "matches ssm:GetParameter*"),
            (doc("ec2:Describe*"), "matches ec2:DescribeInstanceAttribute"),
            (doc("s3:GetObjectAcl"), "matches s3:GetObject*"),
            (doc("eks:ListClusters"), "matches eks:*"),
            (doc("apigateway:GetRestApis"), "matches apigateway:GET"),
            (doc("lambda:GetFunctionConfiguration"), "matches lambda:GetFunction*"),
            (doc("IAM:GetRole"), "isn't a read this file may list"),
            # the scoped reads' own, by their exact names alone
            (doc("logs:GetLog*"), "matches logs:GetLogEvents"),
            (doc("logs:getLogEvents"), "isn't a read this file may list"),
            (doc("logs:Filter*"), "isn't a read this file may list"),
            (doc("codebuild:BatchGet*"), "isn't a read this file may list"),
            (doc("codebuild:BatchDeleteBuilds"), "isn't a read this file may list"),
        ]
        for n, (d, why) in enumerate(cases):
            path = self.reads_file(d, name=f"reads-{n}.json")
            gw = self.gateway(extra=f"    reads_file: {path}\n")
            rc, _, err, _ = gw.run("aws", "accounts")
            self.assertNotEqual(rc, 0, d)
            self.assertIn("plugins.aws.reads_file", err, d)
            self.assertIn(why, err, d)
        path = self.reads_file(doc("iam:GetRole"), name="writable.json")
        os.chmod(path, 0o664)
        for p, why in ((path, "writable by group or other"), (os.path.join(self.tmp, "none.json"), "can't be opened")):
            gw = self.gateway(extra=f"    reads_file: {p}\n")
            rc, _, err, _ = gw.run("aws", "accounts")
            self.assertNotEqual(rc, 0)
            self.assertIn(why, err)
        self.assertEqual(self.runs(), [])

    def test_the_starter_file_loads(self):
        path = self.reads_file(read(STARTER))
        gw = self.gateway(extra=f"    reads_file: {path}\n")
        self.pair(gw)
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertEqual(rc, 0, err)
        listed = [a for st in json.loads(read(STARTER))["Statement"] for a in st["Action"]]
        self.assertEqual(json.loads(out)["reads"], listed)
        for words in (("prod", "iam", "list-roles"), ("prod", "s3", "ls"), ("prod", "ec2", "describe-vpcs"),
                      ("prod", "sso-admin", "list-instances"), ("prod", "elbv2", "describe-load-balancers"),
                      ("prod", "s3control", "get-public-access-block"), ("prod", "cloudtrail", "lookup-events")):
            rc, out, err, _ = gw.run("aws", *words)
            self.assertEqual(rc, 0, (words, err))

    # --- the settings that are off until they're given ----------------------------------------------------------

    SCOPES = '    codebuild:\n      dev: [website, "shop-*"]\n    logs:\n      dev: ["/aws/codebuild/shop-*"]\n'

    def stopped(self, extra, why, drop=()):
        """A gateway with extra settings (and without the lines for drop) refuses every call, naming why."""
        gw = self.gateway(extra=extra)
        self.pair(gw)
        if drop:
            self.drop(gw, *drop)
        for words in (("accounts",), ("whoami",), ("prod", "iam", "list-roles")):
            rc, _, err, _ = gw.run("aws", *words)
            self.assertNotEqual(rc, 0, extra)
            self.assertIn(why, err, extra)
        self.assertEqual(self.runs(), [], extra)
        return gw

    def drop(self, gw, *keys):
        text = read(gw.config)
        for key in keys:
            text, n = re.subn(rf"(?m)^    {key}: .*\n", "", text)
            self.assertEqual(n, 1, key)
        with open(gw.config, "w") as f:
            f.write(text)

    def test_off_until_given(self):
        gw = self.gateway()
        self.pair(gw)
        for words in (("prod", "service-quotas", "list-services"), ("prod", "codebuild", "list-projects"),
                      ("prod", "codebuild", "batch-get-projects", "--names", "website"),
                      ("prod", "logs", "get-log-events", "--log-group-name", "/aws/x")):
            self.refused(gw, *words, why=f"service {words[1]} isn't one of")
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertEqual(rc, 0, err)
        doc = json.loads(out)
        self.assertEqual(sorted(doc), ["accounts", "regions", "services"])
        for verb, key in (("state", "state"), ("trail-find", "trail")):
            _, audit = self.refused(gw, verb, "a", "b", "c", why=f"no plugins.aws.{key} in ")
            self.assertIn("reason=aws-not-configured", audit)
        self.assertFalse({"service-quotas", "codebuild", "logs"} & set(doc["services"]))
        self.assertFalse({"service-quotas", "codebuild", "logs"} & set(self.help_services(gw)[0]))

    def help_services(self, gw):
        """help --json's services for the read verb, and that verb's description."""
        rc, out, err, _ = gw.run("help", "--json")
        self.assertEqual(rc, 0, err)
        (t,) = [t for t in json.loads(out)["targets"] if t["name"] == "aws"]
        (verb,) = [v for v in t["verbs"] if v["name"] == "read"]
        (service,) = [p for p in verb["params"] if p["name"] == "service"]
        return service["enum"], verb["description"]

    def test_extra_services(self):
        gw = self.gateway(extra="    extra_services: [service-quotas]\n")
        self.pair(gw)
        rc, _, err, _ = gw.run("aws", "prod", "service-quotas", "get-service-quota", "--service-code", "ec2",
                               "--quota-code", "L-1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.runs()[0]["argv"][:2], ["service-quotas", "get-service-quota"])
        os.unlink(self.log)
        self.refused(gw, "prod", "service-quotas", "request-service-quota-increase", why="only describe-*")
        self.refused(gw, "prod", "codebuild", "list-projects", why="isn't one of")
        self.assertIn("service-quotas", self.help_services(gw)[0])
        for value in ("[s3]", "[codebuild]", "[]", "{a: b}"):
            self.stopped(f"    extra_services: {value}\n", "plugins.aws.extra_services")
        # a reads_file narrows it, as any service
        for action, ok in (("servicequotas:List*", True), ("iam:List*", False)):
            path = self.reads_file({"Statement": [{"Sid": "A", "Why": "a reason", "Action": [action]}]})
            gw = self.gateway(extra=f"    extra_services: [service-quotas]\n    reads_file: {path}\n")
            self.pair(gw)
            if ok:
                rc, _, err, _ = gw.run("aws", "prod", "service-quotas", "list-services")
                self.assertEqual(rc, 0, err)
                os.unlink(self.log)
            else:
                self.refused(gw, "prod", "service-quotas", "list-services", why="needs servicequotas:ListServices")

    def test_scoped_reads_go(self):
        group = "/aws/codebuild/shop-web"
        calls = [
            ("codebuild", "list-projects"),
            ("codebuild", "batch-get-projects", "--names", "website", "shop-a"),
            ("codebuild", "batch-get-projects", "--names=shop-a"),
            ("codebuild", "batch-get-projects", '{"names": ["website", "shop-a"]}'),
            ("codebuild", "batch-get-builds", "--ids", "shop-a:0f0e0d0c-0b0a", "website:1"),
            ("codebuild", "list-builds-for-project", "--project-name", "website", "--sort-order", "DESCENDING"),
            ("logs", "describe-log-streams", "--log-group-name", group, "--limit", "5"),
            ("logs", "get-log-events", f"--log-group-name={group}", "--log-stream-name", "a"),
            ("logs", "filter-log-events", "--filter-pattern", "ERROR", "--log-group-name", group),
            ("logs", "filter-log-events", json.dumps({"log-group-name": group, "filter-pattern": "ERROR"})),
        ]
        # with a reads_file too, when it lists them
        listed = ["codebuild:BatchGetProjects", "codebuild:BatchGetBuilds", "codebuild:ListBuildsForProject",
                  "codebuild:ListProjects", "logs:DescribeLogStreams", "logs:GetLogEvents", "logs:FilterLogEvents"]
        path = self.reads_file({"Statement": [{"Sid": "A", "Why": "a reason", "Action": listed}]})
        for extra in ("", f"    reads_file: {path}\n"):
            gw = self.gateway(extra=self.SCOPES + extra)
            self.pair(gw)
            for words in calls:
                with self.subTest(words=words, extra=extra):
                    rc, _, err, _ = gw.run("aws", "dev", *words)
                    self.assertEqual(rc, 0, err)
                    self.assertEqual(self.runs()[-1]["argv"][:2], list(words[:2]))
                    self.assertEqual(self.runs()[-1]["profile"], "acct-dev")
            rc, out, err, _ = gw.run("aws", "accounts")
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)["scoped"], {"codebuild": {"dev": ["website", "shop-*"]},
                                                         "logs": {"dev": ["/aws/codebuild/shop-*"]}})
        services, text = self.help_services(gw)
        self.assertTrue({"codebuild", "logs"} <= set(services))
        self.assertIn("codebuild and logs only in the accounts", text)

    def test_reads_file_and_scoped_reads(self):
        """Both lists have to allow it: the file the action, the setting the account and the name."""
        events = ("logs", "get-log-events", "--log-group-name")
        for action, scopes, group, why in (
                ("iam:List*", self.SCOPES, "/aws/codebuild/shop-web", "needs logs:GetLogEvents, which"),
                ("logs:GetLogEvents", self.SCOPES, "/aws/other", "may only name log groups in"),
                ("logs:GetLogEvents", "", "/aws/codebuild/shop-web", "service logs isn't one of")):
            with self.subTest(action=action, scopes=scopes, group=group):
                path = self.reads_file({"Statement": [{"Sid": "A", "Why": "a reason", "Action": [action]}]})
                gw = self.gateway(extra=scopes + f"    reads_file: {path}\n")
                self.pair(gw)
                self.refused(gw, "dev", *events, group, why=why)

    def test_scoped_reads_refused(self):
        gw = self.gateway(extra=self.SCOPES)
        self.pair(gw)
        group = ("--log-group-name", "/aws/codebuild/shop-web")
        projects, builds = ("codebuild", "batch-get-projects"), ("codebuild", "batch-get-builds")
        history, events = ("codebuild", "list-builds-for-project"), ("logs", "get-log-events")
        cases = [
            ((*projects, "--names", "other"), "--names may only name projects in website, shop-*"),
            ((*projects, "--names", "website", "other"), "may only name projects"),
            ((*projects, "--names", "website2"), "may only name projects"),   # exact: no * in the setting
            ((*projects, "--names", "shop"), "may only name projects"),
            ((*projects, "--names", "shop-*"), "may only name projects"),
            ((*projects, "--names", '["shop-a","other"]'), "may only name projects"),
            ((*projects, "other", "--names", "website"), "may only name projects"),
            (projects, "takes --names, once"),
            ((*projects, "--names"), "takes --names, once"),
            ((*projects, "--names", "website", "--names", "other"), "takes --names, once"),
            ((*projects, "--name", "other"), "takes --names, once"),
            ((*projects, "--names", "website", "--page-size", "5"), "no other option"),
            ((*builds, "--ids", "other:1"), "--ids may only name projects"),
            ((*builds, "--ids", "website"), "--ids may only name projects"),
            ((*builds, "--ids", "website:"), "--ids may only name projects"),
            ((*builds, "--ids", "website:1:2"), "--ids may only name projects"),
            (history, "takes --project-name, once"),
            ((*history, "--project-name", "other"), "may only name projects"),
            ((*history, "--project-name", "website", "--project", "other"), "--project isn't allowed here"),
            ((*history, "--project-name", "website", "--project-name=other"), "takes --project-name, once"),
            (("codebuild", "batch-get-sandboxes", "--ids", "website:1"), "isn't one of batch-get-projects"),
            (("codebuild", "list-source-credentials"), "isn't one of batch-get-projects"),
            (("codebuild", "start-build", "--project-name", "website"), "isn't one of batch-get-projects"),
            (events, "takes --log-group-name, once"),
            ((*events, "--log-group-name"), "may only name log groups"),
            ((*events, "--log-group-name="), "may only name log groups"),
            ((*events, "--log-group-name", "--limit", "5"), "may only name log groups"),
            ((*events, "--log-group-name", "/aws/lambda/x"), "may only name log groups"),
            ((*events, "--log-group-name", "/aws/codebuild/shop-*"), "may only name log groups"),
            ((*events, *group, *group), "takes --log-group-name, once"),
            ((*events, *group, "--log-group-identifier", "x"), "--log-group-identifier isn't allowed"),
            ((*events, "--log-group-identifier", "x"), "--log-group-identifier isn't allowed"),
            ((*events, *group, "--log-group-i", "x"), "--log-group-i isn't allowed"),
            ((*events, *group, "--log-group", "x"), "--log-group isn't allowed"),
            ((*events, *group, "--unmask"), "--unmask isn't allowed here"),
            ((*events, *group, "--unm"), "abbreviation"),
            (("logs", "start-query", *group), "isn't one of describe-log-streams"),
            (("logs", "describe-log-groups"), "isn't one of describe-log-streams"),
        ]
        for words, why in cases:
            with self.subTest(words=words):
                _, audit = self.refused(gw, "dev", *words, why=why)
                self.assertIn("aws-not-allowed", audit)
        # another account here: nothing of either
        self.refused(gw, "prod", "codebuild", "list-projects", why="only in dev")
        self.refused(gw, "prod", *events, *group, why="only in dev")

    def test_bad_scopes_stop_every_call(self):
        for service, names in (("codebuild", ("*", '"a*"', '"sho*"', '"sh*op"', '"shop-**"', '"a b"', "/aws/x", "[]")),
                               ("logs", ('"*"', '"/*"', '"/aw*"', '"/aws*"', '"/aws/*"', '"/aws/lambda*"',
                                        '"/aws/lambda/*"', '"/aws/*/x"', '"/aws/a:b"', "[]"))):
            for name in names:
                value = name if name.startswith(("[", '"')) else f"'{name}'"
                with self.subTest(service=service, name=name):
                    self.stopped(f"    {service}:\n      dev: {value}\n", f"plugins.aws.{service}.dev")
            self.stopped(f"    {service}: {{}}\n", "at least one account")
            self.stopped(f"    {service}: [dev]\n", f"plugins.aws.{service}")
            gw = self.stopped(f"    {service}:\n      stage: [website]\n",
                              f"plugins.aws.{service} names stage, which isn't in plugins.aws.accounts")
            _, out, _, _ = gw.run("check", role="admin")
            self.assertIn("names stage", " ".join(out.split()))
            self.assertEqual(self.runs(), [])

    SIGNER = "    credential_process: [/usr/bin/sudo, -n, -u, signer, /usr/local/libexec/aws-credentials]\n"

    def test_credential_process(self):
        """A sign-in of the site's own: no ARN, no certificate, and nothing that looks after one."""
        gw = self.gateway(extra=self.SIGNER)
        self.drop(gw, "trust_anchor_arn", "profile_arn", "role_arn")
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)
        cfg = self.runs()[0]["config"]
        self.assertIn("[profile gateway]\ncredential_process = /usr/bin/sudo -n -u signer "
                      "/usr/local/libexec/aws-credentials\n", cfg)
        self.assertNotIn("signing_helper", cfg)
        rc, out, err, _ = gw.run("check", role="admin")
        self.assertEqual(rc, 0, err)
        self.assertIn("aws ok, arn:aws:sts::", " ".join(out.split()))
        self.assertNotIn("certificate", next(x for x in out.splitlines() if x.strip().startswith("aws")))
        rc, out, err, _ = gw.run("--actions", env={"SSH_CONNECTION": ""})
        self.assertEqual(rc, 0, err)
        self.assertIn("credential_process signs in", json.loads(out)["aws cert-check"]["certificate"])
        for word in ("csr", "install"):
            rc, _, err, _ = gw.run("aws-cert", word, role="aws-renew")
            self.assertEqual(rc, 3, err)
            self.assertIn("takes no certificate here", err)
        self.assertFalse(os.path.exists(os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki")))

    def test_bad_credential_process_stops_every_call(self):
        for key in ("trust_anchor_arn", "profile_arn", "role_arn"):
            others = [k for k in ("trust_anchor_arn", "profile_arn", "role_arn") if k != key]
            self.stopped(self.SIGNER, f"both credential_process and {key}: keep one", drop=others)
        for value in ("[sudo, x]", "[/usr/bin/sudo, 'a b']", "[/bin/sh, -c, 'x;y']", "['/bin/x\"']", "[]", "''",
                      "[" + ", ".join(["/bin/x"] * 17) + "]", "{a: b}"):
            self.stopped(f"    credential_process: {value}\n", "plugins.aws.credential_process",
                         drop=("trust_anchor_arn", "profile_arn", "role_arn"))

    def test_home(self):
        home = os.path.join(self.tmp, "cli-home")
        gw = self.gateway(extra=f"    home: {home}\n")
        self.pair(gw)
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)
        self.assertEqual(stat.S_IMODE(os.stat(home).st_mode), 0o700)
        self.assertTrue(os.path.isfile(os.path.join(home, "config")))
        self.assertFalse(os.path.exists(os.path.join(gw.home, ".local", "state", "labgate", "aws", "cli-home")))
        os.unlink(self.log)
        os.chmod(home, 0o755)
        self.refused(gw, "prod", "iam", "list-roles", why=f"{home} can't be made, or isn't the gateway user's own")
        shutil.rmtree(home)
        os.mkdir(home + "-real", 0o700)
        os.symlink(home + "-real", home)
        self.refused(gw, "prod", "iam", "list-roles", why="isn't the gateway user's own")
        gw = self.gateway(extra=f"    home: {self.tmp}/none/cli-home\n")   # the folder above it isn't made
        self.pair(gw)
        self.refused(gw, "prod", "iam", "list-roles", why="each folder above it must be there")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "none")))
        for mode, link in ((0o777, False), (0o777, True), (0o770, False)):   # a folder above it that others can change
            above = os.path.join(self.tmp, f"open-{mode:o}-{link}")
            os.mkdir(above)
            os.chmod(above, mode)
            os.mkdir(os.path.join(above, "cli"), 0o700)
            if link:
                os.symlink(above, above + "-link")
                above += "-link"
            gw = self.gateway(extra=f"    home: {above}/cli\n")
            self.pair(gw)
            self.refused(gw, "prod", "iam", "list-roles", why="another user could replace")
        self.stopped("    home: relative/path\n", "plugins.aws.home")

    def test_unused_here(self):
        """What a shared labgate.yaml and plugins bring along: let by only when named, and only while it's off."""
        device = ("targets:\n  unifi-network:\n    url: https://unifi.example.com\n"
                  "secret_sources:\n  vault:\n    command: [/bin/echo, '{ref}']\n    token: VAULT_GW_TOKEN\n")
        named = "    unused_here: [unifi-network, role vault, not-installed]\n"

        keys = os.path.join(self.tmp, "authorized_keys")
        ssh = 'restrict,from="192.0.2.1",command="/usr/local/bin/labgate-ssh {}" ssh-ed25519 AAAA {}\n'

        def log_in(*roles, extra=""):
            with open(keys, "w") as f:
                f.write("# role vault\n#" + ssh.format("vault", "old") + extra
                        + "".join(ssh.format(r, "vault") for r in roles))   # the comment isn't the role

        def gateway(extra, hl_targets="aws", key=""):
            gw = self.gateway(extra=extra, targets=device)
            self.pair(gw)
            other = os.path.join(gw.dir, "lib", "plugins", "other.py")
            with open(other, "w") as f:
                f.write("from labgate.plugins import Role\nPLUGIN_API = 1\nSECRET_KEYS = ('VAULT_PIN',)\n\n\n"
                        "def register(api):\n    api.role('vault', Role(('vault-only', 'vault runs hello only'), "
                        "commands={'hello': lambda a, v: (200, {})}))\n")
            os.chmod(other, 0o644)
            with open(gw.secrets_file, "w") as f:
                f.write(f"HL_TARGETS={hl_targets}\n{key}")
            plugin = os.path.join(gw.dir, "lib", "plugins", "aws.py")
            text = read(plugin)
            self.assertIn("\nKEYS_FILE = None ", text)
            self.assertIn("\nKEYS_HOME = None ", text)
            with open(plugin, "w") as f:
                f.write(text.replace("\nKEYS_FILE = None ", f"\nKEYS_FILE = {keys!r} ")
                        .replace("\nKEYS_HOME = None ", f"\nKEYS_HOME = {gw.home!r} "))
            return gw
        log_in("agent", "admin")
        gw = gateway(named)
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)
        _, out, _, _ = gw.run("check", role="admin")
        self.assertNotIn("this gateway also has", out)
        os.unlink(self.log)
        for extra, on, why in ((named, "aws unifi-network", "also has unifi-network:"),   # named, but on
                               ("    unused_here: [unifi-network]\n", "aws", "also has role vault:"),
                               ("    unused_here: [role vault]\n", "aws", "also has unifi-network:"),
                               ("    unused_here: [vault, role unifi-network]\n", "aws",
                                "also has unifi-network, role vault:")):
            with self.subTest(extra=extra, on=on):
                gw = gateway(extra, on)
                _, audit = self.refused(gw, "prod", "iam", "list-roles", why=why)
                self.assertIn("aws-mixed", audit)
        gw = gateway(named)   # a role that's named, but an SSH key has it, or that can't be told
        log_in("agent", "vault")
        self.refused(gw, "prod", "iam", "list-roles", why="also has role vault (an SSH key here has it):")
        for command in ("/opt/wrap --x  vault", "/opt/wrap 'vault'", '/opt/wrap \\"vault\\"', "R=vault; /opt/wrap $R",
                        "/opt/wrap va\\ult"):   # written by hand
            with self.subTest(command=command):
                log_in("agent", extra=f'restrict,COMMAND="{command}" ssh-ed25519 AAAA odd\n')
                self.refused(gw, "prod", "iam", "list-roles", why="also has role vault (an SSH key here has it):")
        log_in("agent")
        for name in ("authorized_keys", "authorized_keys2"):   # where sshd looks unless it's told another place
            own = os.path.join(gw.home, ".ssh", name)
            os.makedirs(os.path.dirname(own), 0o700, exist_ok=True)
            with open(own, "w") as f:
                f.write(ssh.format("vault", "x"))
            self.refused(gw, "prod", "iam", "list-roles", why="also has role vault (an SSH key here has it):")
            os.unlink(own)
            os.mkdir(own)   # there, but can't be read
            self.refused(gw, "prod", "iam", "list-roles", why=f"role vault ({own} can't be read")
            os.rmdir(own)
        os.unlink(keys)
        self.refused(gw, "prod", "iam", "list-roles", why=f"role vault ({keys} can't be read, so a key may have it)")
        log_in("agent")
        for key in ("UNIFI_NETWORK_API_KEY", "VAULT_PIN", "GITHUB_TOKEN", "MAIL_PASSWORD",   # off, but its key is here
                    "VAULT_GW_TOKEN", "OP_SERVICE_ACCOUNT_TOKEN"):                            # or what could fetch it
            with self.subTest(key=key):
                gw = gateway(named, key=f"{key}=the-value\n")
                err, audit = self.refused(gw, "prod", "iam", "list-roles", why=f"also has key {key}:")
                self.assertIn("aws-mixed", audit)
                _, out, _, _ = gw.run("check", role="admin")
                self.assertIn(f"this gateway also has key {key}:", out)
                self.assertNotIn("the-value", err + audit + out)
        gw = gateway(named)   # a key that the secret-refs file names, whether or not it was fetched
        refs = os.path.join(gw.dir, "secret-refs")
        with open(refs, "w") as f:
            f.write("UNIFI_NETWORK_API_KEY=vault:unifi\n")
        os.chmod(refs, 0o644)
        self.refused(gw, "prod", "iam", "list-roles", why="also has key UNIFI_NETWORK_API_KEY:")
        gw = self.gateway()   # without the setting: as before it
        self.pair(gw)
        with open(gw.secrets_file, "w") as f:
            f.write("HL_TARGETS=aws\nGITHUB_TOKEN=the-value\n")
        rc, _, err, _ = gw.run("aws", "prod", "iam", "list-roles")
        self.assertEqual(rc, 0, err)
        os.unlink(self.log)
        for value in ("'*'", "['role  vault']", "[A]", "[]"):
            self.stopped(f"    unused_here: {value}\n", "plugins.aws.unused_here")

    # --- a Terraform root's state ------------------------------------------------------------------------------

    STATE = ("    state:\n      live:\n        account: dev\n        bucket: example-tfstate\n"
             "        roots: [live/network, live/dns]\n")

    def s3(self, objects):
        with open(self.log + ".s3", "w") as f:
            json.dump(objects, f)

    def patched(self, gw, **numbers):
        """The gateway's plugin with these limits in place of its own."""
        plugin = os.path.join(gw.dir, "lib", "plugins", "aws.py")
        text = read(plugin)
        for name, value in numbers.items():
            text, n = re.subn(rf"(?m)^{name} = [0-9 *]+", f"{name} = {value}  ", text)
            self.assertEqual(n, 1, name)
        with open(plugin, "w") as f:
            f.write(text)

    def test_state(self):
        self.s3({"live/network/terraform.tfstate": '{"version": 4}',
                 "live/dns/terraform.tfstate": '"' + "x" * 200 + '"'})
        gw = self.gateway(extra=self.STATE)
        self.pair(gw)
        rc, out, err, audit = gw.run("aws", "state", "live", "live/network", "--jq", ".version")
        self.assertEqual((rc, out.strip()), (0, "4"), err)
        (run,) = self.runs()
        self.assertEqual(run["argv"], ["s3", "cp", "s3://example-tfstate/live/network/terraform.tfstate", "-",
                                       "--only-show-errors", "--region", "us-east-1"])
        self.assertEqual(run["profile"], "acct-dev")
        self.assertIn("method=STATE path=live/live/network", audit)
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertEqual(json.loads(out)["state"], {"live": ["live/network", "live/dns"]})
        os.unlink(self.log)
        for words in (("state",), ("state", "live"), ("state", "nope", "live/network"), ("state", "live", "live/other"),
                      ("state", "live", "live/network", "x"), ("state", "live", "live/network/../dns"),
                      ("state", "live", "live/network", "--debug")):
            self.refused(gw, *words, code=2, why="aws: ")
        self.refused(gw, "state", "live", "file://x", why="file://")
        self.refused(gw, "state", "live", "live/network", role="admin", why="may run check and help")
        self.patched(gw, STATE_OUT_MAX=100)
        rc, _, err, audit = gw.run("aws", "state", "live", "live/dns")
        self.assertEqual(rc, 3, err)
        self.assertIn("a state can't be narrowed", err)
        self.assertIn("status=cut:output", audit)

    def test_bad_state_stops_every_call(self):
        good = {"account": "dev", "bucket": "example-tfstate", "roots": "[live/network]"}
        for field, value in (("account", "A"), ("bucket", "Not_A_Bucket"), ("bucket", "'*'"), ("roots", "[]"),
                             ("roots", "[../x]"), ("roots", "[live/../x]"), ("roots", "['live/*']"), ("roots", "[/x]"),
                             ("account", None), ("bucket", None), ("roots", None), ("key", "x")):
            lines = "".join(f"        {k}: {v}\n" for k, v in {**good, field: value}.items() if v is not None)
            with self.subTest(field=field, value=value):
                self.stopped(f"    state:\n      live:\n{lines}", "plugins.aws.state.live")
        self.stopped("    state: {}\n", "at least one environment")
        self.stopped(self.STATE.replace("account: dev", "account: stage"), "plugins.aws.state names stage")

    def test_an_account_may_keep_a_new_verbs_name(self):
        """state and trail-find are commands only with their settings: a file with such an account works as before."""
        for name, setting in (("state", self.STATE), ("trail-find", self.TRAIL)):
            for given in (False, True):
                gw = self.gateway(extra=setting if given else "")
                self.pair(gw)
                with open(gw.config) as f:
                    text = f.read().replace("      prod: arn", f"      {name}: arn")
                with open(gw.config, "w") as f:
                    f.write(text)
                if given:
                    self.refused(gw, name, "iam", "list-roles", why="no account may have that name")
                else:
                    rc, _, err, _ = gw.run("aws", name, "iam", "list-roles")
                    self.assertEqual(rc, 0, err)
                    self.assertEqual(self.runs()[0]["profile"], f"acct-{name}")
                    os.unlink(self.log)

    # --- trail-find --------------------------------------------------------------------------------------------

    ORG = "AWSLogs/o-exampleorgid/"
    TRAIL = f"    trail:\n      account: dev\n      bucket: example-trail\n      prefix: {ORG}\n"
    SINCE, UNTIL = "2026-01-31T23:41Z", "2026-02-01T01:00Z"

    def log_file(self, day, stamp, region="us-east-1", account=ID, prefix=ORG):
        return f"{prefix}{account}/CloudTrail/{region}/{day}/{account}_CloudTrail_{region}_{stamp}_Ab12.json.gz"

    def event(self, **fields):
        return dict({"eventTime": "2026-01-31T23:50:01Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
                     "eventCategory": "Data", "awsRegion": "us-east-1", "recipientAccountId": ID,
                     "userIdentity": {"arn": f"arn:aws:sts::{ID}:assumed-role/plan/x", "accessKeyId": "KEYID"},
                     "sourceIPAddress": "203.0.113.9", "userAgent": "agent-text",
                     "requestParameters": {"bucketName": "a-bucket", "key": "a/key", "Host": "host-text"},
                     "resources": [{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::a-bucket/a/key"}],
                     "additionalEventData": {"x": "extra-text"}}, **fields)

    def trail(self):
        """A gateway with a trail, and the trail's files: two in the window, and four that aren't to be read."""
        manage = self.event(eventName="ListBuckets", eventCategory="Management", eventTime="2026-01-31T23:55:00Z",
                            requestParameters=None, resources=[])
        self.s3({self.log_file("2026/01/31", "20260131T2355Z"):
                 [self.event(eventTime="2026-01-31T23:30:00Z"), self.event(), manage],
                 self.log_file("2026/02/01", "20260201T0015Z"):
                 [self.event(eventTime="2026-02-01T00:10:00Z", requestParameters={"bucketName": "b2", "key": "k"},
                             resources=[{"ARN": "arn:aws:s3:::b2/k"}])],
                 self.log_file("2026/01/31", "20260131T2340Z"): [self.event()],      # written before since
                 self.log_file("2026/02/01", "20260201T0400Z"): [self.event()],      # over 20 minutes after until
                 self.log_file("2026/01/31", "20260131T2350Z", region="eu-west-1"): [self.event()],
                 self.log_file("2026/01/31", "20260131T2350Z", account="222222222222"): [self.event()]})
        gw = self.gateway(extra=self.TRAIL)
        self.pair(gw)
        return gw, os.path.join(gw.home, ".local", "state", "labgate", "aws", "cli-home")

    def find(self, gw, *words):
        rc, out, err, audit = gw.run("aws", "trail-find", *words)
        self.assertEqual(rc, 0, err)
        return json.loads(out), audit

    def test_trail_find(self):
        gw, home = self.trail()
        for name, age in ((".trail.killed", 3600), (".trail.running", 60)):   # what earlier calls left
            os.makedirs(os.path.join(home, name), 0o700)
            os.utime(os.path.join(home, name), (time.time() - age,) * 2)
        os.chmod(home, 0o700)
        doc, audit = self.find(gw, ID, self.SINCE, self.UNTIL, "--event-category", "Data", "--bucket", "a-bucket")
        self.assertEqual({k: doc[k] for k in ("files", "scanned", "matched", "skipped", "truncated", "incomplete")},
                         {"files": 2, "scanned": 4, "matched": 1, "skipped": 0, "truncated": False,
                          "incomplete": False})
        self.assertEqual(doc["records"], [{   # these fields, and nothing else of the event
            "eventTime": "2026-01-31T23:50:01Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
            "eventCategory": "Data", "awsRegion": "us-east-1", "recipientAccountId": ID,
            "userArn": f"arn:aws:sts::{ID}:assumed-role/plan/x", "resources": ["arn:aws:s3:::a-bucket/a/key"],
            "bucketName": "a-bucket", "key": "a/key"}])
        runs = self.runs()
        self.assertEqual([r["argv"][:2] for r in runs], [["s3api", "list-objects-v2"]] * 2 + [["s3", "cp"]] * 2)
        self.assertEqual({r["profile"] for r in runs}, {"acct-dev"})
        first = runs[0]["argv"]
        self.assertEqual(first[first.index("--prefix") + 1], f"{self.ORG}{ID}/CloudTrail/us-east-1/2026/01/31/")
        self.assertTrue(first[first.index("--start-after") + 1].endswith("_us-east-1_20260131T2341Z"))
        self.assertNotIn("--start-after", runs[1]["argv"])
        cp = runs[2]["argv"]
        self.assertEqual(cp[cp.index("--exclude") + 1], "*")
        self.assertEqual([cp[i + 1] for i, w in enumerate(cp) if w == "--include"],
                         [f"{ID}_CloudTrail_us-east-1_20260131T2355Z_Ab12.json.gz"])
        self.assertTrue(cp[3].startswith(home + "/.trail."))
        # the downloads are gone, a killed call's too, and a running one's is left alone
        self.assertEqual([n for n in os.listdir(home) if n.startswith(".trail.")], [".trail.running"])
        self.assertRegex(audit, r"method=TRAIL path=\S+--bucket_a-bucket_--event-category_Data status=start")
        self.assertRegex(audit, r"method=TRAIL path=\S+ status=0:2:1")
        self.assertNotIn("a/key", audit)

    def test_reads_file_and_the_files_read(self):
        """state and trail-find need the allowlist file too; s3:GetObject there opens nothing else."""
        root = {"live/network/terraform.tfstate": "{}"}
        trail = ("trail-find", ID, self.SINCE, self.UNTIL)
        for actions, state_why, trail_why in (
                (["iam:List*"], "state needs s3:GetObject, which", "trail-find needs s3:ListBucket, which"),
                (["s3:ListBucket"], "state needs s3:GetObject, which", "trail-find needs s3:GetObject, which"),
                (["s3:ListBucket", "s3:GetObject"], None, None)):
            with self.subTest(actions=actions):
                path = self.reads_file({"Statement": [{"Sid": "A", "Why": "a reason", "Action": actions}]})
                self.s3(root)
                gw = self.gateway(extra=self.STATE + self.TRAIL + f"    reads_file: {path}\n")
                self.pair(gw)
                for words, why in ((("state", "live", "live/network"), state_why), (trail, trail_why)):
                    if why:
                        self.refused(gw, *words, why=why)
                    else:
                        rc, _, err, _ = gw.run("aws", *words)
                        self.assertEqual(rc, 0, err)
        os.unlink(self.log)
        self.refused(gw, "dev", "s3api", "get-object", "--bucket", "b", "--key", "k", "out.txt", why="deny list")

    def test_trail_find_other_ways_to_ask(self):
        gw, _ = self.trail()
        doc, _ = self.find(gw, "prod", self.SINCE, self.UNTIL, "--event-name=ListBuckets")   # an account by its name
        self.assertEqual((doc["account"], [r["eventName"] for r in doc["records"]]), (ID, ["ListBuckets"]))
        self.assertNotIn("key", doc["records"][0])
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL, "--region", "eu-west-1")
        self.assertEqual((doc["region"], doc["files"]), ("eu-west-1", 1))
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL, "--bucket", "a-bucke")   # exact: not the start of a-bucket
        self.assertEqual(doc["matched"], 0)
        doc, _ = self.find(gw, "333333333333", self.SINCE, self.UNTIL)
        self.assertEqual((doc["files"], doc["records"]), (0, []))
        rc, out, err, _ = gw.run("aws", "accounts")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["trail"], "dev")
        # a trail of one account, under a key prefix of its own
        self.s3({self.log_file("2026/01/31", "20260131T2355Z", prefix="logs/AWSLogs/"): [self.event()]})
        gw = self.gateway(extra=self.TRAIL.replace(self.ORG, "logs/AWSLogs/"))
        self.pair(gw)
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL)
        self.assertEqual(doc["matched"], 1)

    def test_trail_find_limits(self):
        gw, _ = self.trail()
        self.patched(gw, TRAIL_MAX_RECORDS=1)
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL)
        self.assertEqual((doc["matched"], len(doc["records"]), doc["truncated"]), (3, 1, True))
        gw, _ = self.trail()   # 2 files in the second day's folder, and the listing got past the window's end: searched
        self.patched(gw, TRAIL_LIST_MAX=1)
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL)
        self.assertEqual((doc["files"], doc["matched"]), (2, 3))
        for limit, until, why in (("TRAIL_MAX_FILES", self.UNTIL, "files (200 bytes) in that window"),
                                  ("TRAIL_MAX_BYTES", self.UNTIL, "files (200 bytes) in that window"),
                                  ("TRAIL_LIST_MAX", "2026-02-01T04:10Z", "over 1 files in 2026-02-01's part")):
            with self.subTest(limit=limit):
                gw, _ = self.trail()
                self.patched(gw, **{limit: 1})
                if os.path.exists(self.log):
                    os.unlink(self.log)
                rc, _, err, _ = gw.run("aws", "trail-find", ID, self.SINCE, until)
                self.assertEqual(rc, 2, err)
                self.assertIn("narrow it", err)
                self.assertIn(why, err)
                self.assertNotIn(["s3", "cp"], [r["argv"][:2] for r in self.runs()])   # nothing downloaded

    def test_trail_find_bad_data(self):
        gw, _ = self.trail()
        odd = self.event(resources=5, requestParameters={"bucketName": "a-bucket", "key": "\ud800x"})
        files = {self.log_file("2026/01/31", "20260131T2355Z"): "not json",
                 self.log_file("2026/01/31", "20260131T2357Z"): [odd, 5, self.event(eventTime=5)],
                 self.log_file("2026/01/31", "20261399T2599Z"): [self.event()]}   # a name that isn't a real time
        self.s3(files)
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL, "--bucket", "a-bucket")
        self.assertEqual((doc["files"], doc["skipped"], doc["matched"]), (2, 1, 1))
        self.assertTrue(doc["records"][0]["key"].endswith("x"))
        # nested too deep: Python before 3.14 can't parse it (skipped), 3.14 can (no events in it)
        deep = '{"Records": ' + "[" * 100000 + "]" * 100000 + "}"
        self.s3({**files, self.log_file("2026/01/31", "20260131T2356Z"): deep})
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL, "--bucket", "a-bucket")
        self.assertEqual((doc["files"], doc["matched"]), (3, 1))
        self.assertIn(doc["skipped"], (1, 2))
        self.s3({"deny": True})
        rc, out, err, audit = gw.run("aws", "trail-find", ID, self.SINCE, self.UNTIL)
        self.assertEqual(rc, 1, err)
        self.assertIn("AccessDenied", out)
        self.assertIn("status=error:cli", audit)

    def test_trail_find_out_of_memory(self):
        """A file there's no memory for is skipped and counted, like one that can't be read."""
        gw, _ = self.trail()
        self.s3({self.log_file("2026/01/31", "20260131T2357Z"): [self.event()]})
        plugin = os.path.join(gw.dir, "lib", "plugins", "aws.py")
        text, n = re.subn(r"g\.read\(TRAIL_FILE_MAX \+ 1\)", "bytes(1 << 62)", read(plugin))   # a MemoryError
        self.assertEqual(n, 1)
        with open(plugin, "w") as f:
            f.write(text)
        doc, _ = self.find(gw, ID, self.SINCE, self.UNTIL)
        self.assertEqual((doc["files"], doc["skipped"], doc["matched"]), (1, 1, 0))

    def test_trail_find_refused_words(self):
        gw, _ = self.trail()
        window = (self.SINCE, self.UNTIL)
        cases = [
            ((ID, self.SINCE, "2026-02-01T23:42Z"), "at most 24 h"),
            ((ID, self.UNTIL, self.SINCE), "since must be before"),
            ((ID, "2026-01-31 23:41", "now"), "isn't a UTC time"),
            ((ID, "2026-13-31T23:41Z", "now"), "isn't a real time"),
            ((ID, self.SINCE), "three words"),
            (("11111111111", *window), "12-digit"),
            (("nope", *window), "12-digit"),
            (("../x", *window), "12-digit"),
            ((ID, *window, "--query", "x"), "isn't one of its options"),
            ((ID, *window, "--profile", "x"), "isn't one of its options"),
            ((ID, *window, "--event-category", "Data|Management"), "isn't a value"),
            ((ID, *window, "--event-category", "Insight"), "isn't a value"),
            ((ID, *window, "--event-name", ".Records[]"), "isn't a value"),
            ((ID, *window, "--event-name", "A", "--event-name", "B"), "given twice"),
            ((ID, *window, "--event-name"), "needs a value"),
            ((ID, *window, "--region", "ap-south-1"), "isn't one of us-east-1"),
        ]
        for words, why in cases:
            with self.subTest(words=words):
                self.refused(gw, "trail-find", *words, code=2, why=why)
        self.refused(gw, "trail-find", ID, *window, "--event-source", "file://x", why="file://")
        self.refused(gw, "trail-find", ID, *window, role="admin", why="may run check and help")

    def test_bad_trail_stops_every_call(self):
        for a, b in ((self.ORG, "AWSLogs"), (self.ORG, "other/"), (self.ORG, "'AWSLogs/*/'"), (self.ORG, "../AWSLogs/"),
                     (self.ORG, "AWSLogs/x/"), ("example-trail", "Not_A_Bucket"), ("account: dev", "account: A"),
                     ("      bucket: example-trail\n", ""), ("account: dev", "account: dev\n      region: us-east-1")):
            with self.subTest(b=b):
                self.assertIn(a, self.TRAIL)
                self.stopped(self.TRAIL.replace(a, b), "plugins.aws.trail")
        self.stopped(self.TRAIL.replace("account: dev", "account: stage"), "plugins.aws.trail names stage")

    def test_help_lists_state_and_trail_find_once_set(self):
        gw = self.gateway(extra=self.STATE + self.TRAIL)
        rc, out, err, _ = gw.run("help", "--json")
        self.assertEqual(rc, 0, err)
        (t,) = [t for t in json.loads(out)["targets"] if t["name"] == "aws"]
        self.assertEqual([v["name"] for v in t["verbs"]], ["read", "whoami", "accounts", "state", "trail-find"])
        self.assertTrue(all(v["effect"] == "read" for v in t["verbs"]))
        for text in ("example-tfstate", "example-trail", self.ORG, "arn:aws"):   # no bucket, ARN or organization id
            self.assertNotIn(text, out)

    # --- the key pair: role aws-renew ---------------------------------------------------------------------------

    def ssh_stub(self, gw, role="aws-renew"):
        """A stand-in ssh for labgate-aws-ca.sh: runs the gateway's labgate-api as a login with role would."""
        path = os.path.join(self.bin, f"ssh-{role}")
        env = {"PATH": "/usr/bin:/bin", "HOME": gw.home, "HL_RESTRICTED": "1", "HL_ROLE": role,
               "HL_AUDIT_FILE": gw.audit_file, "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22", "LANG": "C.UTF-8"}
        with open(path, "w") as f:
            f.write(f"#!{sys.executable}\nimport os, sys\nargs = [a for a in sys.argv[1:] if a not in "
                    f"('-o', 'BatchMode=yes')][1:]\nos.execve({sys.executable!r}, [{sys.executable!r}, '-I', "
                    f"{os.path.join(gw.dir, 'labgate-api')!r}] + args, {env!r})\n")
        os.chmod(path, 0o755)
        return path

    def ca(self, ssh, *words):
        e = dict(os.environ, LABGATE_AWS_SSH=ssh)
        return subprocess.run(["bash", CA_SCRIPT, *words], capture_output=True, text=True, env=e, timeout=60,
                              check=False)

    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_renewal_end_to_end(self):
        gw = self.gateway()
        ca = os.path.join(self.tmp, "ca")
        ssh = self.ssh_stub(gw)
        p = self.ca(ssh, "init", ca)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(ca, "ca.key")).st_mode), 0o600)
        self.assertNotEqual(self.ca(ssh, "init", ca).returncode, 0)   # never replaced
        pki = os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki")
        pairs = []
        for _ in range(3):
            p = self.ca(ssh, "renew", ca, "gw")
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            self.assertEqual(p.stdout, "")   # quiet when it works: cron mails only a failure
            cur = os.readlink(os.path.join(pki, "current"))
            self.assertRegex(cur, r"pair-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
            pairs.append(cur)
            key = os.path.join(pki, cur, "key.pem")
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        self.assertEqual(len(set(pairs)), 3)   # a fresh pair each time
        self.assertEqual(sorted(n for n in os.listdir(pki) if n.startswith("pair-")), sorted(pairs[1:]))
        keys = [read(os.path.join(pki, n, "key.pem")) for n in pairs[1:]]
        self.assertNotEqual(keys[0], keys[1])
        cert = os.path.join(pki, pairs[-1], "cert.pem")
        subj = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"],
                              capture_output=True, text=True, check=True).stdout
        self.assertEqual(subj.split(), ["subject=CN=labgate-aws", "issuer=CN=labgate-aws-ca"])
        # the CLI's config names the new pair
        rc, _, err, _ = gw.run("aws", "whoami")
        self.assertEqual(rc, 0, err)
        self.assertIn(f"--certificate {os.path.join(pki, pairs[-1])}/cert.pem", self.runs()[0]["config"])
        for path in (os.path.join(ca, "ca.crt"), cert):
            self.assertEqual(self.kind(path), ("secp384r1", "ecdsa-with-SHA384"), path)

    def kind(self, cert):
        """(the curve of the certificate's key, the algorithm it's signed with)."""
        out = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-text"], capture_output=True, text=True,
                             check=True).stdout
        return (re.search(r"ASN1 OID: (\S+)", out).group(1), re.search(r"Signature Algorithm: (\S+)", out).group(1))

    def old_ca(self):
        """A CA as labgate 0.15.2 and older made it: P-256, SHA-256."""
        ca = os.path.join(self.tmp, "old-ca")
        os.mkdir(ca)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", os.path.join(ca, "ca.key"), "-sha256", "-days", "30", "-subj", "/CN=labgate-aws-ca",
                        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", os.path.join(ca, "ca.crt")],
                       capture_output=True, check=True)
        return ca

    def fixed_ssh(self, ssh, name, script):
        """A stand-in ssh running the shell script instead of, or in front of, ssh ($ssh)."""
        path = os.path.join(self.bin, name)
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\nssh={ssh}\n{script}\n")
        os.chmod(path, 0o755)
        return path

    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_an_older_ca_renews_as_before_then_a_new_one_takes_over(self):
        gw = self.gateway()
        ssh, old = self.ssh_stub(gw), self.old_ca()
        log = os.path.join(self.tmp, "asked")
        logged = self.fixed_ssh(ssh, "ssh-logged", f'echo "$*" >> {log}; exec "$ssh" "$@"')
        current = os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki", "current", "cert.pem")
        p = self.ca(logged, "renew", old, "gw")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.kind(current), ("prime256v1", "ecdsa-with-SHA256"))
        # The words an older gateway knows, and no others
        self.assertEqual(read(log).splitlines(), ["-o BatchMode=yes gw csr", "-o BatchMode=yes gw install"])
        new = os.path.join(self.tmp, "ca")
        self.assertEqual(self.ca(ssh, "init", new).returncode, 0)
        for ca, want in ((new, ("secp384r1", "ecdsa-with-SHA384")), (old, ("prime256v1", "ecdsa-with-SHA256"))):
            p = self.ca(ssh, "renew", ca, "gw")   # and back again, if AWS refuses the new one
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(self.kind(current), want)

    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_a_new_ca_with_a_gateway_that_makes_no_p384_key(self):
        gw = self.gateway()
        ssh, new = self.ssh_stub(gw), os.path.join(self.tmp, "ca")
        self.assertEqual(self.ca(ssh, "init", new).returncode, 0)
        for name, script, why in (("ssh-old", "exit 3", "upgrade the gateway"),
                                  ("ssh-other-key", 'exec "$ssh" -o BatchMode=yes gw csr', "isn't ECDSA on secp384r1")):
            with self.subTest(name=name):
                p = self.ca(self.fixed_ssh(ssh, name, script), "renew", new, "gw")
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertIn(why, p.stderr)
        self.assertFalse(os.path.lexists(os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki", "current")))

    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_install_refuses_another_keys_certificate(self):
        gw = self.gateway()
        ca = os.path.join(self.tmp, "ca")
        ssh = self.ssh_stub(gw)
        self.assertEqual(self.ca(ssh, "init", ca).returncode, 0)
        p = subprocess.run([ssh, "gw", "csr"], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("BEGIN CERTIFICATE REQUEST", p.stdout)
        # the CA's own certificate: not for the pending key
        with open(os.path.join(ca, "ca.crt")) as crt:
            p = subprocess.run([ssh, "gw", "install"], stdin=crt, capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn("isn't for the pending key", p.stderr)
        self.assertFalse(os.path.lexists(os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki", "current")))

    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_install_reads_only_the_field_for_client_use(self):
        """The words for client use anywhere else in the certificate, here a comment, don't make it one."""
        gw = self.gateway()
        ca = os.path.join(self.tmp, "ca")
        ssh = self.ssh_stub(gw)
        self.assertEqual(self.ca(ssh, "init", ca).returncode, 0)
        p = subprocess.run([ssh, "gw", "csr"], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        csr, ext, cert = (os.path.join(self.tmp, n) for n in ("csr", "ext", "cert.pem"))
        with open(csr, "w") as f:
            f.write(p.stdout)
        current = os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki", "current")
        words = "nsComment = TLS Web Client Authentication\n"
        for lines, code in ((words, 3), (words + "extendedKeyUsage = serverAuth\n", 3),
                            ("extendedKeyUsage = critical, serverAuth, clientAuth\n", 0)):
            with open(ext, "w") as f:
                f.write(lines)
            subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", os.path.join(ca, "ca.crt"), "-CAkey",
                            os.path.join(ca, "ca.key"), "-set_serial", "2", "-days", "1", "-extfile", ext, "-out",
                            cert], capture_output=True, check=True)
            with open(cert) as crt:
                p = subprocess.run([ssh, "gw", "install"], stdin=crt, capture_output=True, text=True, check=False)
            self.assertEqual(p.returncode, code, (lines, p.stderr))
            if code:
                self.assertIn("isn't for client use", p.stderr)
            self.assertEqual(os.path.lexists(current), code == 0, lines)

    def test_renew_role_runs_nothing_else(self):
        gw = self.gateway()
        self.pair(gw)
        ssh = self.ssh_stub(gw)
        for words in (["aws", "accounts"], ["check"], ["help"], ["csr", "x"], ["csr", "p384", "x"]):
            p = subprocess.run([ssh, "gw", *words], capture_output=True, text=True, check=False)
            self.assertEqual(p.returncode, 3, (words, p.stderr))
            self.assertIn("aws-renew key may only run", p.stderr)
        self.assertEqual(self.runs(), [])

    def test_agent_may_not_renew(self):
        gw = self.gateway()
        rc, _, err, audit = gw.run("aws-cert", "csr")
        self.assertEqual(rc, 3, err)
        self.assertIn("reason=aws-renew-role", audit)
        self.assertFalse(os.path.exists(os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki")))


    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_actions_timer_warns_of_an_expiring_certificate(self):
        gw = self.gateway()
        ca = os.path.join(self.tmp, "ca")
        ssh = self.ssh_stub(gw)
        self.assertEqual(self.ca(ssh, "init", ca).returncode, 0)
        p = self.ca(ssh, "renew", ca, "gw")
        self.assertEqual(p.returncode, 0, p.stderr)
        # a client may not run it
        self.refused(gw, "cert-check", code=2, why="actions timer's")
        state = os.path.join(gw.home, ".local", "state", "labgate", "actions-last.json")
        timer = {"SSH_CONNECTION": ""}   # the timer's run: not through sshd
        rc, out, err, _ = gw.run("--actions", env=timer)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out), {"aws cert-check": {"certificate": "ok"}})
        os.unlink(state)   # due again at once
        later = dict(timer, HL_TEST_NOW=str(time.time() + 20 * 3600))   # about 4 hours left
        rc, out, err, _ = gw.run("--actions", env=later)
        self.assertEqual(rc, 0, err)
        got = json.loads(out)["aws cert-check"]
        self.assertRegex(got["certificate"], r"the certificate has [0-9]+ minutes left")
        self.assertEqual(got["posted"], "unnotified")   # notify: none: it went to the journal
        self.assertEqual(self.runs(), [])

    @unittest.skipUnless(have_openssl3(), "needs OpenSSL 3")
    def test_install_refuses_a_certificate_not_valid_yet(self):
        gw = self.gateway()
        ca = os.path.join(self.tmp, "ca")
        ssh = self.ssh_stub(gw)
        self.assertEqual(self.ca(ssh, "init", ca).returncode, 0)
        p = subprocess.run([ssh, "gw", "csr"], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        csr, ext, cert = (os.path.join(self.tmp, n) for n in ("csr", "ext", "cert.pem"))
        with open(csr, "w") as f:
            f.write(p.stdout)
        with open(ext, "w") as f:
            f.write("extendedKeyUsage = clientAuth\n")
        # openssl ca sets the dates in every OpenSSL 3 (x509 -not_before needs 3.4, and Debian 12 has 3.0)
        conf, serial, index = (os.path.join(self.tmp, n) for n in ("ca.cnf", "serial", "index"))
        with open(conf, "w") as f:
            f.write(f"[ca]\ndefault_ca = c\n[c]\ndatabase = {index}\nserial = {serial}\nnew_certs_dir = {self.tmp}\n"
                    "default_md = sha256\npolicy = p\n[p]\ncommonName = supplied\n")
        with open(serial, "w") as f:
            f.write("02\n")
        open(index, "w").close()
        start, end = (time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + h * 3600)) for h in (1, 25))
        p = subprocess.run(["openssl", "ca", "-batch", "-notext", "-config", conf, "-in", csr, "-cert",
                            os.path.join(ca, "ca.crt"), "-keyfile", os.path.join(ca, "ca.key"), "-startdate", start,
                            "-enddate", end, "-extfile", ext, "-out", cert], capture_output=True, text=True,
                           check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(cert) as crt:
            p = subprocess.run([ssh, "gw", "install"], stdin=crt, capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn("isn't valid yet", p.stderr)
        self.assertFalse(os.path.lexists(os.path.join(gw.home, ".local", "state", "labgate", "aws", "pki", "current")))


class Installer(unittest.TestCase):
    """install-aws.sh refuses a download whose SHA-256 isn't the pinned one, before anything is installed."""

    @unittest.skipUnless(os.geteuid() == 0 and os.uname().machine == "x86_64", "as root on x86-64 (CI)")
    def test_wrong_hash_installs_nothing(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        lg, b = os.path.join(tmp, "labgate"), os.path.join(tmp, "bin")
        os.makedirs(os.path.join(lg, "lib", "plugins"))
        os.mkdir(b)
        open(os.path.join(lg, "labgate-api"), "w").close()
        os.chmod(os.path.join(lg, "labgate-api"), 0o755)
        for tool, body in (("curl", 'while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done; echo fake > "$out"'),
                           ("unzip", "exit 0")):
            with open(os.path.join(b, tool), "w") as f:
                f.write(f"#!/bin/sh\n{body}\n")
            os.chmod(os.path.join(b, tool), 0o755)
        env = dict(os.environ, PATH=f"{b}:{os.environ.get('PATH', '/usr/bin:/bin')}", LABGATE_DIR=lg,
                   BIN_DIR=os.path.join(tmp, "out"), CLI_DIR=os.path.join(tmp, "cli"))
        p = subprocess.run(["bash", os.path.join(ROOT, "packaging", "aws", "install-aws.sh")], env=env,
                           capture_output=True, text=True, timeout=60, check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("SHA-256 isn't the pinned one", p.stderr)
        self.assertEqual(os.listdir(os.path.join(lg, "lib", "plugins")), [])
        self.assertFalse(os.path.exists(os.path.join(lg, "targets")))

    @unittest.skipUnless(os.geteuid() == 0 and os.uname().machine in ("x86_64", "aarch64"), "as root (CI)")
    def test_refuses_a_gateway_with_device_targets(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        lg = os.path.join(tmp, "labgate")
        os.makedirs(os.path.join(lg, "lib", "plugins"))
        os.symlink(os.path.join(ROOT, "lib", "labgate"), os.path.join(lg, "lib", "labgate"))
        open(os.path.join(lg, "labgate-api"), "w").close()
        os.chmod(os.path.join(lg, "labgate-api"), 0o755)
        with open(os.path.join(lg, "labgate.yaml"), "w") as f:
            f.write("notify: none\ntargets:\n  unifi-network:\n    url: https://unifi.example.com\n")
        env = dict(os.environ, LABGATE_DIR=lg, BIN_DIR=os.path.join(tmp, "out"), CLI_DIR=os.path.join(tmp, "cli"))
        p = subprocess.run(["bash", os.path.join(ROOT, "packaging", "aws", "install-aws.sh")], env=env,
                           capture_output=True, text=True, timeout=60, check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("has device targets (unifi-network)", p.stderr)
        self.assertEqual(os.listdir(os.path.join(lg, "lib", "plugins")), [])
        self.assertFalse(os.path.exists(os.path.join(lg, "targets")))
        self.assertFalse(os.path.exists(os.path.join(tmp, "out")))

    @unittest.skipUnless(os.geteuid() == 0 and os.uname().machine in ("x86_64", "aarch64"), "as root (CI)")
    def test_a_bad_labgate_yaml_is_one_line_not_a_traceback(self):
        for name, content, want in (("not yaml", b"targets: [\n", "not valid YAML ("),
                                    ("not utf-8", b"notify: none\n# \xff\n", "can't be read (UnicodeDecodeError)")):
            with self.subTest(name=name):
                tmp = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, tmp, True)
                lg = os.path.join(tmp, "labgate")
                os.makedirs(os.path.join(lg, "lib", "plugins"))
                os.symlink(os.path.join(ROOT, "lib", "labgate"), os.path.join(lg, "lib", "labgate"))
                open(os.path.join(lg, "labgate-api"), "w").close()
                os.chmod(os.path.join(lg, "labgate-api"), 0o755)
                with open(os.path.join(lg, "labgate.yaml"), "wb") as f:
                    f.write(content)
                env = dict(os.environ, LABGATE_DIR=lg, BIN_DIR=os.path.join(tmp, "out"),
                           CLI_DIR=os.path.join(tmp, "cli"))
                p = subprocess.run(["bash", os.path.join(ROOT, "packaging", "aws", "install-aws.sh")], env=env,
                                   capture_output=True, text=True, timeout=60, check=False)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn(want, p.stderr)
                self.assertIn("can't be read (above): nothing installed", p.stderr)
                self.assertNotIn("Traceback", p.stderr)
                self.assertEqual(os.listdir(os.path.join(lg, "lib", "plugins")), [])
                self.assertFalse(os.path.exists(os.path.join(tmp, "out")))


class Pins(unittest.TestCase):
    def test_versions_and_hashes_are_pinned(self):
        text = read(os.path.join(ROOT, "packaging", "aws", "install-aws.sh"))
        for name in ("AWS_CLI_SHA256", "HELPER_SHA256"):
            for arch in ("X86_64", "AARCH64"):
                self.assertRegex(text, rf"(?m)^{name}_{arch}=[0-9a-f]{{64}}$")
        for name in ("AWS_CLI_VERSION", "HELPER_VERSION"):
            self.assertRegex(text, rf"(?m)^{name}=[0-9]+\.[0-9]+\.[0-9]+$")
        self.assertNotRegex(text, r"curl[^\n]*\|\s*(ba)?sh")

    def test_every_setting_is_in_the_docs(self):
        keys = re.findall(r'api\.config_key\("([a-z_]+)"', read(PLUGIN))
        self.assertIn("session_name", keys)
        text = read(os.path.join(ROOT, "docs", "aws.md"))
        for k in keys:   # in a table, or in an example's labgate.yaml
            self.assertRegex(text, rf"(?m)^\| `{k}` \||^ +{k}:", k)

    def test_the_opened_reads_are_the_docs(self):
        """docs/aws.md names every scoped operation, and its role policy has every one's IAM action."""
        src, text = read(PLUGIN), read(os.path.join(ROOT, "docs", "aws.md"))
        scoped = re.search(r"SCOPED = \{(.*?)\n\}", src, re.DOTALL).group(1)
        ops = re.findall(r'"([a-z]+(?:-[a-z]+)+)": ', scoped)
        self.assertEqual(len(ops), 7)
        for op in ops:
            self.assertIn(f"`{op}`", text, op)
            self.assertRegex(text, rf'"(codebuild|logs):{"".join(w.capitalize() for w in op.split("-"))}"', op)

    def test_deny_list_is_the_docs(self):
        """docs/aws.md's sample policy denies the plugin's DENY_IAM, action for action."""
        doc = os.path.join(ROOT, "docs", "aws.md")
        if not os.path.exists(doc):
            self.skipTest("docs/aws.md not there")
        src = read(PLUGIN)
        deny = re.search(r"DENY_IAM = \((.*?)\n\)", src, re.DOTALL).group(1)
        actions = re.findall(r'"([a-z0-9-]+:[A-Za-z*]+)"', deny)
        text = read(doc)
        for a in actions:
            self.assertIn(f'"{a}"', text, a)

    def test_starter_file_misses_the_deny_list(self):
        """The starter allowlist (packaging/aws/aws-reads.json), checked here on its own, apart from the plugin's
        check: no service-wide *, a trailing * at most, and no action matching DENY_IAM, globs either way."""
        deny = re.findall(r'"([a-z0-9-]+:[A-Za-z*]+)"', re.search(r"DENY_IAM = \((.*?)\n\)", read(PLUGIN),
                                                                 re.DOTALL).group(1))
        self.assertIn("ssm:GetParameter*", deny)
        doc = json.loads(read(STARTER))
        self.assertEqual(set(doc), {"Statement"})
        for st in doc["Statement"]:
            self.assertEqual(set(st), {"Sid", "Why", "Action"}, st)
            for a in st["Action"]:
                svc, name = a.split(":", 1)
                self.assertNotIn("*", svc, a)
                self.assertRegex(name, r"^[A-Za-z][A-Za-z0-9]*\*?$", a)
                for d in deny:
                    dsvc, dname = d.lower().split(":", 1)
                    if dsvc != svc.lower():
                        continue
                    dname, low = ("*" if dname == "get" else dname), name.lower()
                    # two globs ending in * share an action when one's prefix starts the other's
                    clash = (fnmatch.fnmatchcase(low, dname) or fnmatch.fnmatchcase(dname, low)
                             or (low.endswith("*") and dname.endswith("*")
                                 and (low[:-1].startswith(dname[:-1]) or dname[:-1].startswith(low[:-1]))))
                    self.assertFalse(clash, f"{a} matches {d}")

    def test_docs_render_the_role_policy_from_the_file(self):
        text = read(os.path.join(ROOT, "docs", "aws.md"))
        self.assertIn('jsondecode(file("${path.module}/aws-reads.json"))', text)
        self.assertIn("not_actions", text)
        # the deny-listed actions the file may list are never in its Allow on everything
        opened = re.search(r"\nOPENED_IAM = \((.*?)\)\n", read(PLUGIN), re.DOTALL).group(1)
        named = re.search(r"\n  named += \[(.*?)\]", text, re.DOTALL).group(1)
        quoted = re.compile(r'"([a-z0-9]+:[A-Za-z]+)"')
        self.assertEqual(quoted.findall(named), quoted.findall(opened))
        self.assertIn("setsubtract(statement.value.Action, local.named)", text)
        self.assertIn("reads_file: /etc/labgate/aws-reads.json", text)


if __name__ == "__main__":
    unittest.main()
