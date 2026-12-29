"""The gh plugin (packaging/gh/gh.py), with no GitHub: a stand-in GitHub API (tests/stubhttp.py's HTTPS stub) behind
a gateway with the plugin in lib/plugins/ and the site-data scanner beside the core. Every refused write must leave
the stand-in without that write (a refusal before the token is read sends nothing at all). Needs python3-yaml and
openssl, as the other suites."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tests"), os.path.join(ROOT, "lib")]
sys.dont_write_bytecode = True

import stubhttp

from labgate import plugins

PLUGIN = os.path.join(ROOT, "packaging", "gh", "gh.py")
SCANNER = os.path.join(ROOT, "tools", "scan_site_data.py")
BOT = "example-bot"
R = "/repos/example-org/app"     # private
P = "/repos/example-org/site"    # public, base master


class GhPlugin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub = stubhttp.Stub().start()

    @classmethod
    def tearDownClass(cls):
        cls.stub.stop()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.stub.routes.clear()
        self.stub.requests.clear()
        self.stub.answer("GET", R, body={"private": True})   # GitHub's word that the unmarked repository is private
        self.denylist = os.path.join(self.tmp, "denylist")
        with open(self.denylist, "w") as f:
            f.write("# site names\n\\bsecret-host\\b\nexample\\.net\n")

    def gateway(self, extra="", targets="", denylist=True, scanner=True, gh=None):
        d = os.path.join(self.tmp, f"gw{len([n for n in os.listdir(self.tmp) if n.startswith('gw')])}")
        os.mkdir(d)
        gh = gh if gh is not None else (
            f"    bot: {BOT}\n    api_url: {self.stub.url}\n"
            "    repos:\n      example-org/app:\n      example-org/site: {public: true, base: master}\n"
            "    protected_labels: [next, accepted-risk]\n"
            + (f"    denylist: {self.denylist}\n" if denylist else "") + extra)
        gw = stubhttp.Gateway(d, f"notify: none\n{targets}plugins:\n  gh:\n{gh}",
                              {"HL_TARGETS": "gh", "GITHUB_TOKEN": "test-token"})
        dst = os.path.join(gw.dir, "lib", "plugins", "gh.py")
        shutil.copy(PLUGIN, dst)
        os.chmod(dst, 0o644)
        if scanner:
            shutil.copy(SCANNER, os.path.join(gw.dir, "lib", "scan_site_data.py"))
        return gw

    def run_gh(self, gw, *words, body=None, role="agent"):
        args = ["gh", *words] + ([json.dumps(body)] if body is not None else [])
        return gw.run(*args, role=role, stub=self.stub)

    def sent(self, method=None):
        return [(r["method"], r["path"]) for r in self.stub.requests if method in (None, r["method"])]

    def goes(self, gw, *words, body=None):
        rc, out, err, audit = self.run_gh(gw, *words, body=body)
        self.assertEqual(rc, 0, (words, out, err))
        return out, audit

    def refused(self, gw, *words, body=None, why=None, role="agent", nothing=True):
        """Refused, exit 3; nothing sent at all (nothing=True: refused before the token is read), else no write."""
        before = len(self.stub.requests)
        rc, out, err, audit = self.run_gh(gw, *words, body=body, role=role)
        self.assertEqual(rc, 3, (words, out, err))
        if why:
            self.assertIn(why, err, words)
        new = [(r["method"], r["path"]) for r in self.stub.requests[before:]]
        self.assertEqual(new if nothing else [s for s in new if s[0] != "GET"], [], words)
        return err, audit

    def test_every_setting_is_in_the_docs(self):
        with open(PLUGIN, encoding="utf-8") as f:
            keys = re.findall(r'api\.config_key\("([a-z_]+)"', f.read())
        self.assertIn("api_url", keys)
        with open(os.path.join(ROOT, "docs", "github.md"), encoding="utf-8") as f:
            text = f.read()
        for k in keys:   # in an example's labgate.yaml
            self.assertRegex(text, rf"(?m)^ +{k}:", k)

    def test_its_token_is_named_as_its_own(self):
        """On its SECRET_KEYS line, as docs/extending.md asks of every plugin, not only in the core's built-in list."""
        with open(PLUGIN, encoding="utf-8") as f:
            self.assertEqual(plugins.declared_secrets(f.read()), ({"GITHUB_TOKEN"}, None))

    # --- reads and writes that go ------------------------------------------------------------------------------

    def test_reads_go_with_the_token(self):
        gw = self.gateway()
        self.stub.answer("GET", "/user", body={"login": BOT})
        self.stub.answer("GET", f"{R}/pulls", body=[])
        out, _ = self.goes(gw, "GET", "/user")
        self.assertEqual(json.loads(out)["login"], BOT)
        self.goes(gw, "GET", f"{R}/pulls?state=open")
        self.assertEqual(self.stub.requests[0]["headers"]["authorization"], "Bearer test-token")

    def test_reads_elsewhere_refused(self):
        gw = self.gateway()
        for path in ("/repos/example-org/other", "/repos/someone/app/issues", "/orgs/example-org", "/user/keys",
                     "/search/issues?q=x", f"{R}/../other", f"{R}/issues%2F1",
                     f"{R}/issues;x", f"{R}/issues#x", f"{R}/./issues", f"{R}//issues"):
            self.refused(gw, "GET", path)

    def test_a_redirect_goes_on_without_the_token(self):
        gw = self.gateway()
        with stubhttp.Stub() as store:
            ca = os.path.join(self.tmp, "both.pem")
            with open(ca, "w") as f:
                for s in (self.stub, store):
                    with open(s.ca_file) as g:
                        f.write(g.read())
            env = {"SSL_CERT_FILE": ca}
            store.answer("GET", "/log", body={"log": "x"})
            store.answer("GET", "/home", status=302, headers={"Location": f"{self.stub.url}{R}/pulls"})
            for name, url in (("log", f"{store.url}/log?sig=s3cret"), ("home", f"{store.url}/home?sig=s3cret"),
                              ("near", f"{self.stub.url}{R}/pulls?sig=s3cret"),
                              ("plain", "http://127.0.0.1:9/log?sig=s3cret")):
                self.stub.answer("GET", f"{R}/{name}", status=302, headers={"Location": url})
            rc, out, err, _ = gw.run("gh", "GET", f"{R}/log", env=env, stub=self.stub)
            self.assertEqual((rc, out and json.loads(out)), (0, {"log": "x"}), err)
            (r,) = store.requests
            self.assertNotIn("authorization", r["headers"])
            self.assertFalse(any("test-token" in v for v in r["headers"].values()), r["headers"])
            # back to where the token belongs, to the same host, or to plain http: an error, nothing more sent there
            for name in ("home", "near", "plain"):
                self.stub.requests.clear()
                rc, out, err, audit = gw.run("gh", "GET", f"{R}/{name}", env=env, stub=self.stub)
                self.assertEqual((rc, out, len(self.stub.requests)), (1, "", 1), (name, err))
                self.assertIn("Redirected", err)
                self.assertIn("api_url: for the gh plugin", err)
                self.assertIn("a renamed or moved repository", err)
                self.assertNotIn("s3cret", err + audit)

    def test_writes_that_go_are_announced(self):
        gw = self.gateway()
        self.stub.answer("POST", f"{R}/issues", 201, {"number": 7})
        self.stub.answer("POST", f"{R}/issues/7/comments", 201, {"id": 1})
        self.stub.answer("POST", f"{R}/issues/7/labels", 200, [])
        self.stub.answer("DELETE", f"{R}/issues/7/labels/needs%20info", 200, [])
        self.stub.answer("POST", f"{R}/pulls", 201, {"number": 8})
        _, audit = self.goes(gw, "POST", f"{R}/issues", body={"title": "t", "body": "b", "labels": ["bug"]})
        self.assertIn("status=start", audit)   # posted before it's sent (with Slack set up)
        self.goes(gw, "POST", f"{R}/issues/7/comments", body={"body": "hello"})
        self.goes(gw, "POST", f"{R}/issues/7/labels", body={"labels": ["bug"]})
        self.goes(gw, "DELETE", f"{R}/issues/7/labels/needs%20info")
        self.goes(gw, "POST", f"{R}/pulls", body={"title": "t", "body": "b", "head": "fix/x", "base": "main"})
        self.assertEqual(len(self.sent("POST")) + len(self.sent("DELETE")), 5)

    # --- refused before anything is sent ------------------------------------------------------------------------

    def test_refused_always(self):
        gw = self.gateway()
        for words, body in (
                (("PUT", f"{R}/pulls/1/merge"), {}),                                  # merge
                (("POST", f"{R}/pulls/1/reviews"), {"event": "APPROVE"}),             # approve
                (("POST", f"{R}/merges"), {"base": "main", "head": "x"}),
                (("PATCH", f"{R}/issues/1"), {"state": "open"}),                      # reopen
                (("PATCH", f"{R}/pulls/1"), {"state": "open"}),
                (("POST", f"{R}/releases"), {"tag_name": "v1"}),
                (("PUT", f"{R}/contents/.github/workflows/ci.yml"), {"message": "m", "content": "eA=="}),
                (("PATCH", R), {"private": False}),                                   # settings
                (("DELETE", R), None),
                (("PUT", f"{R}/collaborators/someone"), {}),
                (("POST", f"{R}/keys"), {"key": "k"}),
                (("PUT", f"{R}/actions/secrets/X"), {}),
                (("POST", "/graphql"), {"query": "{viewer{login}}"}),
                (("DELETE", f"{R}/labels/bug"), None),
                (("POST", "/repos/example-org/other/issues"), {"title": "t"}),       # not listed
                (("POST", f"{R}/issues?x=1"), {"title": "t"}),
                (("POST", f"{R}/issues"), {"title": "t", "assignees": ["x"]}),       # a field not allowed
                (("POST", f"{R}/issues/1/comments"), {"body": 5}),
                (("POST", f"{R}/actions/runs/5/rerun"), {}),                          # rerun not on
                (("POST", f"{R}/actions/workflows/ci.yml/dispatches"), {"ref": "x"}),  # dispatch not on
                (("PATCH", "/user/repository_invitations/3"), None),                  # invitations not on
                (("PATCH", f"{R}/pulls/1"), {"state": "closed", "title": "x"}),
                (("PATCH", f"{R}/issues/1"), {"state": "closed", "state_reason": "reopened"})):
            self.refused(gw, *words, body=body)

    def test_protected_labels(self):
        gw = self.gateway()
        self.refused(gw, "POST", f"{R}/issues/1/labels", body={"labels": ["bug", " NEXT "]}, why="protected")
        self.refused(gw, "POST", f"{R}/issues", body={"title": "t", "labels": ["Accepted-Risk"]}, why="protected")
        self.refused(gw, "DELETE", f"{R}/issues/1/labels/next", why="protected")
        self.refused(gw, "DELETE", f"{R}/issues/1/labels/N%C3%A9xt", why="protected")   # an accented look-alike
        self.refused(gw, "DELETE", f"{R}/issues/1/labels/next.json", why="protected")
        self.refused(gw, "DELETE", f"{R}/issues/1/labels/a%2Fb")

    def test_new_pr_rules(self):
        gw = self.gateway()
        for body in ({"title": "t", "head": "x", "base": "dev"}, {"title": "t", "head": "main", "base": "main"},
                     {"title": "t", "head": "other:x", "base": "main"}, {"head": "x", "base": "main"},
                     {"title": "t", "head": "x", "base": "main", "draft": True},
                     {"title": "t", "head": "../x", "base": "main"}):
            self.refused(gw, "POST", f"{R}/pulls", body=body)
        self.refused(gw, "POST", f"{P}/pulls", body={"title": "t", "head": "x", "base": "main"},
                     why="may only be master")

    def test_admin_and_other_roles_make_no_calls(self):
        gw = self.gateway()
        _, audit = self.refused(gw, "GET", "/user", role="admin", why="role admin")
        self.assertIn("not-allowed", audit)
        self.refused(gw, "POST", f"{R}/issues", body={"title": "t"}, role="admin")

    def test_not_with_device_targets(self):
        gw = self.gateway(targets="targets:\n  unifi-network:\n    url: https://unifi.example.com\n")
        _, audit = self.refused(gw, "GET", "/user", why="its own instance")
        self.assertIn("gh-mixed", audit)
        _, out, _, _ = gw.run("check", role="admin", stub=self.stub)
        self.assertIn("WARNING: this gateway also has unifi-network", out)

    def test_not_with_another_plugins_role(self):
        gw = self.gateway()
        for f in os.listdir(stubhttp.PLUGINS):   # the tests' demonstration plugin: roles vm, probe and scoped
            if f.endswith(".py"):
                dst = os.path.join(gw.dir, "lib", "plugins", f)
                shutil.copy(os.path.join(stubhttp.PLUGINS, f), dst)
                os.chmod(dst, 0o644)
        _, audit = self.refused(gw, "GET", "/user", why="role ")
        self.assertIn("gh-mixed", audit)

    def test_not_configured(self):
        gw = self.gateway(gh=f"    api_url: {self.stub.url}\n")
        self.refused(gw, "GET", "/user", why="needs bot and repos")

    def test_bad_settings_stop_the_call(self):
        for extra, why in (("    rerun: [not a repo]\n", "plugins.gh.rerun"),
                           ("    dispatch: {example-org/app: [x.sh]}\n", "workflow file name"),
                           ("    accept_invitations: maybe\n", "true or false"),
                           ("    nope: 1\n", "unknown key")):
            gw = self.gateway(extra=extra)
            rc, _, err, _ = self.run_gh(gw, "GET", "/user")
            self.assertNotEqual(rc, 0, extra)
            self.assertIn(why, err, extra)

    def test_api_url_port_in_range(self):
        for port, ok in ((0, False), (1, True), (65535, True), (65536, False), (99999, False)):
            with self.subTest(port=port):
                gw = self.gateway(gh=f"    api_url: https://github.example.com:{port}/api/v3\n")
                rc, _, err, _ = self.run_gh(gw, "GET", "/user")   # no bot or repos: nothing is ever sent
                self.assertNotEqual(rc, 0)
                self.assertIn("needs bot and repos" if ok else "plugins.gh.api_url: the port must be 1 to 65535", err)

    # --- the second check: whose text, read from GitHub first ---------------------------------------------------

    def test_edits_only_the_bots_own_text(self):
        gw = self.gateway()
        self.stub.answer("GET", f"{R}/issues/comments/5", body={"user": {"login": "someone"}})
        self.stub.answer("GET", f"{R}/issues/comments/6", body={"user": {"login": BOT}})
        self.stub.answer("PATCH", f"{R}/issues/comments/6", body={"id": 6})
        self.stub.answer("GET", f"{R}/pulls/2", body={"user": {"login": "someone"}, "state": "open", "merged": False})
        self.refused(gw, "PATCH", f"{R}/issues/comments/5", body={"body": "x"}, why="written by someone",
                     nothing=False)
        self.refused(gw, "PATCH", f"{R}/pulls/2", body={"title": "x"}, why="written by someone", nothing=False)
        self.goes(gw, "PATCH", f"{R}/issues/comments/6", body={"body": "x"})
        self.assertEqual(self.sent("PATCH"), [("PATCH", f"{R}/issues/comments/6")])

    def test_closing_issues(self):
        gw = self.gateway()
        self.stub.answer("GET", f"{R}/issues/3", body={"user": {"login": "someone"}, "labels": [{"name": "bug"}]})
        self.stub.answer("PATCH", f"{R}/issues/3", body={"number": 3})
        self.stub.answer("GET", f"{R}/issues/4", body={"user": {"login": BOT}, "labels": [{"name": "Next"}]})
        self.stub.answer("GET", f"{R}/issues/5", body={"user": {"login": BOT}, "labels": [], "pull_request": {}})
        self.goes(gw, "PATCH", f"{R}/issues/3", body={"state": "closed", "state_reason": "not_planned"})
        self.refused(gw, "PATCH", f"{R}/issues/3", body={"state": "closed", "title": "x"}, why="written by someone",
                     nothing=False)
        self.refused(gw, "PATCH", f"{R}/issues/4", body={"state": "closed"}, why="closing it is a person's",
                     nothing=False)
        self.refused(gw, "PATCH", f"{R}/issues/5", body={"state": "closed"}, why="it's a pull request",
                     nothing=False)

    def test_closing_the_bots_own_pull_request(self):
        gw = self.gateway()
        own = {"user": {"login": BOT}, "state": "open", "merged": False, "labels": [{"name": "bug"}]}
        self.stub.answer("GET", f"{R}/pulls/9", body=own)
        self.stub.answer("GET", f"{R}/pulls/9/reviews", body=[{"user": {"login": "owner"}, "state": "COMMENTED"}])
        self.stub.answer("PATCH", f"{R}/pulls/9", body={"number": 9})
        self.stub.answer("GET", f"{R}/pulls/10", body=own)
        self.stub.answer("GET", f"{R}/pulls/10/reviews", body=[{"user": {"login": "owner"}, "state": "APPROVED"},
                                                               {"user": {"login": "owner"}, "state": "COMMENTED"}])
        self.stub.answer("GET", f"{R}/pulls/11", body=dict(own, merged=True))
        self.stub.answer("GET", f"{R}/pulls/12", body=dict(own, labels=[{"name": "next"}]))
        self.goes(gw, "PATCH", f"{R}/pulls/9", body={"state": "closed"})
        self.refused(gw, "PATCH", f"{R}/pulls/12", body={"state": "closed"}, why="labelled next", nothing=False)
        self.refused(gw, "PATCH", f"{R}/pulls/10", body={"state": "closed"}, why="approved by owner", nothing=False)
        self.refused(gw, "PATCH", f"{R}/pulls/11", body={"state": "closed"}, why="not an open", nothing=False)

    # --- public repositories: the scan --------------------------------------------------------------------------

    def test_public_text_is_scanned(self):
        gw = self.gateway()
        self.stub.answer("POST", f"{P}/issues/1/comments", 201, {"id": 1})
        for text in ("see secret-host's log", "it's at 10." + "1.2.3", "docs on wiki.example.net",
                     "token ghp_" + "a" * 36):
            self.refused(gw, "POST", f"{P}/issues/1/comments", body={"body": f"ok\n{text}"}, why="public repository")
        self.refused(gw, "POST", f"{P}/issues", body={"title": "secret-host down"}, why="public repository")
        self.goes(gw, "POST", f"{P}/issues/1/comments", body={"body": "fine: 192.0.2.1 and example.com"})
        self.stub.answer("POST", f"{R}/issues/1/comments", 201, {})
        self.goes(gw, "POST", f"{R}/issues/1/comments", body={"body": "private repo: secret-host"})   # not scanned

    def test_public_text_is_scanned_as_rendered(self):
        gw = self.gateway()
        self.stub.answer("POST", f"{P}/issues/1/comments", 201, {"id": 1})
        for text in ("secret\u200b-host", "secret&#45;host", "\uff53ecret-host",
                     "wiki.example\\.net", "wiki.example&period;net", "10&#46;1.2.3", "secret\u2060-host"):
            self.refused(gw, "POST", f"{P}/issues/1/comments", body={"body": f"ok\n{text}"}, why="public repository")
        self.refused(gw, "POST", f"{P}/issues", body={"title": "secret&#x2d;host down"}, why="public repository")
        self.goes(gw, "POST", f"{P}/issues/1/comments", body={"body": "fine &amp; \\*plain\\*: example.com"})

    def test_unmarked_repository_must_be_private_on_github(self):
        gw = self.gateway()
        self.stub.answer("GET", R, body={"private": False})
        self.refused(gw, "POST", f"{R}/issues/1/comments", body={"body": "x"}, why="mark it public", nothing=False)
        self.stub.answer("GET", R, 404, {})
        self.refused(gw, "POST", f"{R}/issues/1/comments", body={"body": "x"}, why="mark it public", nothing=False)

    def test_format_characters_in_labels(self):
        gw = self.gateway()
        self.refused(gw, "POST", f"{R}/issues/1/labels", body={"labels": ["next\u200b"]}, why="protected")

    def test_public_fails_closed(self):
        gw = self.gateway(denylist=False)
        self.refused(gw, "POST", f"{P}/issues/1/comments", body={"body": "x"}, why="denylist isn't set")
        gw = self.gateway(scanner=False)
        self.refused(gw, "POST", f"{P}/issues/1/comments", body={"body": "x"}, why="scanner isn't installed")
        os.unlink(self.denylist)
        gw = self.gateway()
        self.refused(gw, "POST", f"{P}/issues/1/comments", body={"body": "x"}, why="denylist can't be used")

    # --- the extras ---------------------------------------------------------------------------------------------

    def test_rerun_and_dispatch_where_set(self):
        gw = self.gateway(extra="    rerun: {example-org/app: [checks.yml]}\n"
                                "    dispatch:\n      example-org/app: [open-pr.yml]\n")
        self.stub.answer("GET", f"{R}/actions/runs/5", body={"path": ".github/workflows/checks.yml"})
        self.stub.answer("GET", f"{R}/actions/runs/6", body={"path": ".github/workflows/release.yml"})
        self.stub.answer("GET", f"{R}/actions/jobs/7", body={"run_id": 5})
        self.stub.answer("GET", f"{R}/actions/jobs/8", body={"run_id": 6})
        self.stub.answer("POST", f"{R}/actions/(?:runs/[0-9]+/rerun-failed-jobs|jobs/[0-9]+/rerun)", 201, {})
        self.stub.answer("GET", f"{R}/branches/fix/x", body={"name": "fix/x"})
        self.stub.answer("GET", f"{R}/branches/both", body={"name": "both"})
        self.stub.answer("GET", f"{R}/git/ref/tags/both", body={"ref": "refs/tags/both"})
        self.stub.answer("POST", f"{R}/actions/workflows/open-pr.yml/dispatches", 204)
        self.goes(gw, "POST", f"{R}/actions/runs/5/rerun-failed-jobs")
        self.goes(gw, "POST", f"{R}/actions/jobs/7/rerun")
        self.goes(gw, "POST", f"{R}/actions/workflows/open-pr.yml/dispatches", body={"ref": "fix/x"})
        self.assertEqual(len(self.sent("POST")), 3)
        # a run or job of a workflow rerun doesn't list, a tag, a branch a tag shares a name with: read, not sent
        self.refused(gw, "POST", f"{R}/actions/runs/6/rerun-failed-jobs", why="release.yml isn't", nothing=False)
        self.refused(gw, "POST", f"{R}/actions/jobs/8/rerun", why="release.yml isn't", nothing=False)
        self.refused(gw, "POST", f"{R}/actions/workflows/open-pr.yml/dispatches", body={"ref": "v1.2.0"},
                     why="isn't a branch", nothing=False)
        self.refused(gw, "POST", f"{R}/actions/workflows/open-pr.yml/dispatches", body={"ref": "both"},
                     why="a tag is also named", nothing=False)
        # refused before anything is read
        self.refused(gw, "POST", f"{R}/actions/runs/5/rerun", body={"enable_debug_logging": True})
        self.refused(gw, "POST", f"{R}/actions/workflows/release.yml/dispatches", body={"ref": "fix/x"})
        for ref in ("main", "refs/heads/x", "HEAD", "a" * 40):
            self.refused(gw, "POST", f"{R}/actions/workflows/open-pr.yml/dispatches", body={"ref": ref})
        self.refused(gw, "POST", f"{P}/actions/runs/5/rerun")
        gw = self.gateway(extra="    rerun: {example-org/other: [checks.yml]}\n"
                                "    dispatch: {example-org/other: [open-pr.yml]}\n")
        self.refused(gw, "POST", "/repos/example-org/other/actions/runs/5/rerun", why="listed repositories")
        self.refused(gw, "POST", "/repos/example-org/other/actions/workflows/open-pr.yml/dispatches",
                     body={"ref": "x"}, why="listed repositories")

    def test_invitations(self):
        gw = self.gateway(extra="    accept_invitations: true\n")
        inv = {"id": 1, "repository": {"full_name": "Example-Org/App"}, "expired": False, "permissions": "write"}
        self.stub.answer("GET", "/user/repository_invitations", body=[
            inv, dict(inv, id=2, permissions="admin"), dict(inv, id=3, repository={"full_name": "someone/x"}),
            dict(inv, id=4, expired=True)])
        self.stub.answer("PATCH", "/user/repository_invitations/[0-9]+", 204)
        out, _ = self.goes(gw, "invitations")
        doc = json.loads(out)
        self.assertEqual([r["id"] for r in doc["accepted"]], [1])
        self.assertEqual(sorted(r["id"] for r in doc["skipped"]), [2, 3, 4])
        self.assertEqual(self.sent("PATCH"), [("PATCH", "/user/repository_invitations/1")])
        self.refused(gw, "PATCH", "/user/repository_invitations/2", why="a person accepts", nothing=False)
        gw = self.gateway()
        self.refused(gw, "invitations", why="accept_invitations")

    # --- check and help -----------------------------------------------------------------------------------------

    def test_check(self):
        gw = self.gateway()
        self.stub.answer("GET", "/user", body={"login": BOT})
        rc, out, err, _ = gw.run("check", role="admin", stub=self.stub)
        self.assertEqual(rc, 0, err)
        self.assertIn(f"ok, signed in as {BOT}, 2 repositories", out)
        self.stub.answer("GET", "/user", body={"login": "someone"})
        _, out, _, _ = gw.run("check", role="admin", stub=self.stub)
        self.assertIn("the token is someone's", out)

    def test_help_json(self):
        gw = self.gateway()
        rc, out, err, _ = gw.run("help", "--json")
        self.assertEqual(rc, 0, err)
        (t,) = [t for t in json.loads(out)["targets"] if t["name"] == "gh"]
        allow = t["access"]["writes"]["allow"]
        self.assertTrue(any(a["methods"] == ["POST"] and a["path"].endswith("/pulls") for a in allow))
        self.assertFalse(any("actions" in a["path"] for a in allow))   # rerun and dispatch aren't on
        self.assertEqual([v["name"] for v in t["verbs"] if v["name"] == "invitations"], ["invitations"])
        self.assertFalse(any("repository_invitations" in a["path"] for a in allow))   # accept_invitations isn't on
        gw = self.gateway(extra="    accept_invitations: true\n")
        rc, out, err, _ = gw.run("help", "--json")
        self.assertEqual(rc, 0, err)
        (t,) = [t for t in json.loads(out)["targets"] if t["name"] == "gh"]
        (rule,) = [a for a in t["access"]["writes"]["allow"] if "repository_invitations" in a["path"]]
        self.assertEqual(rule["methods"], ["PATCH"])
        self.assertTrue(re.fullmatch(rule["path"], "/user/repository_invitations/3"))
        self.assertFalse(re.fullmatch(rule["path"], "/user/repository_invitations/0"))


class Installer(unittest.TestCase):
    """install-gh.sh, run for real (as root: it installs root's files) into a scratch labgate directory."""

    def install(self, yaml_text):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        lg = os.path.join(tmp, "labgate")
        os.makedirs(os.path.join(lg, "lib", "plugins"))
        os.symlink(os.path.join(ROOT, "lib", "labgate"), os.path.join(lg, "lib", "labgate"))
        open(os.path.join(lg, "labgate-api"), "w").close()
        os.chmod(os.path.join(lg, "labgate-api"), 0o755)
        with open(os.path.join(lg, "labgate.yaml"), "w") as f:
            f.write(yaml_text)
        p = subprocess.run(["bash", os.path.join(ROOT, "packaging", "gh", "install-gh.sh")],
                           env=dict(os.environ, LABGATE_DIR=lg), capture_output=True, text=True, timeout=60,
                           check=False)
        return lg, p

    @unittest.skipUnless(os.geteuid() == 0, "as root (CI)")
    def test_installs_on_a_gateway_of_its_own(self):
        lg, p = self.install(f"notify: none\nplugins:\n  gh:\n    bot: {BOT}\n")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(os.listdir(os.path.join(lg, "lib", "plugins")), ["gh.py"])
        self.assertTrue(os.path.isfile(os.path.join(lg, "lib", "scan_site_data.py")))
        with open(os.path.join(lg, "targets")) as f:
            self.assertEqual(f.read().split(), ["gh"])

    @unittest.skipUnless(os.geteuid() == 0, "as root (CI)")
    def test_refuses_a_gateway_with_device_targets(self):
        lg, p = self.install("notify: none\ntargets:\n  unifi-network:\n    url: https://unifi.example.com\n")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("has device targets (unifi-network)", p.stderr)
        self.assertEqual(os.listdir(os.path.join(lg, "lib", "plugins")), [])
        self.assertFalse(os.path.exists(os.path.join(lg, "targets")))
        self.assertFalse(os.path.exists(os.path.join(lg, "lib", "scan_site_data.py")))


class Docs(unittest.TestCase):
    def test_install_script_and_docs_name_the_same_paths(self):
        with open(os.path.join(ROOT, "packaging", "gh", "install-gh.sh")) as f:
            script = f.read()
        self.assertIn("lib/plugins/gh.py", script)
        self.assertIn("lib/scan_site_data.py", script)
        with open(os.path.join(ROOT, "docs", "github.md")) as f:
            doc = f.read()
        self.assertIn("packaging/gh/install-gh.sh", doc)
        self.assertIn("setkey GITHUB_TOKEN", doc)


if __name__ == "__main__":
    unittest.main()
