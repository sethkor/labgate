"""The core's timed actions (labgate-api --actions, labgate.cli's run_actions) on a gateway (tests/stubhttp.py's) with
a test plugin of a few rows (tests/fixtures/actions/ticks.py): which rows are due, in what order, what one row's
failure does to the rest, the last-run file, and the lock against two runs at once. Nothing connects anywhere: the
plugin's commands only write to a log file."""

import fcntl
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.dont_write_bytecode = True

import stubhttp

PLUGIN = os.path.join(ROOT, "tests", "fixtures", "actions", "ticks.py")
TIMER = {"SSH_CONNECTION": ""}   # the timer's run: not through sshd
FIXED = ["tick one", "tick two", "tick hourly", "tick three"]   # the fixed rows of the enabled target, in order
DAILY = ["tick daily a", "tick daily b"]


class Actions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = os.path.join(self.tmp, "actions.log")

    def gateway(self, targets="tick", notify="notify: none\n"):
        d = os.path.join(self.tmp, f"gw{len([n for n in os.listdir(self.tmp) if n.startswith('gw')])}")
        os.mkdir(d)
        gw = stubhttp.Gateway(d, notify, {"HL_TARGETS": targets})
        dst = os.path.join(gw.dir, "lib", "plugins", "ticks.py")
        shutil.copy(PLUGIN, dst)
        os.chmod(dst, 0o644)
        gw.state = os.path.join(gw.home, ".local", "state", "labgate", "actions-last.json")
        gw.lock = os.path.join(gw.home, ".local", "state", "labgate", "actions.lock")
        return gw

    def run_actions(self, gw, code=0, **env):
        """One --actions run: its answer ({} when it printed nothing), its audit, and the log's lines (then emptied)."""
        rc, out, err, audit = gw.run("--actions", env=dict(TIMER, ACT_LOG=self.log, **env))
        self.assertEqual(rc, code, (out, err))
        lines = []
        if os.path.exists(self.log):
            with open(self.log) as f:
                lines = f.read().splitlines()
            os.unlink(self.log)
        return (json.loads(out) if out.strip() else {}), audit, lines

    def last(self, gw):
        with open(gw.state) as f:
            return json.load(f)

    def set_last(self, gw, rows):
        os.makedirs(os.path.dirname(gw.state), mode=0o700, exist_ok=True)
        with open(gw.state, "w") as f:
            json.dump(rows, f)

    # --- due rows ------------------------------------------------------------------------------------------------

    def test_every_due_row_runs_in_order_one_after_another(self):
        gw = self.gateway()
        before = time.time()
        out, audit, lines = self.run_actions(gw, ACT_DAY_START="7200")
        order = FIXED[:3] + DAILY + FIXED[3:]
        self.assertEqual(list(out), order)
        self.assertEqual(out["tick one"], {"ran": "tick one"})
        # one at a time: each row ends before the next starts, a daily row's prepare() just before it
        want = []
        for key in order:
            want += ([f"prepare {key[-1]}"] if key in DAILY else []) + [f"start {key}", f"end {key}"]
        self.assertEqual(lines, want)
        self.assertIn("status=done:6", audit)
        last = self.last(gw)
        self.assertEqual(sorted(last), sorted(order))
        self.assertTrue(all(before <= t <= time.time() for t in last.values()), last)
        self.assertEqual(stat.S_IMODE(os.stat(gw.state).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(gw.lock).st_mode), 0o600)

    def test_a_row_inside_its_interval_is_skipped(self):
        gw = self.gateway()
        self.run_actions(gw, ACT_DAY_START="7200")
        out, audit, lines = self.run_actions(gw, ACT_DAY_START="7200")   # straight after: nothing is due
        self.assertEqual((out, lines), ({}, []))
        self.assertIn("status=done:0", audit)

    def test_up_to_thirty_seconds_early_is_due(self):
        gw = self.gateway()
        t = time.time()
        # hourly ran 3560 s ago: 40 s early, skipped. one's last run is in the future (the clock went back): due.
        # two and three ran 10 s ago: skipped.
        self.set_last(gw, {"tick one": t + 600, "tick two": t - 10, "tick hourly": t - 3560, "tick three": t - 10})
        out, _, _ = self.run_actions(gw)
        self.assertEqual(list(out), ["tick one"])
        # 25 s early (inside ACTIONS_SLACK's 30): due
        self.set_last(gw, {"tick one": t, "tick two": t, "tick hourly": time.time() - 3575, "tick three": t})
        out, _, _ = self.run_actions(gw)
        self.assertEqual(list(out), ["tick hourly"])

    def test_an_unreadable_or_corrupt_last_run_file_makes_every_row_due(self):
        for content in ("not json", "[1, 2]", "", '{"tick one": "yesterday"}'):
            with self.subTest(content=content):
                gw = self.gateway()
                os.makedirs(os.path.dirname(gw.state), mode=0o700, exist_ok=True)
                with open(gw.state, "w") as f:
                    f.write(content)
                out, _, _ = self.run_actions(gw)
                self.assertEqual(list(out), FIXED)
                self.assertEqual(sorted(self.last(gw)), sorted(FIXED))   # written back whole
        gw = self.gateway()
        os.makedirs(gw.state)   # can't be read or written at all: every row still runs
        out, _, _ = self.run_actions(gw)
        self.assertEqual(list(out), FIXED)

    def test_daily_from_a_set_hour(self):
        gw = self.gateway()
        t = time.time()
        recent = {k: t for k in FIXED}
        self.set_last(gw, recent)
        out, _, _ = self.run_actions(gw, ACT_DAY_START="-3600")   # today's hour is an hour off: no rows yet
        self.assertEqual(out, {})
        out, _, lines = self.run_actions(gw, ACT_DAY_START="7200")   # it's passed and they haven't run: one per key
        self.assertEqual(list(out), DAILY)
        self.assertEqual(out["tick daily b"], {"ran": "tick daily b"})
        self.assertEqual(lines[0], "prepare a")
        out, _, _ = self.run_actions(gw, ACT_DAY_START="7200")   # already ran since today's start
        self.assertEqual(out, {})
        # a ran yesterday (before today's start), b ran after it: a alone is due
        self.set_last(gw, dict(recent, **{"tick daily a": t - 7200 - 3600, "tick daily b": t - 7000}))
        out, _, _ = self.run_actions(gw, ACT_DAY_START="7200")
        self.assertEqual(list(out), ["tick daily a"])

    # --- one row's trouble stays its own -------------------------------------------------------------------------

    def test_a_row_that_fails_is_refused_or_raises_ends_alone(self):
        gw = self.gateway()
        out, audit, lines = self.run_actions(gw, code=1, ACT_ONE="raise", ACT_TWO="fail", ACT_HOURLY="refuse")
        self.assertEqual(list(out), FIXED)
        self.assertEqual(out["tick one"], {"error": "RuntimeError"})
        self.assertEqual(out["tick two"], {"error": "tick two: failed for the test"})
        self.assertIn("refused for the test", out["tick hourly"]["error"])
        self.assertEqual(out["tick three"], {"ran": "tick three"})
        self.assertEqual([x for x in lines if x.startswith("start")], [f"start {k}" for k in FIXED])
        self.assertIn("reason=tick-refused", audit)
        self.assertIn("status=done:4", audit)
        # each still waits its interval: a failing row isn't retried at every tick
        self.assertEqual(sorted(self.last(gw)), sorted(FIXED))
        out, _, _ = self.run_actions(gw)
        self.assertEqual(out, {})

    def test_the_exit_is_1_when_any_row_answers_400_or_more(self):
        gw = self.gateway()
        out, _, _ = self.run_actions(gw, code=1, ACT_THREE="fail")
        self.assertEqual(list(out), FIXED)

    def test_an_every_that_fails_stops_only_its_own_rows(self):
        for how, err in (("raise", "ValueError"), ("exit", "tick broken: a file it reads is bad")):
            with self.subTest(how=how):
                gw = self.gateway()
                out, audit, _ = self.run_actions(gw, code=1, ACT_DAY_START="7200", ACT_BROKEN=how)
                self.assertEqual(out.pop("tick"), {"error": err})
                self.assertEqual(list(out), FIXED[:3] + DAILY + FIXED[3:])   # the daily rows, its own plugin's too
                self.assertIn("status=done:7", audit)

    def test_a_disabled_targets_rows_are_skipped(self):
        out, _, _ = self.run_actions(self.gateway("tick"))
        self.assertNotIn("off ping", out)
        out, _, _ = self.run_actions(self.gateway("tick off"))
        self.assertEqual(list(out), FIXED[:3] + ["off ping", FIXED[3]])
        out, _, lines = self.run_actions(self.gateway("off"), ACT_DAY_START="7200")   # tick's callable rows too
        self.assertEqual((list(out), lines), (["off ping"], ["start off ping", "end off ping"]))

    def test_a_row_a_run_never_reached_stays_due(self):
        gw = self.gateway()
        # the run ends in tick two, as a timeout's kill would: one and two have started, hourly and three haven't
        out, _, lines = self.run_actions(gw, code=137, ACT_TWO="exit")
        self.assertEqual(out, {})
        self.assertEqual(lines, ["start tick one", "end tick one", "start tick two"])
        self.assertEqual(sorted(self.last(gw)), ["tick one", "tick two"])
        out, _, _ = self.run_actions(gw)
        self.assertEqual(list(out), ["tick hourly", "tick three"])

    def test_a_client_may_not_run_them(self):
        gw = self.gateway()
        rc, _, err, audit = gw.run("--actions", env={"ACT_LOG": self.log})
        self.assertEqual(rc, 3, err)
        self.assertIn("reason=actions-timer", audit)
        self.assertFalse(os.path.exists(self.log))
        self.assertFalse(os.path.exists(gw.state))

    # --- always restricted, as the caller role ------------------------------------------------------------------

    def test_an_actions_write_is_audited_and_posted_with_no_role_set(self):
        gw = self.gateway()
        out, audit, _ = self.run_actions(gw, ACT_ONE="write", HL_RESTRICTED=None, HL_ROLE=None)   # a bare unit
        self.assertEqual(list(out), FIXED)
        start = [x for x in audit.splitlines() if "target=tick" in x and "status=start" in x]
        self.assertEqual(len(start), 1, audit)
        for field in ("event=call", "role=agent", "method=POST", "path=/run", "reason=unnotified"):
            self.assertIn(field, start[0])   # notify: none: unnotified is its post
        self.assertIn("status=done:4", audit)

    def test_another_role_is_refused(self):
        for env in ({"HL_ROLE": "admin"}, {"HL_RESTRICTED": None, "HL_ROLE": None, "LABGATE_ROLE": "vm"},
                    {"HL_RESTRICTED": None, "HL_ROLE": "agent", "LABGATE_ROLE": "admin"}):
            with self.subTest(env=env):
                gw = self.gateway()
                out, audit, lines = self.run_actions(gw, code=3, **env)
                self.assertEqual((out, lines), ({}, []))
                self.assertIn("reason=actions-role", audit)
                self.assertFalse(os.path.exists(gw.state))

    def test_another_role_is_posted(self):
        # no webhook file there: the post is spooled, where it can be read
        gw = self.gateway(notify=f"notify:\n  slack: {{webhook_file: {self.tmp}/no-webhook}}\n")
        self.run_actions(gw, code=3, HL_ROLE="admin")
        spool = os.path.join(gw.home, ".local", "state", "labgate", "slack-spool")
        texts = []
        for name in os.listdir(spool) if os.path.isdir(spool) else []:
            with open(os.path.join(spool, name)) as f:
                texts.append(f.read())
        self.assertEqual(len([t for t in texts if "refused `actions-role`" in t]), 1, texts)

    # --- one run at a time ---------------------------------------------------------------------------------------

    def test_a_second_run_during_one_runs_nothing(self):
        gw = self.gateway()
        os.makedirs(os.path.dirname(gw.lock), mode=0o700, exist_ok=True)
        with open(gw.lock, "w") as held:   # the first run, holding the lock
            fcntl.flock(held, fcntl.LOCK_EX)
            out, audit, lines = self.run_actions(gw)
            self.assertEqual(out, {"actions": "already running"})
            self.assertEqual(lines, [])
            self.assertFalse(os.path.exists(gw.state))
            self.assertIn("status=already-running", audit)
            self.assertNotIn("status=done", audit)
        out, audit, _ = self.run_actions(gw)   # once it's let go, the next run goes, locked
        self.assertEqual(list(out), FIXED)
        self.assertNotIn("status=unlocked", audit)

    def test_no_lock_file_runs_unlocked(self):
        gw = self.gateway()
        os.makedirs(gw.lock)   # can't be opened as a file: the run goes on without the lock, and says so
        out, audit, _ = self.run_actions(gw)
        self.assertEqual(list(out), FIXED)
        self.assertIn("status=unlocked", audit)


if __name__ == "__main__":
    unittest.main()
