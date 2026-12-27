"""tools/main-ci-passed.sh, which lets a release rely on main's CI run: only a successful ci.yml run from a push to main
on the exact commit counts. A stub gh gives the answers, one file per call (the last one repeats)."""
import json
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "tools", "main-ci-passed.sh")
SHA = "a" * 40
STUB = """#!/usr/bin/env bash
echo "$*" >> "$STUB/calls"
n=$(($(wc -l < "$STUB/calls")))
while [[ ! -e $STUB/$n ]]; do n=$((n - 1)); done
[[ -s $STUB/$n ]] || { echo "gh: HTTP 502" >&2; exit 1; }
cat "$STUB/$n"
"""


def run(**changes):
    r = {"head_sha": SHA, "event": "push", "head_branch": "main", "path": ".github/workflows/ci.yml",
         "head_repository": {"full_name": "example/labgate"}, "run_number": 7, "status": "completed",
         "conclusion": "success", "html_url": "https://example.com/run"}
    return {**r, **changes}


class MainCiPassed(unittest.TestCase):
    def check(self, *answers, args=("example/labgate", SHA), start_wait=0, wait=0):
        """Exit code and output, given gh's answers: a list of runs each, or None for a failed call."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "gh"), "w", encoding="utf-8") as fh:
                fh.write(STUB)
            os.chmod(os.path.join(d, "gh"), 0o755)
            for i, runs in enumerate(answers, 1):
                with open(os.path.join(d, str(i)), "w", encoding="utf-8") as fh:
                    if runs is not None:
                        json.dump({"workflow_runs": runs}, fh)
            env = {**os.environ, "PATH": d + os.pathsep + os.environ["PATH"], "STUB": d, "CI_POLL": "0",
                   "CI_START_WAIT": str(start_wait), "CI_WAIT": str(wait)}
            r = subprocess.run(["bash", SCRIPT, *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=60, check=False)
            return r.returncode, r.stdout

    def test_a_passed_run_is_enough(self):
        code, out = self.check([run()])
        self.assertEqual(code, 0, out)
        self.assertIn("CI passed on main", out)

    def test_any_other_run_does_not_count(self):
        for other in ({"event": "pull_request"}, {"event": "workflow_dispatch"}, {"head_branch": "topic"},
                      {"head_sha": "b" * 40}, {"path": ".github/workflows/zizmor.yml"},
                      {"head_repository": {"full_name": "fork/labgate"}}, {"head_repository": None}):
            with self.subTest(other):
                code, out = self.check([run(**other)])
                self.assertEqual(code, 1, out)
                self.assertIn("no CI run from a push to main", out)

    def test_a_missing_run_refuses(self):
        code, out = self.check([])
        self.assertEqual(code, 1, out)
        self.assertIn("no CI run from a push to main", out)

    def test_a_run_that_did_not_succeed_refuses_at_once(self):
        for conclusion in ("failure", "cancelled", "timed_out", "skipped", "neutral", "action_required", None):
            with self.subTest(conclusion):
                code, out = self.check([run(conclusion=conclusion)], start_wait=300, wait=300)
                self.assertEqual(code, 1, out)
                self.assertIn("not success", out)
                # Never "release again": a new Release run is for main's newer head, if main has moved
                self.assertIn("use 'Re-run failed jobs' on this Release run", out)

    def test_the_newest_run_decides(self):
        old, new = run(run_number=7), run(run_number=8, conclusion="failure")
        for runs in ([old, new], [new, old]):
            code, out = self.check(runs)
            self.assertEqual(code, 1, out)
            self.assertIn("not success", out)

    def test_it_waits_for_a_run_to_start_and_finish(self):
        going = run(status="in_progress", conclusion=None)
        code, out = self.check([], None, [run(status="queued", conclusion=None)], [going], None, [run()],
                               start_wait=30, wait=30)
        self.assertEqual(code, 0, out)

    def test_a_run_that_never_finishes_refuses(self):
        code, out = self.check([run(status="in_progress", conclusion=None)])
        self.assertEqual(code, 1, out)
        self.assertIn("still in_progress", out)

    def test_no_answer_refuses(self):
        code, out = self.check(None)
        self.assertEqual(code, 1, out)
        self.assertIn("can't read the CI runs", out)

    def test_bad_arguments_are_refused(self):
        for args in (("example/labgate", "main"), ("example/labgate", "a" * 7), ("labgate", SHA), (SHA,), ()):
            with self.subTest(args):
                self.assertNotEqual(self.check([run()], args=args)[0], 0)


if __name__ == "__main__":
    unittest.main()
