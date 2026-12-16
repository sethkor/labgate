"""A plugin of timed actions for tests/test_actions.py (installed into lib/plugins/ by that suite alone, not with
tests/fixtures/plugins/, so the other suites never see its targets).

Two targets: tick, enabled by the tests' HL_TARGETS, and off, opt-in, so disabled unless named there. Its rows, in
order: tick one, tick two (every 60 s), tick hourly (3600 s), tick daily (a callable every: one row per box, a and b,
once a day from a set hour), tick broken (a callable every that returns no rows, or fails), off ping, tick three.

Each command appends "start <key>" and "end <key>" to the file ACT_LOG names, and answers 200, unless ACT_<WORD>
(ACT_ONE, ACT_TWO, ...) says otherwise: fail (404), refuse (labgate's refusal), raise (an exception), exit (the
process ends at once, as a run its timeout kills) or write (a write, announced first as a device write is:
policy.announce_call, tick POST /run; tick isn't a reads-only target, so it counts as one). ACT_DAY_START: how many
seconds ago today's set hour was (negative: not yet), the tests' clock for the daily rows; unset, no daily rows.
ACT_BROKEN: raise or exit makes tick broken's every() fail."""
import os
import sys
import time

from labgate import policy
from labgate.targets import Target

PLUGIN_API = 1
_box = []   # the daily row's box, set by its prepare()


def _log(line):
    with open(os.environ["ACT_LOG"], "a") as f:
        f.write(line + "\n")


def _command(target):
    def run(word, ts):
        key = f"{target} {word}" + (f" {_box[-1]}" if word == "daily" and _box else "")
        _log(f"start {key}")
        how = os.environ.get(f"ACT_{word.upper()}", "")
        if how == "exit":
            os._exit(137)
        if how == "raise":
            raise RuntimeError("a bug in this row")
        if how == "refuse":
            policy.refuse("tick-refused", f"{key}: refused for the test", target)
        if how == "write":
            policy.announce_call(target, "POST", "/run")
        _log(f"end {key}")
        return (404, {"error": f"{key}: failed for the test"}) if how == "fail" else (200, {"ran": key})
    return run


def _prepare(box):
    def prepare():
        _log(f"prepare {box}")
        _box.append(box)
    return prepare


def daily_rows():
    """Once a day from a set hour: no row before it, then an interval that makes the row due only if it last ran
    before today's start (+ 60 covers the 30 seconds early a row may run)."""
    if "ACT_DAY_START" not in os.environ:
        return []
    now = time.time()
    start = now - float(os.environ["ACT_DAY_START"])
    if now < start:
        return []
    return [(f"tick daily {box}", now - start + 60, _prepare(box)) for box in ("a", "b")]


def broken_rows():
    how = os.environ.get("ACT_BROKEN", "")
    if how == "raise":
        raise ValueError("a bug in this plugin's every()")
    if how == "exit":
        sys.exit("tick broken: a file it reads is bad")
    return []


def _target(name, words, opt_in=False, reads=True):
    return Target(base=lambda env: name, auth=lambda env: {}, ctx=lambda env: None, probe=None,
                  probe_fn=lambda env: f"{name}: ok", commands={w: _command(name) for w in words},
                  reads=reads, opt_in=opt_in, title=f"{name} (tests)")


def register(api):
    api.target("tick", _target("tick", ("one", "two", "hourly", "daily", "broken", "three"),
                               reads=False))
    api.target("off", _target("off", ("ping",), opt_in=True))
    api.action("tick", "one", 60)
    api.action("tick", "two", 60)
    api.action("tick", "hourly", 3600)
    api.action("tick", "daily", daily_rows)
    api.action("tick", "broken", broken_rows)
    api.action("off", "ping", 60)
    api.action("tick", "three", 60)
