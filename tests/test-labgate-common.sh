#!/usr/bin/env bash
# labgate.common: clean, next_id, Audit, slack_escape, Slack,
# Spool, Grouper, Notifier, on their own (temporary paths, a stub webhook server on 127.0.0.1), and hl's audit line
# byte for byte in its documented format. No network. Run: tests/test-labgate-common.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 120 python3 -I - "$PWD/lib" "$PWD/labgate-api" "$T" <<'PY'
import importlib.machinery, importlib.util, json, os, ssl, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
from labgate import common
T = sys.argv[3]
fails = 0
def check(name, cond, got=""):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got == "" else f" (got {got!r})")); fails += 0 if cond else 1

# clean
check("clean: spaces, quotes, =, backslash and controls become _", common.clean('a b"c\'d=e\\f\x01g') == "a_b_c_d_e_f_g")
check("clean: empty is -", common.clean("") == "-")
check("clean: cut at limit with …", common.clean("x" * 205) == "x" * 200 + "…" and common.clean("x" * 9, limit=4) == "xxxx…")

# next_id
boot = os.path.join(T, "boot"); seq = os.path.join(T, "s", "seq")
open(boot, "w").write("abcdef0123456789\n")
ids = [common.next_id("gw", seq, boot) for _ in range(3)]
check("next_id: counts from 1 in a boot", ids == ["gw-abcdef01-1", "gw-abcdef01-2", "gw-abcdef01-3"])
check("next_id: its directory 0700, the file 0600", (os.stat(os.path.dirname(seq)).st_mode & 0o777, os.stat(seq).st_mode & 0o777) == (0o700, 0o600))
open(boot, "w").write("99990000ffff\n")
check("next_id: a new boot starts again at 1", common.next_id("gw", seq, boot) == "gw-99990000-1")
open(seq, "w").write("garbage")
check("next_id: a corrupt file starts again at 1", common.next_id("gw", seq, boot) == "gw-99990000-1")
check("next_id: no boot id: noboot", common.next_id("gw", seq, os.path.join(T, "none")).startswith("gw-noboot-"))
check("next_id: an unusable file: seq ?", common.next_id("gw", "/proc/nope/seq", boot) == "gw-99990000-?")

# Audit
sink = os.path.join(T, "audit.log")
a = common.Audit("testgw", seq, role="claude", client="198.51.100.33", sink=sink, boot_file=boot)
i = a("call", target="pve", method="GET", path="/a b", status=200)
a("refused", reason="usage")
lines = open(sink).read().splitlines()
check("Audit: field order event id from role target method path status", lines[0] == f"event=call id={i} from=198.51.100.33 role=claude target=pve method=GET path=/a_b status=200")
check("Audit: empty fields left out, reason before status", lines[1].endswith("from=198.51.100.33 role=claude reason=usage"))
check("Audit: logged set", a.logged)
off = common.Audit("testgw", seq, role="claude", client="x", enabled=False, sink=sink)
b = common.Audit("testgw", os.path.join(T, "long.seq"), role="claude", client="x", sink=os.path.join(T, "long.log"),
                 boot_file=boot)
b("call", target="t" * 300, path="/" + "p" * 1999)
check("Audit: a path is kept to 2000 characters, any other field to 200", " target=" + "t" * 200 + "… path=/" + "p" * 1999
      + "\n" in open(os.path.join(T, "long.log")).read())
check("Audit: disabled writes nothing, returns '', logged stays False", off("call") == "" and len(open(sink).read().splitlines()) == 2 and not off.logged)
check("Audit: a sink that can't be written never raises", common.Audit("g", seq, role="r", client="c", sink="/proc/nope/x")("call") != "")

check("slack_escape: & < > escaped, ` to '", common.slack_escape("<@U1> & `x`") == "&lt;@U1&gt; &amp; 'x'")
check("slack_escape: CR, LF, tab and other controls become \ufffd",
      common.slack_escape("a\nb\rc\td\x00e\x1bf\x7fg") == "a\ufffdb\ufffdc\ufffdd\ufffde\ufffdf\ufffdg")
check("slack_escape: Unicode line breaks and format characters too (U+2028, U+2029, U+0085, U+202E)",
      common.slack_escape("a\u2028b\u2029c\x85d\u202ee") == "a\ufffdb\ufffdc\ufffdd\ufffde")
check("slack_escape: spaces, accents and emoji stay", common.slack_escape("a b é ✏️") == "a b é ✏️")
check("slack_escape: a joiner, soft hyphen and no-break space become \ufffd too (not printable)",
      common.slack_escape("👨\u200d👧 a\xadb c\xa0d") == "👨\ufffd👧 a\ufffdb c\ufffdd")

# Slack, against a local stub (the webhook regex wants hooks.slack.com, so urlopen is pointed at the stub)
answers = []
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        code, body = answers.pop(0)
        if code == "hang":
            time.sleep(3); return
        self.send_response(code); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
real = urllib.request.urlopen
def fake(req, timeout=None, context=None):
    return real(urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/", data=req.data, headers=dict(req.headers)), timeout=timeout)
urllib.request.urlopen = fake
wh = os.path.join(T, "webhook"); open(wh, "w").write("https://hooks.slack.com/services/T0/B0/x\n")
sl = common.Slack(wh, timeout=1)
answers[:] = [(200, b"ok"), (400, b"invalid_payload"), (404, b"no_service"), (200, b"nope"), ("hang", b"")]
check("Slack: ok, refused (400), failed (404), failed (200 not ok), failed (timeout)",
      [sl.post("x") for _ in range(5)] == ["ok", "refused", "failed", "failed", "failed"])
open(wh, "w").write("http://evil.example/x\n")
check("Slack: a file without one hooks.slack.com URL: none", sl.post("x") == "none" and common.Slack(os.path.join(T, "nofile")).post("x") == "none")

# Spool
sd, td = os.path.join(T, "spool"), os.path.join(T, "tries")
sp = common.Spool(sd, td, max=3)
for n in range(5):
    sp.put(f"m{n}")
names = sorted(os.listdir(sd))
check("Spool: bounded, the oldest dropped", [open(os.path.join(sd, n)).read() for n in names] == ["m2", "m3", "m4"])
check("Spool: dir 0700, files 0600", os.stat(sd).st_mode & 0o777 == 0o700 and all(os.stat(os.path.join(sd, n)).st_mode & 0o777 == 0o600 for n in names))
old_tmp = os.path.join(sd, ".stale"); open(old_tmp, "w").write("x"); os.utime(old_tmp, (time.time() - 120,) * 2)
fresh_tmp = os.path.join(sd, ".fresh"); open(fresh_tmp, "w").write("x")
sp.put("m5")
check("Spool: a temp file older than stale goes, a fresh one stays", not os.path.exists(old_tmp) and os.path.exists(fresh_tmp))
os.unlink(fresh_tmp)
sent = []
sp.flush(lambda t: (sent.append(t), "failed")[1], lambda n: None)
check("Spool.flush: an outage stops at the first, keeps them all", sent == [":hourglass: (late) m3"] and len(os.listdir(sd)) == 3)
sent.clear(); dropped = []
for _ in range(10):
    sp.flush(lambda t: (sent.append(t), "refused" if t.endswith("m3") else "ok")[1], dropped.append)
check("Spool.flush: the others sent in order, oldest first, marked late",
      sent[:3] == [":hourglass: (late) m3", ":hourglass: (late) m4", ":hourglass: (late) m5"])
check("Spool.flush: a refused one dropped after 10 refusals, on_drop told, its tries file gone",
      len(dropped) == 1 and os.listdir(sd) == [] and os.listdir(td) == [])
check("Spool.put: a spool it can't write: lost", common.Spool("/proc/nope", td).put("x") == "lost")

# Grouper
gf = os.path.join(T, "g", "state.json")
g = common.Grouper(gf, window=300)
check("Grouper: the first of a kind posts, the rest in its window counted",
      [g.claim("write", now=1000), g.claim("write", now=1100), g.claim("write", now=1299)] == [(True, 0, []), (False, 0, []), (False, 0, [])])
check("Grouper: another kind has its own window", g.claim("admin", now=1100) == (True, 0, []))
check("Grouper.due: nothing before the window ends", g.due(("write", "admin"), now=1200) == [])
check("Grouper.due: an ended window with a count, restarted; an ended one with none removed",
      g.due(("write", "admin"), now=1400) == [("write", 2, [])] and json.load(open(gf)) == {"write": {"start": 1400, "count": 0}})
g.claim("write", now=1401)
check("Grouper.claim: a window the timer never closed: its count, late", g.claim("write", now=1800) == (True, 1, []))
check("Grouper.claim: a window started in the future (clock set back) closes, late too",
      (g.claim("write", now=1810), g.claim("write", now=500)) == ((False, 0, []), (True, 1, [])))
check("Grouper.due: kinds it isn't given removed", (g.claim("other", now=1), g.due(("write",), now=10000))[1] == [] and "other" not in json.load(open(gf)))
open(gf, "w").write("[1, 2]")
check("Grouper: valid JSON that isn't ours: starts over", g.claim("write", now=1) == (True, 0, []))
open(gf, "w").write("{bad")
check("Grouper: corrupt state: starts over", g.claim("write", now=1) == (True, 0, []))
check("Grouper: state it can't use: posts anyway, nothing due", common.Grouper("/proc/nope/s").claim("write") == (True, 0, []) and common.Grouper("/proc/nope/s").due(("write",)) == [])
# Grouper items and budgets
gi = common.Grouper(os.path.join(T, "gi.json"), window=300)
gi.claim("write", now=0, item="a: pve POST /x")
for t, it in ((1, "a: pve DELETE /y"), (2, "a: pve DELETE /y"), (3, "b: udm PUT /z"), (4, None)):
    gi.claim("write", now=t, item=it)
check("Grouper.due: counted items kept once each with a count, in order; one without an item only counted",
      gi.due(("write",), now=400) == [("write", 4, [("a: pve DELETE /y", 2), ("b: udm PUT /z", 1)])])
check("Grouper.due: the restarted window keeps no items", json.load(open(os.path.join(T, "gi.json")))["write"] == {"start": 400, "count": 0})
for t in range(1, 26):
    gi.claim("write", now=400 + t, item=f"c: hass POST /{t}" + "x" * 300)
(k, cnt, items), = gi.due(("write",), now=800)
check("Grouper: at most ITEMS distinct kept, each cut at ITEM_LEN; the count has them all",
      cnt == 25 and len(items) == common.Grouper.ITEMS and all(len(t) == common.Grouper.ITEM_LEN for t, _ in items))
gi.claim("write", now=900); gi.claim("write", now=901, item="late one")
check("Grouper.claim: a late window hands back its items too", gi.claim("write", now=2000) == (True, 2, [("late one", 1)]))
gb = common.Grouper(os.path.join(T, "gb.json"), window=300)
spent = [gb.spend("claude@1", 3, now=t) for t in (0, 10, 20, 30, 40)]
check("Grouper.spend: limit per window, then refused (not counted)", spent == [True, True, True, False, False])
check("Grouper.spend: each key its own budget", gb.spend("claude@2", 3, now=40) and gb.spend("vm@1", 3, now=40))
check("Grouper.spend: the window is fixed from its first event, not restarted by refused ones",
      gb.spend("claude@1", 3, now=299) is False and gb.spend("claude@1", 3, now=300) is True)
check("Grouper.due: budgets aren't summaries; an ended one removed",
      gb.due(("write",), now=1000) == [] and json.load(open(os.path.join(T, "gb.json"))) == {})
gb.spend("old@1", 3, now=2000); gb.spend("new@1", 3, now=2400)
check("Grouper.spend: removes ended budgets itself (notify: none never flushes)", list(json.load(open(os.path.join(T, "gb.json")))) == ["budget:new@1"])
check("Grouper.spend: state it can't use: allowed (fails open)", common.Grouper("/proc/nope/s").spend("k", 1) is True)
check("Grouper.claim: items in a hand-edited state that aren't ours are ignored",
      (open(os.path.join(T, "gx.json"), "w").write(json.dumps({"write": {"start": 0, "count": 1, "items": [[1], "x", ["ok", "2"]]}})),
       common.Grouper(os.path.join(T, "gx.json")).due(("write",), now=400))[1] == [("write", 1, [])])
g6 = common.Grouper(os.path.join(T, "g6.json"), window=300, late_after=600)
g6.claim("x", now=0); g6.claim("x", now=1, item="a")
check("Grouper: late_after past the window: an ended window that holds events keeps counting (none dropped)",
      g6.claim("x", now=400, item="b") == (False, 0, []))
check("... and due's summary has them all", g6.due(("x",), now=401) == [("x", 2, [("a", 1), ("b", 1)])])
g6.claim("x", now=402)
check("... or, when due never ran, the first event at late_after hands them back as late",
      (g6.claim("x", now=1000), g6.claim("x", now=1001)) == ((False, 0, []), (True, 2, [])))
check("... an ended window that holds none: the next event posts at once, nothing late", g6.claim("x", now=1400) == (True, 0, []))

# Notifier
posts = []
def post(t):
    posts.append(t); return "failed" if "down" in t else "ok"
nt = common.Notifier(post, common.Spool(os.path.join(T, "ns"), os.path.join(T, "nt")), common.Grouper(os.path.join(T, "ng.json")),
                     lambda k, n, late, items: f"summary {k} {n} {late} {items}", kinds=("write",))
check("Notifier.send: posted, or spooled when Slack is down", nt.send("a") == "posted" and nt.send("down b") == "spooled")
check("Notifier.grouped: first posted, then grouped", nt.grouped("write", "w1") == "posted" and nt.grouped("write", "w2") == "grouped")
st = json.load(open(os.path.join(T, "ng.json"))); st["write"]["start"] -= 1000; json.dump(st, open(os.path.join(T, "ng.json"), "w"))
posts.clear()
check("Notifier.grouped: a window left open gets its late summary first", nt.grouped("write", "w3") == "posted" and posts == ["summary write 1 True []", "w3"])
nt.grouped("write", "w4")
st = json.load(open(os.path.join(T, "ng.json"))); st["write"]["start"] -= 1000; json.dump(st, open(os.path.join(T, "ng.json"), "w"))
posts.clear(); nt.flush()
check("Notifier.flush: the ended window's summary, then the spool (the down post, which fails again and stays)",
      posts == ["summary write 1 False []", ":hourglass: (late) down b"] and len(os.listdir(os.path.join(T, "ns"))) == 1)

# Notifier(None): notify: none: nothing posted, spooled or grouped, every result "unnotified"
nn = common.Notifier(None)
check("Notifier(None): send and grouped are unnotified",
      nn.send("a") == "unnotified" and nn.grouped("write", "b") == "unnotified")
nn.flush()
nn2 = common.Notifier(None, common.Spool(os.path.join(T, "nn-s"), os.path.join(T, "nn-t")),
                      common.Grouper(os.path.join(T, "nn-g.json")), lambda k, n, late: "x", kinds=("write",))
r = (nn2.send("a"), nn2.grouped("write", "b"), nn2.flush())
check("Notifier(None): with a spool and grouper given, neither is touched (no files made)",
      r == ("unnotified", "unnotified", None)
      and not any(os.path.exists(os.path.join(T, p)) for p in ("nn-s", "nn-t", "nn-g.json")))

# Channels: a kind the Notifier's channels name posts, summarises and spools to that channel
cposts = []
def cpost(t, channel=None):
    cposts.append((t, channel)); return "failed" if "down" in t and not t.startswith(":hourglass:") else "ok"
cs = common.Spool(os.path.join(T, "cs"), os.path.join(T, "ct"))
cn = common.Notifier(cpost, cs, common.Grouper(os.path.join(T, "cg.json")),
                     lambda k, n, late, items: f"summary {k} {n} {late}", kinds=("write", "refused"),
                     channels={"write": "routine"})
check("Notifier channels: a routine kind posts to its channel, another kind and send() to the default (text alone)",
      cn.grouped("write", "w1") == "posted" and cn.grouped("refused", "r1") == "posted" and cn.send("s1") == "posted"
      and cposts == [("w1", "routine"), ("r1", None), ("s1", None)])
check("Notifier channels: a post Slack didn't take is spooled with its channel (the file name's .routine)",
      cn.send("down w2", "routine") == "spooled" and cn.send("down r2") == "spooled"
      and sorted(n.partition(".")[2] for n in os.listdir(os.path.join(T, "cs"))) == ["", "routine"])
cn.grouped("write", "w3"); cn.grouped("refused", "r3")
for k in ("write", "refused"):
    st = json.load(open(os.path.join(T, "cg.json"))); st[k]["start"] -= 1000; json.dump(st, open(os.path.join(T, "cg.json"), "w"))
cposts.clear(); cn.flush()
check("Notifier channels: each summary goes to its kind's channel, the late posts to theirs, oldest first",
      sorted(cposts[:2]) == [("summary refused 1 False", None), ("summary write 1 False", "routine")]
      and cposts[2:] == [(":hourglass: (late) down w2", "routine"), (":hourglass: (late) down r2", None)])
check("Spool.put: a channel that isn't a short lower-case word is kept as the default channel's",
      all(common.Spool(os.path.join(T, "cs2"), os.path.join(T, "ct2")).put("x", c) == "spooled" for c in ("Bad!", "a.b", "x" * 17))
      and all("." not in n for n in os.listdir(os.path.join(T, "cs2"))))
one = []
common.Spool(os.path.join(T, "cs2"), os.path.join(T, "ct2")).flush(lambda t: one.append(t) or "ok", lambda n: None)
check("Spool.flush: one without a channel calls post(text) alone (an older post's callers keep working)", len(one) == 3)

# hl's audit line, byte for byte in its documented format (event, id, from, role, target, method, path, status)
os.environ.update(HL_RESTRICTED="1", HL_ROLE="claude", SSH_CONNECTION="198.51.100.33 5 6 7", HL_AUDIT_FILE=os.path.join(T, "hl.log"), HOME=T)
sys.path.insert(0, "tests"); import labgatecore
import stubhttp
hl = labgatecore.load(stubhttp.install(os.path.join(T, "gw-load"), {}), "hl")   # an install of its own, the tests' labgate.yaml beside it
i = hl.audit("call", target="hass", method="POST", path="/api/x y", status="start")
check("hl.audit: the documented line (event id from role target method path status)",
      open(os.path.join(T, "hl.log")).read() == f"event=call id={i} from=198.51.100.33 role=claude target=hass method=POST path=/api/x_y status=start\n"
      and hl._LOGGED and i.startswith(f"{hl.GW}-"))
del os.environ["HL_RESTRICTED"]; hl._LOGGED = False
check("hl.audit: outside a gateway, nothing and no id", hl.audit("call") == "" and not hl._LOGGED)
# notify: none end to end: a write, an admin call and setkey's start line are marked unnotified, nothing posted
# or spooled; with slack (ours) the same lines are as before
import contextlib, io, types
from labgate import certs, cli, keys, policy, secrets, sshkeys
LOG = os.path.join(T, "hl.log")
sent = []
hl.post = lambda text, webhook=None: sent.append(text) or True
policy.SPOOL_DIR, policy.TRIES_DIR = os.path.join(T, "u-spool"), os.path.join(T, "u-tries")
policy.GROUP_FILE = os.path.join(T, "u-group.json")
os.environ.update(HL_RESTRICTED="1", HL_ROLE="claude")
def last_line():
    return open(LOG).read().splitlines()[-1]
hl.NOTIFIER = "slack"   # the tests' labgate.yaml has notify: none; this block starts from slack
check("notify: slack: notifying(), no reason", policy.notifying() and policy.unnotified() == "")
check("slack_text: a client's text is cut at 2000 characters, then escaped", policy.slack_text("<" * 2001)
      == "&lt;" * 2000 + "…" and policy.slack_text("<" * 2000) == "&lt;" * 2000)
hl.NOTIFIER = "none"
policy.NOTICE_SINK = os.path.join(T, "notice.log")   # every notice in this block goes here, never the host's journal
check("notify: none: notifying() False, unnotified() the reason",
      not policy.notifying() and policy.unnotified() == "unnotified")
policy.announce_call("pve", "POST", "/api2/json/nodes/pve-8/qemu/120/status/start")
check("notify: none: a write's start line is marked reason=unnotified",
      last_line().endswith("role=claude target=pve method=POST path=/api2/json/nodes/pve-8/qemu/120/status/start "
                           "reason=unnotified status=start"))
n = len(open(LOG).read().splitlines())
policy.announce_call("pve", "GET", "/api2/json/nodes")
check("notify: none: a read writes no line", len(open(LOG).read().splitlines()) == n)
os.environ["HL_ROLE"] = "admin"
policy.announce_call("udm", "PUT", "/x")
check("notify: none: an admin call's start line too",
      last_line().endswith("role=admin target=udm method=PUT path=/x reason=unnotified status=start"))
keys._key_start("setkey", "AUDIT_TEST")   # would sys.exit if it refused for want of Slack
check("notify: none: setkey goes ahead, its start line marked",
      last_line().endswith("role=admin target=AUDIT_TEST reason=unnotified status=start")
      and "event=setkey" in last_line())
policy.post_refusal("setkey-not-admin", "id-1")
def only_budgets():   # the write budget still counts with notify: none, in the grouping file; nothing else there
    return not os.path.exists(policy.GROUP_FILE) or all(k.startswith("budget:") for k in json.load(open(policy.GROUP_FILE)))
check("notify: none: nothing posted, spooled or grouped (the file holds write budgets only)",
      sent == [] and not any(os.path.exists(p) for p in (policy.SPOOL_DIR, policy.TRIES_DIR)) and only_budgets())
check("notify: none: post_or_spool and grouped say unnotified (never lost, so no unreported line)",
      policy.post_or_spool("x") == "unnotified" and policy.grouped("write", "y") == "unnotified"
      and "event=unreported" not in open(LOG).read())
cli.slack_flush()
check("notify: none: --slack-flush posts nothing", sent == [])
secrets.source_check, certs.cert_statuses = (lambda env: []), (lambda env, now: [])
if policy.PLUGINS is None:
    policy.PLUGINS = types.SimpleNamespace(check_lines=[], left_out={})
out = io.StringIO()
with contextlib.redirect_stdout(out):
    cli.check({}, {})
check("notify: none: check says nobody is alerted", out.getvalue().startswith("notify: none: nothing is posted"))
check("notify: none: check says where the warnings go instead", "warnings are 'notice:' lines in the journal"
      in out.getvalue().splitlines()[0], out.getvalue())
# Under none, the warnings that exist only as posts go to the journal at NOTICE, one line, not in the audit format
open(policy.NOTICE_SINK, "w").close()
certs.CERT_FILE = os.path.join(T, "u-certs.json")
certs.cert_statuses = lambda env, now: [("problem", "pve-8.example.org:8006: 3 days left"),
                                        ("problem", "udm.example.org:443: <@U1> `x`")]
audit_before = open(LOG).read()
os.environ["HL_TEST_NOW"] = str(int(time.time()) // 86400 * 86400 + 86400 - 3600)   # 23:00 UTC, past CERT_HOUR at +01:00
certs.CERT_HOUR = 0
certs.cert_flush()
del os.environ["HL_TEST_NOW"]
notes = open(policy.NOTICE_SINK).read().splitlines() if os.path.exists(policy.NOTICE_SINK) else []
check("notify: none: a certificate warning is one journal notice", len(notes) == 1 and notes[0].startswith(
      "notice: :lock: ") and "pve-8.example.org:8006: 3 days left | udm.example.org:443: &lt;@U1&gt; 'x'" in notes[0])
check("notify: none: the notice isn't an audit line, and nothing posted or spooled",
      open(LOG).read() == audit_before and not notes[0].startswith("event=") and sent == []
      and not os.path.exists(policy.SPOOL_DIR))
policy.journal_notice("a\x1bb" + "y" * 3000)
long = open(policy.NOTICE_SINK).read().splitlines()[-1]
check("journal_notice: controls made _, cut at NOTICE_MAX", long.startswith("notice: a_b") and len(long) == policy.NOTICE_MAX)
hl.NOTIFIER = "slack"; n_notes = len(open(policy.NOTICE_SINK).read().splitlines())
policy.post_or_spool("with slack")
check("notify: slack: post_or_spool writes no notice", len(open(policy.NOTICE_SINK).read().splitlines()) == n_notes
      and sent[-1:] == ["with slack"])
hl.NOTIFIER = "none"; sent.clear(); open(policy.NOTICE_SINK, "w").close()
# A whole setkey and delkey under none: both start lines marked, each end (_key_end) logged, nothing posted
# or spooled, no unreported line, and the change made (a terminal and the typed answers faked). Slack is down here, so
# a start that still tried to post first (fail closed) refuses, and the checks below say so
import builtins, getpass
from labgate import gateway
gateway.SECRETS = os.path.join(T, "keys", "secrets.env")
secrets.SETKEY_KEYS_FILE = os.path.join(T, "no-setkey-keys")
tty, ask, up, pw = sys.stdin.isatty, builtins.input, hl.post, getpass.getpass
sys.stdin.isatty, getpass.getpass = (lambda: True), (lambda prompt="": "VAL-867")
builtins.input = lambda prompt="": "NONE_867"
hl.post = lambda text, webhook=None: (sent.append(text), False)[1]
n, failed_before = len(open(LOG).read().splitlines()), fails
rs = rd = after_set = after_del = None
try:
    with contextlib.redirect_stdout(io.StringIO()):
        rs = keys.setkey("NONE_867"); after_set = open(gateway.SECRETS).read()
        rd = keys.delkey("NONE_867"); after_del = open(gateway.SECRETS).read()
except SystemExit as e:
    print("     refused:", policy.exit_text(e))
finally:
    sys.stdin.isatty, builtins.input, hl.post, getpass.getpass = tty, ask, up, pw
new = open(LOG).read().splitlines()[n:]
def key_line(cmd, end):
    return [l for l in new if l.startswith(f"event={cmd} ") and l.endswith(end)]
check("notify: none: setkey and delkey go ahead, both start lines marked",
      all(len(key_line(c, "role=admin target=NONE_867 reason=unnotified status=start")) == 1
          for c in ("setkey", "delkey")))
check("notify: none: setkey and delkey each log their end (saved, removed; no reason on the end lines)",
      len(key_line("setkey", "role=admin target=NONE_867 status=saved")) == 1
      and len(key_line("delkey", "role=admin target=NONE_867 status=removed")) == 1)
check("notify: none: setkey and delkey made the change", (rs, rd) == (0, 0) and "NONE_867=VAL-867" in after_set
      and "NONE_867" not in after_del)
check("notify: none: their runs posted and spooled nothing, and wrote no unreported line",
      sent == [] and not any(os.path.exists(p) for p in (policy.SPOOL_DIR, policy.TRIES_DIR)) and only_budgets()
      and not any("event=unreported" in l for l in new))
ends = [l for l in open(policy.NOTICE_SINK).read().splitlines() if "NONE_867" in l]
check("notify: none: setkey's and delkey's end posts are journal notices too",
      len(ends) == 2 and all(l.startswith("notice: ") and "VAL-867" not in l for l in ends))
if fails > failed_before:
    print("     lines:", new)
# keys.store (the guided installer's setkey, the value given): no terminal; setkey's name checks, lock and lines; a
# refused name or an empty value leaves secrets.env as it was
def store_try(name, value):
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return keys.store(name, value)
    except SystemExit as e:
        return policy.exit_text(e) or "refused"
n = len(open(LOG).read().splitlines())
r = store_try("STORE_868", "  val-868 \n")
before = open(gateway.SECRETS).read()
new = open(LOG).read().splitlines()[n:]
check("store: stored with no terminal, trimmed, its length returned, start and saved lines, never the value",
      r == 7 and "STORE_868=val-868\n" in before and len(key_line("setkey", "target=STORE_868 status=saved")) == 1
      and len(key_line("setkey", "target=STORE_868 reason=unnotified status=start")) == 1
      and not any("val-868" in l for l in new) and "val-868" not in open(policy.NOTICE_SINK).read())
why = {"SLACK_HOOK": "no Slack credential", "DEV_URL": "device URLs live in", "bad name": "key names are A-Z",
       "lower": "key names are A-Z"}
refusals = {k: store_try(k, "v") for k in why}
refusals["STORE_869"] = store_try("STORE_869", " \n"); why["STORE_869"] = "no value given"
ok = all(isinstance(r, str) and why[k] in r for k, r in refusals.items())
check("store: a SLACK, _URL or malformed name, or an empty value, refused for that reason and nothing changed",
      ok and open(gateway.SECRETS).read() == before)
if not ok:
    print("     results:", refusals)
open(secrets.SETKEY_KEYS_FILE, "w").write("OTHER_870\n")
r = store_try("STORE_868", "changed")
os.remove(secrets.SETKEY_KEYS_FILE)
check("store: a setkey-keys file without the name refuses it, unchanged",
      isinstance(r, str) and "setkey-keys" in r and open(gateway.SECRETS).read() == before)
# Not through labgate-ssh (HL_RESTRICTED unset), as the installer calls it: the same name checks, and stored
restricted = os.environ.pop("HL_RESTRICTED")
n = len(open(LOG).read().splitlines())
try:
    r, slack = store_try("STORE_871", "val-871"), store_try("SLACK_871", "v")
finally:
    os.environ["HL_RESTRICTED"] = restricted
new = open(LOG).read().splitlines()[n:]
check("store, not through labgate-ssh: stored, a SLACK name still refused, no setkey audit line",
      r == 7 and "STORE_871=val-871" in open(gateway.SECRETS).read() and isinstance(slack, str)
      and "no Slack credential" in slack and "SLACK_871" not in open(gateway.SECRETS).read()
      and not any(l.startswith("event=setkey ") for l in new))
hl.NOTIFIER = "slack"
out = io.StringIO()
with contextlib.redirect_stdout(out):
    cli.check({}, {})
check("notify: slack: check has no such line", "notify: none:" not in out.getvalue())
key_lines, sshkeys.key_lines = sshkeys.key_lines, lambda: ["ssh keys to replace: x"]
out = io.StringIO()
with contextlib.redirect_stdout(out):
    cli.check({}, {})
sshkeys.key_lines = key_lines
check("check ends with the SSH keys to replace", out.getvalue().endswith("\nssh keys to replace: x\n")
      or out.getvalue() == "ssh keys to replace: x\n", out.getvalue())
os.environ["HL_ROLE"] = "claude"
policy.GROUP_FILE = os.path.join(T, "u-group2.json")
policy.announce_call("pve", "POST", "/api2/json/nodes/pve-8/qemu/120/status/stop")
check("notify: slack: the write's line has no reason (as before) and it's posted",
      last_line().endswith("path=/api2/json/nodes/pve-8/qemu/120/status/stop status=start")
      and "reason=" not in last_line()
      and len(sent) == 1 and "status/stop" in sent[0])

# The routine channel end to end: writes and admin calls to the routine webhook, refusals and
# everything else to the alerts one; no routine webhook, or one holding none: the alerts one; a spooled routine post
# goes to the routine webhook late; and the instance's own write budget
hooked = []
def hpost(text, webhook=None):
    hooked.append((text.split(" ", 1)[0], webhook))
    hooked_text.append(text)
    if webhook == routine and not os.path.exists(routine + ".valid"):
        return False   # the routine webhook doesn't take it (a file holding none, revoked, the routine channel down)
    return slack_up[0]
hooked_text = []
slack_up = [True]
routine = os.path.join(T, "slack-webhook-routine")
open(routine, "w").write("x\n"); open(routine + ".valid", "w").close()
hl.post, hl.ROUTINE_WEBHOOK_FILE = hpost, routine
policy.GROUP_FILE, policy.SPOOL_DIR, policy.TRIES_DIR = (os.path.join(T, n) for n in ("r-group.json", "r-spool", "r-tries"))
os.environ["HL_ROLE"] = "claude"
policy.announce_call("pve", "POST", "/r1")
policy.post_refusal("not-allowed", "id-r1", "pve")
os.environ["HL_ROLE"] = "admin"
policy.announce_call("udm", "PUT", "/r2")
policy.post_or_spool(":warning: r3")
check("routine: a write (✏️) and an admin call (👤) go to the routine webhook, a refusal (⛔) and a warning to the alerts one",
      hooked == [(":pencil2:", routine), (":no_entry:", None), (":bust_in_silhouette:", routine), (":warning:", None)])
os.environ["HL_ROLE"] = "claude"
for f in ("r-group.json",):
    os.unlink(os.path.join(T, f))
hooked.clear(); os.unlink(routine + ".valid")
policy.announce_call("pve", "POST", "/r4")
check("routine: a routine webhook that doesn't take it (holds none, revoked, down): the alerts one instead, marked",
      hooked == [(":pencil2:", routine), (":pencil2:", None)] and "/r4" in hooked_text[-1]
      and f"{hl.ROUTINE_LABEL} didn't take this post" in hooked_text[-1] and "didn't take" not in hooked_text[-2]
      and not os.path.exists(policy.SPOOL_DIR))
os.unlink(os.path.join(T, "r-group.json")); hooked.clear(); os.unlink(routine)
policy.announce_call("pve", "POST", "/r5")
check("routine: no routine webhook file (none installed): the write posts to the alerts one, never lost",
      hooked == [(":pencil2:", None)] and not os.path.exists(policy.SPOOL_DIR))
hl.ROUTINE_WEBHOOK_FILE = None; os.unlink(os.path.join(T, "r-group.json")); hooked.clear()
policy.announce_call("pve", "POST", "/r6")
check("routine: none set in labgate.yaml: the alerts one too", hooked == [(":pencil2:", None)])
hl.ROUTINE_WEBHOOK_FILE = routine
open(routine, "w").write("x\n"); open(routine + ".valid", "w").close()
os.unlink(os.path.join(T, "r-group.json")); hooked.clear(); slack_up[0] = False
policy.announce_call("pve", "POST", "/r7")
policy.post_refusal("not-allowed", "id-r7", "pve")
check("routine: Slack down: the write tried both webhooks, then the write and the refusal spooled, the write's with "
      "its channel and its own text (no mark)",
      hooked == [(":pencil2:", routine), (":pencil2:", None), (":no_entry:", None)]
      and sorted(n.partition(".")[2] for n in os.listdir(policy.SPOOL_DIR)) == ["", "routine"]
      and all("didn't take" not in open(os.path.join(policy.SPOOL_DIR, n)).read() for n in os.listdir(policy.SPOOL_DIR)))
hooked.clear(); slack_up[0] = True
policy._notifier().spool.flush(policy._post_result, lambda n: None)
check("routine: sent late, the write to the routine webhook and the refusal to the alerts one",
      sorted(hooked, key=str) == sorted([(":hourglass:", routine), (":hourglass:", None)], key=str)
      and os.listdir(policy.SPOOL_DIR) == [])
os.unlink(routine)
slack_up[0] = False; os.unlink(os.path.join(T, "r-group.json")); hooked.clear()
policy.announce_call("pve", "POST", "/r8")
slack_up[0] = True; hooked.clear()
policy._notifier().spool.flush(policy._post_result, lambda n: None)
check("routine: a spooled routine post whose webhook has gone since goes to the alerts one late",
      hooked == [(":hourglass:", None)] and os.listdir(policy.SPOOL_DIR) == [])
open(routine, "w").write("x\n")   # there, but it won't take posts (no .valid): revoked, or the routine channel down
if os.path.exists(routine + ".valid"):
    os.unlink(routine + ".valid")
slack_up[0] = False; os.unlink(os.path.join(T, "r-group.json"))
policy.announce_call("pve", "POST", "/r9")
slack_up[0] = True; hooked.clear()
policy._notifier().spool.flush(policy._post_result, lambda n: None)
check("routine: a spooled routine post the routine webhook won't take goes to the alerts one late, never holding "
      "up the spool", hooked == [(":hourglass:", routine), (":hourglass:", None)] and os.listdir(policy.SPOOL_DIR) == [])
os.unlink(routine)
check("routine: the kinds are writes and admin calls; refusals and plugins' kinds aren't",
      policy.ROUTINE_KINDS == {"write", "admin"} and "refused" not in policy.ROUTINE_KINDS)

# The instance's write budget: its file over labgate.yaml's value; no file or a bad one: labgate.yaml's
from labgate import config as lgconfig, gateway
check("budget: labgate.yaml's (the tests') is 30, the default too",
      gateway.CFG.max_writes_per_window == 30 and lgconfig.DEFAULTS["max_writes_per_window"] == 30)
check("budget: the file is beside labgate.yaml", gateway.MAX_WRITES_FILE == os.path.join(gateway.INSTALL, "max-writes-per-window"))
mw = os.path.join(T, "max-writes")
gateway.MAX_WRITES_FILE = mw
check("budget: no file: labgate.yaml's", gateway._max_writes() == 30)
for text, want in (("25\n", 25), ("0\n", 0), ("999", 999), ("1000\n", 30), ("abc\n", 30), ("", 30),
                   ("12\n13\n", 30), ("-1\n", 30), ("07\n", 30), (" 5\n", 30)):
    open(mw, "w").write(text)
    check(f"budget: a file holding {text!r}: {want}", gateway._max_writes() == want)
os.unlink(mw); os.mkdir(mw)
check("budget: a file that can't be read (a directory): labgate.yaml's", gateway._max_writes() == 30)

# secrets.env's mode is checked on the file that was opened; one that can't be opened is one plain line
sf = os.path.join(T, "mode-secrets.env")
def loaded(mode):
    os.chmod(sf, mode)
    try:
        return dict(secrets.load_env(sf))
    except SystemExit as e:
        return str(e)
with open(sf, "w") as fh: fh.write("# a comment\n%s='%s'\n" % ("FIRST", "one"))
check("secrets.env with mode 600 is read", loaded(0o600) == {"FIRST": "one"})
for m in (0o640, 0o604, 0o620):
    check(f"secrets.env with mode {m:o}: refused, naming the file that was read", loaded(m) == f"labgate-api: {sf} must be chmod 600", loaded(m))
os.unlink(sf)
check("no secrets.env: no keys", dict(secrets.load_env(sf)) == {})
os.mkdir(sf)
check("a directory in its place: one line naming it and what to fix, no traceback", loaded(0o700) ==
      f"labgate-api: {sf} can't be read (IsADirectoryError): it must be a file of its user's, chmod 600", loaded(0o700))
os.rmdir(sf)
# A file this user can't open: root can open any, so as root (CI) it's tried as nobody
import pwd, warnings
open(sf, "w").close()
as_root = os.geteuid() == 0
if as_root:
    nobody = pwd.getpwnam("nobody").pw_uid
    os.chmod(T, 0o755); os.chown(sf, nobody, -1); os.seteuid(nobody)
try:
    got = loaded(0o000)
finally:
    if as_root:
        os.seteuid(0)
check("a file this user can't open: the same", "can't be read (PermissionError)" in str(got), got)
os.unlink(sf)

# Quotes around a value: a pair is dropped, one alone is part of the value
for text, want in (('"abc"', "abc"), ("'abc'", "abc"), ("abc", "abc"), ("  ' a b '  ", " a b "), ('""', ""), ("''", ""),
                   ('"\'abc\'"', "abc"), ("'\"abc\"'", '"abc"'), ('""abc""', "abc"),   # as before
                   ('abc"', 'abc"'), ("'abc", "'abc"), ('"abc\'', '"abc\''), ('"', '"'), ("it's", "it's"), ("", "")):
    with open(sf, "w") as fh: fh.write(f"FIRST={text}\n")
    check(f"secrets.env: the value {text!r} is read as {want!r}", loaded(0o600) == {"FIRST": want}, loaded(0o600))
with open(sf, "w") as fh: fh.write("FIRST='op://vault/item/field\n")
check("secrets.env: a reference with a stray quote is still refused", "holds a reference" in str(loaded(0o600)), loaded(0o600))
os.unlink(sf)

# setkey-keys: a list too long to read whole gives no name, never one cut short
names_file = os.path.join(T, "setkey-keys")
secrets.SETKEY_KEYS_FILE = names_file
def names_of(text):
    with open(names_file, "w") as fh: fh.write(text)
    return secrets.setkey_names()
fill = "X\n" * ((secrets.SETKEY_KEYS_MAX - 8) // 2)
check("setkey-keys: a list of exactly the most characters is read whole", names_of(fill + "PVE_KEY\n")
      == {"X", "PVE_KEY"})
check("setkey-keys: one over it gives no name", names_of(fill + "PVE_KEY_TWO\n") == set())

# keys: secrets.env is closed once read, and the directory made for it is its user's alone
gateway.SECRETS = os.path.join(T, "made", "secrets.env")
old = os.umask(0o022)
tmp = keys._stage(["FIRST=one"])
os.umask(old)
check("a secrets directory setkey makes is 0700", os.stat(os.path.dirname(gateway.SECRETS)).st_mode & 0o777 == 0o700)
os.rename(tmp, gateway.SECRETS)
with warnings.catch_warnings(record=True) as seen:
    warnings.simplefilter("always")
    lines = keys._read_secrets()
check("reading secrets.env to change it leaves no file open", lines == ["FIRST=one"] and not seen,
      [str(w.message) for w in seen])

# init's URL question takes what labgate.yaml does
from labgate import setup
def asked(url):
    try:
        return setup._urls(False)(url)
    except ValueError as e:
        return str(e)
check("init: a URL with a port over 65535 is asked again", "optional :port" in asked("https://device.example.com:99999")
      and asked("https://device.example.com:8006") == "https://device.example.com:8006", asked("https://device.example.com:99999"))

# websocket: a header can't add another to the upgrade
from urllib.parse import urlparse
from labgate import help as helpdoc
from labgate import websocket
class Wire:
    sent = b""
    def sendall(self, data): self.sent += data
for value in ("a\r\nX-Other: b", "a\nX-Other: b", "a\r"):
    ws = websocket.Socket.__new__(websocket.Socket)
    ws.sock, ws.deadline, ws.buf = Wire(), None, b""
    try:
        ws._upgrade(urlparse("https://device.example.com/feed"), {"X-API-KEY": value})
        got = "sent"
    except ValueError as e:
        got = str(e)
    check(f"websocket: a line break in a header ({value!r}): refused, nothing sent", "line break" in got
          and ws.sock.sent == b"", (got, ws.sock.sent))

# help --json: a denied segment holds for read_encoded's GETs too, as is_read has it
from labgate.targets import Target
ENC = r"/a%5C/[a-z]+"
policy.TARGETS["enc"] = Target(base=None, auth=None, ctx=None, probe=None, get_denied=("dl",),
                               read_encoded=(ENC,))
rules = [r for r in helpdoc.default_access(policy.TARGETS["enc"], "agent")["reads"] if r["path"] == ENC]
check("help: read_encoded's GET rule has the denied segments, its HEAD rule none", rules == [
      {"methods": ["GET"], "deny_segments": ["dl"], "path": ENC}, {"methods": ["HEAD"], "path": ENC}]
      and not policy.is_read("enc", "GET", "/a%5C/dl") and policy.is_read("enc", "HEAD", "/a%5C/dl")
      and policy.is_read("enc", "GET", "/a%5C/log"), rules)
del policy.TARGETS["enc"]

# docs/slack.md's table of the refusals that post: the core's SECURITY_REFUSALS, no more and no fewer
page = open(os.path.join(os.path.dirname(sys.argv[1]), "docs", "slack.md"), encoding="utf-8").read()
rows = page.split("\n### Security refusals\n", 1)[1].split("\n## ", 1)[0].splitlines()
listed = sorted(w for r in rows if r.startswith("| `") for w in r.split("|")[1].replace("`", "").replace(",", " ").split())
check("docs/slack.md lists every refusal that posts, once each", listed == sorted(policy.SECURITY_REFUSALS),
      sorted(set(listed) ^ policy.SECURITY_REFUSALS))

print("All labgate common checks passed" if not fails else f"{fails} labgate common check(s) failed")
sys.exit(1 if fails else 0)
PY
