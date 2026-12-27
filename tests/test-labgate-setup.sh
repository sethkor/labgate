#!/usr/bin/env bash
# labgate's gateway-only admin commands, through
# hl installed on its own (tests/stubhttp.py's Gateway): `init` asks on a terminal (a pty here), writes a
# labgate.yaml that loads, read-only (0444), never through a link, nothing without a terminal or a usable answer; run
# again it changes only the lines whose answers changed, once told yes, and keeps the old file (tests/test_edit.py has
# the layouts); `allow suggest` on a fixture journal prints a writes: block that loads back and allows exactly the
# writes the journal saw sent, or a preset that covers them and says what it allows (installed on a gateway,
# against a stub device: those go, others are refused; udm
# backup as the call it sends; a ws type and a literal {x} never a rule); both refused (setup-not-local) from every
# SSH role, admin's key included, and with's LABGATE_RESTRICTED. No network beyond 127.0.0.1. Needs
# python3-yaml and openssl.
# Run: tests/test-labgate-setup.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
timeout 600 python3 -I - "$PWD/tests" "$PWD/lib" "$T" <<'PY'
import os, pty, stat, subprocess, sys
sys.dont_write_bytecode = True
TESTS, LIB, T = sys.argv[1:4]
sys.path.insert(0, TESTS)
sys.path.insert(0, LIB)
import stubhttp
from labgate import config, writes
from labgate.targets import home_assistant
fails = 0
def check(name, cond, got=None):
    global fails
    print(("ok   " if cond else "FAIL ") + name + ("" if cond or got is None else f"\n     got: {str(got)[:600]}"))
    fails += 0 if cond else 1

def audit_has(audit, *fields):
    return any(all(f in line.split() for f in fields) for line in audit.splitlines())

LOCAL = {"HL_RESTRICTED": "", "HL_ROLE": ""}   # on the gateway itself: no labgate-ssh
SECRETS = {"PVE_TOKEN_ID": "agent@pve!t", "PVE_TOKEN_SECRET": "s-pve", "HASS_TOKEN": "tok-hass"}
stub = stubhttp.Stub().start()
for m in ("POST", "PUT", "DELETE"):
    stub.answer(m, r"/api2/json/.*", body={"data": None})
stub.answer("GET", r"/api2/json/version", body={"data": {"version": "9.1"}})
stub.answer("POST", r"/api/services/.*", body=[])
stub.answer("DELETE", r"/api/states/.*", body={})   # hass: hl DELETE /states/… (its API root is /api)
stub.ws(lambda m: {"id": m.get("id"), "type": "result", "success": True, "result": []})
URL = stub.url
n = 0
def gateway(targets, plugins=False):
    global n
    n += 1
    return stubhttp.Gateway(os.path.join(T, f"gw{n}"), f"gateway: {{name: gw}}\nnotify: none\ntargets:\n{targets}",
                            SECRETS, plugins=plugins)

def init_pty(gw, answers, *args, env=None):
    """hl init on a terminal (a pty), the answers typed one per line: (rc, what the terminal showed, stderr)."""
    m, s = pty.openpty()
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": gw.home, "LANG": "C.UTF-8", **(env or {})}
    p = subprocess.Popen([sys.executable, "-I", os.path.join(gw.dir, "labgate-api"), "init", *args], stdin=s, stdout=s,
                         stderr=subprocess.PIPE, env=e)
    os.close(s)
    os.write(m, "".join(a + "\n" for a in answers).encode())
    shown = b""
    while True:
        try:
            d = os.read(m, 4096)
        except OSError:   # EIO once the child has closed the terminal
            break
        if not d:
            break
        shown += d
    os.close(m)
    rc = p.wait(timeout=60)
    return rc, shown.decode(errors="replace"), p.stderr.read().decode()

# --- refused from every SSH role, before anything else ----------------------------------------------------------------
# with the plugins, so their roles (vm, probe and scoped, from the tests' demo plugin) exist; the core's are agent (the caller)
# and admin
gw = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}'], writes: open}}\n", plugins=True)
fixture = os.path.join(T, "journal.txt")
open(fixture, "w").write("")
for role in ("agent", "admin", "vm", "probe", "scoped"):
    out_file = os.path.join(T, f"init-{role}.yaml")
    rc, out, err, audit = gw.run("init", "--out", out_file, role=role)
    check(f"init refused from role {role} (setup-not-local), nothing written",
          rc == 3 and "not over ssh" in err and audit_has(audit, "event=refused", "reason=setup-not-local")
          and not os.path.exists(out_file), (rc, err, audit))
    rc, out, err, audit = gw.run("allow", "suggest", "pve", "--since", "2026-11-01", "--journal-file", fixture,
                                 role=role)
    check(f"allow suggest refused from role {role} (setup-not-local), nothing printed",
          rc == 3 and out == "" and audit_has(audit, "event=refused", "reason=setup-not-local"), (rc, out, err, audit))
rc, out, err, audit = gw.run("init", role="nobody")
check("an unknown role is refused as unknown-role first", rc == 3 and audit_has(audit, "reason=unknown-role"),
      (rc, err, audit))
bare = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}']}}\n")
rc, out, err, audit = bare.run("allow", "suggest", "pve", "--since", "today", role="vm")
check("without its plugin, role vm is unknown-role first (before setup-not-local)",
      rc == 3 and audit_has(audit, "reason=unknown-role") and not audit_has(audit, "reason=setup-not-local"),
      (rc, err, audit))
out_file = os.path.join(T, "init-labgate.yaml")
rc, out, err, audit = gw.run("init", "--out", out_file, env={"HL_RESTRICTED": "", "LABGATE_RESTRICTED": "1"})
check("init refused with only LABGATE_RESTRICTED set ('s name: either counts), and audited",
      rc == 3 and "not over ssh" in err and not os.path.exists(out_file)
      and audit_has(audit, "event=refused", "reason=setup-not-local"), (rc, err, audit))
rc, out, err, audit = gw.run("allow", "suggest", "pve", "--since", "today", "--journal-file", fixture,
                             env={"HL_RESTRICTED": "", "LABGATE_RESTRICTED": "1"})
check("allow refused with only LABGATE_RESTRICTED set, and audited",
      rc == 3 and out == "" and audit_has(audit, "event=refused", "reason=setup-not-local"), (rc, out, err, audit))

# --- init --------------------------------------------------------------------------------------------------------
ig = gateway("")
os.unlink(ig.config)   # a new gateway: no labgate.yaml yet (every other call refuses: bad-config)
answers = ["Bad Name", "gw2", "", "slack", "/etc/gw/slack-webhook",
           "pve", "proxmox-ve", "https://a.example:8006, https://b.example:8006", "open",
           "check",   # one of hl's words: asked again
           # once its type is known: its key would be MAIL_RELAY_API_KEY, under the mail plugin's MAIL_, then one
           # with SLACK in its key: each target asked again
           "mail-relay", "unifi-protect", "https://m.example", "",
           "slack-bot", "unifi-protect", "https://s.example", "",
           "unifi-network", "", "https://udm.example", "", "",
           ""]
rc, shown, err = init_pty(ig, answers)
check("init on a terminal: written", rc == 0 and "written (read-only, 0444): 2 target(s)" in shown, (rc, shown, err))
check("init: a bad answer is said and asked again (a bad name, one of labgate-api's words, a plugin's secret)",
      "2 to 16 lower-case letters" in err and "check is one of labgate-api's own words" in err
      and "would be MAIL_RELAY_API_KEY, a plugin's secret" in err and "SLACK_BOT_API_KEY, which isn't a device key"
      in err and err.count("that target again") == 2, err)
st = os.lstat(ig.config) if os.path.exists(ig.config) else None
check("init: labgate.yaml is a regular file, mode 0444", st is not None and stat.S_ISREG(st.st_mode)
      and stat.S_IMODE(st.st_mode) == 0o444, st and oct(st.st_mode))
try:
    cfg = config.load(ig.config, os.getuid(), later=True)
    check("init: the file loads", True)
    check("init: its answers", list(cfg.targets) == ["pve", "unifi-network"] and cfg.notifier == "slack"
          and cfg.targets["pve"].writes == "open" and cfg.targets["unifi-network"].writes is None
          and cfg.targets["unifi-network"].site == "default", vars(cfg))
except config.ConfigError as e:
    check("init: the file loads", False, e)
p = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from labgate import "
                    "gateway; print(gateway.CONFIG_ERROR, gateway.CFG.caller_role)", os.path.join(ig.dir, "lib")],
                   capture_output=True, text=True, env={"PATH": os.environ.get("PATH", ""), "HOME": ig.home})
check("init: the gateway loads it as its labgate.yaml (no CONFIG_ERROR; caller role the default)",
      p.stdout.strip() == "None agent", (p.stdout, p.stderr))
check("init: says what's next, the setkey commands with their key names, then check",
      "ssh -t gw2-admin setkey PVE_TOKEN_ID" in shown and "setkey PVE_TOKEN_SECRET" in shown
      and "setkey UNIFI_NETWORK_API_KEY" in shown and "ssh gw2 check" in shown, shown)
other = os.path.join(T, "other.yaml")
rc, out, err, audit = ig.run("init", "--out", other, env=LOCAL)
check("init without a terminal refused, nothing written", rc == 1 and "terminal" in err and not os.path.exists(other),
      (rc, err))
rc, shown, err = init_pty(ig, ["X", "Y", "Z"], "--out", other)
check("init: three bad answers stop it, nothing written",
      rc == 1 and "nothing written" in err and not os.path.exists(other), (rc, err))
rc, shown, err = init_pty(ig, ["gw4", "", "none", ""], "--out", other)
st = os.lstat(other) if os.path.exists(other) else None
check("init --out: a gateway with no targets and notify: none, 0444",
      rc == 0 and st is not None and stat.S_IMODE(st.st_mode) == 0o444
      and "notify: none" in open(other).read(), (rc, shown, err))
access = os.path.join(T, "access.yaml")
pin = ":".join(["AB"] * 32)
rc, shown, err = init_pty(ig, ["gw5", "", "none", "door", "unifi-access", "https://access.example:12445",
                               "not-a-pin", pin, "", ""], "--out", access)
try:
    door = config.load(access, os.getuid(), later=True).targets["door"]
    check("init: unifi-access asks its certificate pin (a bad one asked again) and writes it",
          rc == 0 and "64 hex digits" in err and door.cert_sha256 == "ab" * 32, (rc, err, door.cert_sha256))
except (config.ConfigError, KeyError) as e:
    check("init: unifi-access asks its certificate pin (a bad one asked again) and writes it", False, (rc, err, e))
for answer, want in ((pin, "ab" * 32), ("", None)):
    frig = os.path.join(T, f"frigate-{len(answer)}.yaml")
    rc, shown, err = init_pty(ig, ["gw6", "", "none", "frigate", "", "https://frigate.example:8971", answer, "", ""],
                              "--out", frig)
    try:
        got = config.load(frig, os.getuid(), later=True).targets["frigate"].cert_sha256
    except (config.ConfigError, KeyError) as e:
        got = e
    check(f"init: frigate's certificate pin is optional ({'given' if answer else 'left out'}), its two keys said",
          rc == 0 and got == want and "setkey FRIGATE_USERNAME" in shown and "setkey FRIGATE_PASSWORD" in shown,
          (rc, err, got, shown))
check("init: no temporary file left", not any(".init-" in f for f in os.listdir(T) + os.listdir(ig.dir)),
      os.listdir(T))
rc, out, err, audit = ig.run("init", "--out", other, "extra", env=LOCAL)
check("init: other words are usage (2)", rc == 2 and "usage: labgate-api init" in err, (rc, err))
for what, dest in (("a symlink", os.path.join(T, "real.yaml")), ("a dangling symlink", os.path.join(T, "nowhere"))):
    if what == "a symlink":
        open(dest, "w").write("x\n")
    link = os.path.join(T, f"link-{len(what)}.yaml")
    os.symlink(dest, link)
    rc, shown, err = init_pty(ig, ["gw5", "", "none", ""], "--out", link)
    check(f"init: --out at {what} refused, nothing written through it",
          rc == 1 and "is there already" in err and os.path.islink(link)
          and (open(dest).read() == "x\n" if what == "a symlink" else not os.path.exists(dest)), (rc, err))

# --- init again: a file that's there -------------------------------------------------------------------------------
MINE = """# my gateway
gateway:
  name: gw   # short
  max_listeners: 1

NOTIFY
secret_sources:
  vault: {command: [/usr/bin/vault, '{ref}'], token: VAULT_TOKEN}

targets:
  pve:   # the cluster
    type: proxmox-ve
    url: ['URL']
    writes:
      # only snapshots
      rules:
        - "DELETE /nodes/{node}/qemu/{vmid}/snapshot/{name}"   # old ones
        - {method: POST, path: "/nodes/{node}/qemu/{vmid}/status/start", roles: [agent]}
  hass:
    type: home-assistant
    url: 'URL'   # by name
    writes: [lights]
    downloads: none
  # the end
""".replace("URL", URL)
NONE = "notify: none   # quiet\n"
SLACK = "notify:\n  slack:\n    webhook_file: /etc/gw/hook   # alerts\n    alerts_label: '#a'\n"
quiet, slack = MINE.replace("NOTIFY\n", NONE), MINE.replace("NOTIFY\n", SLACK)
KEEP = [""] * 7   # its name, role and notifier; pve's URL and writes; hass's

def again(text, answers, *args, mode=0o644, plugins=False, files=None):
    """init on a gateway whose labgate.yaml is text, with files ({path under its directory: text}): (rc, shown, err, the
    gateway, the text now, the files kept)."""
    g = gateway("", plugins=plugins)
    for f, content in (files or {}).items():
        open(os.path.join(g.dir, f), "w").write(content)
        os.chmod(os.path.join(g.dir, f), 0o644)
    open(g.config, "w").write(text)
    os.chmod(g.config, mode)
    rc, shown, err = init_pty(g, answers, *args)
    files = os.listdir(g.dir)
    if any(".yaml.init-" in f for f in files):
        check("init again: no temporary file left", False, files)
    return rc, shown, err, g, open(g.config).read(), [f for f in files if ".before-init-" in f]

def loads(g):
    return config.load(g.config, os.getuid(), later=True)

rc, shown, err, g, now, kept = again(quiet, [*KEEP, ""])
check("init again: Enter throughout leaves the file as it was, byte for byte, and keeps no copy",
      rc == 0 and now == quiet and not kept and "nothing to change" in shown, (rc, shown, err))
check("init again: the settings now are the defaults, a target's rules kept by default",
      "[gw]" in err and f"[{URL}]" in err and "keep: your 2 rules" in err and "keep: your 1 preset" in err
      and err.count("[keep]") == 2, err)
rc, shown, err, g, now, kept = again(slack, [*KEEP, "", ""])
check("init again: the same with Slack, whose webhook file is asked about too",
      rc == 0 and now == slack and not kept and "[/etc/gw/hook]" in err, (rc, shown, err))

pin_line = f"    cert_sha256: {'ab' * 32}\n"
frig = f"notify: none\ntargets:\n  frigate:\n    url: https://frigate.example:8971\n{pin_line}"
rc, shown, err, g, now, kept = again(frig, [""] * 7)   # name, role, notifier; its URL, pin and writes; no new target
check("init again: Enter keeps frigate's pin", rc == 0 and now == frig, (rc, now, err))
rc, shown, err, g, now, kept = again(frig, ["", "", "", "", "none", "", "", "yes"])
check("init again: none takes frigate's pin out, and says so", rc == 0 and now == frig.replace(pin_line, "")
      and "-> no pin" in shown and loads(g).targets["frigate"].cert_sha256 is None, (rc, now, shown, err))

NAS = ["nas", "proxmox-backup", "https://nas.example:8007", ""]
want = '  nas:\n    type: "proxmox-backup"\n    url: "https://nas.example:8007"\n'
for what, text, keep in (("none", quiet, KEEP), ("slack", slack, [*KEEP, ""])):
    rc, shown, err, g, now, kept = again(text, [*keep, *NAS, "", "yes"], mode=0o444)
    added = now[now.index(want):now.index("  # the end")] if want in now else "?"
    check(f"init again: a new target, notifier {what}: only its lines added, comments and rules as they were",
          rc == 0 and want in added and now.replace(added, "") == text, (rc, now, err))
    check(f"init again: a new target, notifier {what}: it loads", list(loads(g).targets) == ["pve", "hass", "nas"])
    check(f"init again: notifier {what}: the old file is kept and said, and the mode is the same", len(kept) == 1
          and open(os.path.join(g.dir, kept[0])).read() == text and stat.S_IMODE(os.stat(g.config).st_mode) == 0o444
          and kept[0] in shown, (kept, shown))
    check(f"init again: notifier {what}: what's next is the new target's keys only",
          "setkey NAS_TOKEN_ID" in shown and "setkey NAS_TOKEN_SECRET" in shown and "setkey PVE" not in shown, shown)
rc, shown, err, g, now, kept = again(quiet, [*NAS, "", "yes"], "--add")
check("init --add: only the new target is asked about", rc == 0 and want in now and "gateway name" not in err,
      (rc, now, err))

rc, shown, err, g, now, kept = again(
    quiet, ["gw9", "", "", "https://a.example, https://b.example", "", "", "absent", "", "yes"])
check("init again: only the lines whose answers changed", rc == 0 and now == quiet.replace(
    "name: gw ", "name: gw9 ").replace(f"['{URL}']", '["https://a.example", "https://b.example"]').replace(
    "    writes: [lights]\n", ""), (rc, now, err))
check("init again: what would be dropped is said, and the change shown first",
      "this takes out hass's 1 preset" in shown and "-    writes: [lights]" in shown and "+  name: gw9" in shown
      and "targets.hass.writes: 1 preset -> read-only" in shown and "gateway.name: gw -> gw9" in shown
      and "@@" not in shown, shown)
check("init again: a new name says what it changes; a new URL says how to save that device's keys",
      "now say gw9" in shown and "setkey PVE_TOKEN_ID" in shown and "setkey HASS" not in shown, shown)
rc, shown, err, g, now, kept = again(quiet, ["", "", "", "", "open", "", "", "", "yes"])
check("init again: open says how many rules it drops, and drops only those",
      rc == 0 and "this takes out pve's 2 rules" in shown and loads(g).targets["pve"].writes == "open"
      and len(loads(g).targets["hass"].writes.presets) == 1, (rc, shown, now, err))
rc, shown, err, g, now, kept = again(quiet, ["", "", "slack", "/etc/gw/hook", "", "", "", "", "", "yes"])
check("init again: none to slack", rc == 0 and now == quiet.replace(
    NONE, 'notify:   # quiet\n  slack:\n    webhook_file: "/etc/gw/hook"\n')
      and "put the webhook's URL in /etc/gw/hook first" in shown, (rc, now, shown, err))
rc, shown, err, g, now, kept = again(slack, ["", "", "none", "", "", "", "", "", "yes"])
check("init again: slack to none", rc == 0 and "takes out everything under notify.slack" in shown
      and now == slack.replace(SLACK, "notify: none\n"), (rc, now, err))

for what, answers, why in (("not told yes", [*KEEP, *NAS, "", ""], "not wanted"),
                           ("told no", [*KEEP, *NAS, "", "no"], "not wanted"),
                           ("the input ends part-way", ["gw9", "", "\x04"], "the input ended"),
                           ("the input ends at the last question", [*KEEP, *NAS, "", "\x04"], "the input ended")):
    rc, shown, err, g, now, kept = again(quiet, answers)
    check(f"init again: {what}: nothing changed, nothing kept",
          rc == 1 and f"{why}; nothing written" in err and now == quiet and not kept, (rc, shown, err))
rc, shown, err, g, now, kept = again(quiet, ["", "bot", *KEEP[2:]])
check("init again: answers that wouldn't load aren't written (a rule names the old role)",
      rc == 1 and "don't load" in err and "role agent" in err and now == quiet and not kept, (rc, err))
rc, shown, err, g, now, kept = again(quiet, ["", "vm", *KEEP[1:], ""], plugins=True)
check("init again: a plugin's role isn't the agent's",
      rc == 0 and "another role's name" in err and now == quiet, (rc, err))
rc, shown, err, g, now, kept = again(quiet.replace("roles: [agent]", "note: x"), ["", "bot", *KEEP[2:], "", "yes"])
check("init again: another role for the agent: its key's line is said",
      rc == 0 and "labgate-ssh bot" in shown and loads(g).caller_role == "bot", (rc, shown, err))
bad = quiet.replace("max_listeners", "max_listenrs")
rc, shown, err, g, now, kept = again(bad, [])
check("init again: a file that doesn't load is said, with its line, and left", rc == 1 and "labgate.yaml:4" in err
      and "by hand" in err and now == bad, (rc, err))
flat = quiet.replace(f"  hass:\n    type: home-assistant\n    url: '{URL}'   # by name\n    writes: [lights]\n"
                     "    downloads: none\n", f"  hass: {{type: home-assistant, url: '{URL}', writes: [lights]}}\n")
rc, shown, err, g, now, kept = again(flat, ["", "", "", "", "", "", "absent"])
check("init again: a line it can't change safely is named, and it stops",
      rc == 1 and f"line {flat[:flat.index('  hass:')].count(chr(10)) + 1}: targets.hass.writes" in err
      and now == flat and not kept, (rc, err))
bad = quiet + "plugins:\n  demo: {nosuch: 1}\n"
rc, shown, err, g, now, kept = again(bad, [], plugins=True)
check("init again: a plugin's setting the gateway would refuse is said, and the file left",
      rc == 1 and "plugins.demo" in err and "by hand" in err and now == bad, (rc, err))
left = quiet + "plugins:\n  broken: {anything: 1}\n"
rc, shown, err, g, now, kept = again(left, [*KEEP, ""], files={"lib/plugins/broken.py": "raise ValueError('x')\n"})
check("init again: a left-out plugin's settings don't stop it, as they don't the gateway", rc == 0 and now == left,
      (rc, err))
rc, shown, err, g, now, kept = again(quiet, [*KEEP[1:], ""], files={"instance": "gw8 108\n"})
check("init again: a name the instance file sets isn't asked, and that's said", rc == 0 and now == quiet
      and "name is gw8" in shown and "gateway name" not in err, (rc, shown, err))
lists = {"targets": "hass\n", "setkey-keys": "HASS_TOKEN\n"}
rc, shown, err, g, now, kept = again(quiet, ["", "", "", "https://a.example", "", "", "", "", "yes"], files=lists)
check("init again: a new URL isn't a new device for the gateway's own lists", rc == 0
      and "setkey PVE_TOKEN_ID" in shown and "  add " not in shown and "HL_TARGETS" not in shown, (rc, shown, err))
rc, shown, err, g, now, kept = again(quiet, [*NAS, "", "yes"], "--add", files=lists)
check("init --add: the gateway's own lists are named, with what to add", rc == 0 and f"add nas to {g.dir}/targets" in shown
      and f"add NAS_TOKEN_ID NAS_TOKEN_SECRET to {g.dir}/setkey-keys" in shown and "HL_TARGETS" in shown,
      (rc, shown, err))
rc, shown, err, g, now, kept = again(quiet, ["vm", "pve", ""], "--add", plugins=True)
check("init --add: a plugin's word, or a device that's there, is said and asked again",
      rc == 0 and "vm is a plugin's word" in err and "pve is there already" in err and "without --add" in err
      and now == quiet, (rc, err))
door = ("notify: none\ntargets:\n  door:\n    type: unifi-access\n    url: https://access.example:12445\n"
        f"    cert_sha256: {pin}   # mine\n")
rc, shown, err, g, now, kept = again(door, [""] * 7)
check("init again: Enter leaves a certificate pin with colons and capitals as it is", rc == 0 and now == door, (rc, err))
door = door.replace(f"    cert_sha256: {pin}   # mine\n", "").replace("    url: https://access.example:12445\n", "")
rc, shown, err, g, now, kept = again(door, [""] * 7)
check("init again: an Access target that's off, without a pin: Enter leaves it, and both are said",
      rc == 0 and now == door and "it stays off" in err and "every call is refused" in err, (rc, err))
example = open(os.path.join(os.path.dirname(TESTS), "packaging", "config", "labgate.yaml.example")).read()
rc, shown, err, g, now, kept = again(example, [""] * 7)
check("init on the shipped example: Enter leaves it as it is", rc == 0 and now == example, (rc, shown, err))
rc, shown, err, g, now, kept = again(example, ["gw", "", "", "https://udm.example", "", "", "", "yes"])
check("init on the shipped example: its device gets a URL, and its key is next",
      rc == 0 and loads(g).targets["unifi-network"].url == "https://udm.example"
      and "setkey UNIFI_NETWORK_API_KEY" in shown, (rc, shown, err))
rc, shown, err = init_pty(ig, [], "--add", "--out", os.path.join(T, "none.yaml"))
check("init --add without a file: refused", rc == 1 and "without --add" in err, (rc, err))
g = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}']}}\n")
before = open(g.config).read()
rc, out, err, audit = g.run("init", env=LOCAL)
check("init again without a terminal: refused", rc == 1 and "terminal" in err and open(g.config).read() == before, err)

from labgate import setup
race = os.path.join(T, "race.yaml")
open(race, "w").write("notify: none\n")
def ctrl_c(prompt):
    raise KeyboardInterrupt
rc = setup.init(["--out", race], ask=ctrl_c)
check("init again: Ctrl-C changes nothing", rc == 1 and open(race).read() == "notify: none\n", rc)
try:
    setup._replace(race, "notify: other\n", "targets: {}\n")
    why = "replaced"
except setup.Stop as e:
    why = str(e)
check("init again: a file changed meanwhile isn't replaced", "meanwhile" in why and open(race).read() == "notify: none\n"
      and [f for f in os.listdir(T) if f.startswith("race")] == ["race.yaml"], (why, os.listdir(T)))
real = os.replace
def fails_first(a, b):
    raise OSError(5, "for the test")
def stops_after(a, b):
    real(a, b)
    raise KeyboardInterrupt
for name, swap, files in (("fails", fails_first, ["notify: none\n"]),
                          ("is interrupted once done", stops_after, ["targets: {}\n", "notify: none\n"])):
    os.replace = swap
    try:
        setup._replace(race, "notify: none\n", "targets: {}\n")
        why = "no error"
    except (OSError, KeyboardInterrupt) as e:
        why = type(e).__name__
    finally:
        os.replace = real
    got = [open(os.path.join(T, f)).read() for f in sorted((f for f in os.listdir(T) if f.startswith("race")), key=len)]
    check(f"init again: a replace that {name}: an old file is always left, no temporary one", why != "no error"
          and got == files, (why, got))
import contextlib, io, signal
def ctrl_c_after(a, b):
    real(a, b)
    os.kill(os.getpid(), signal.SIGINT)
late, said, typed = os.path.join(T, "late.yaml"), io.StringIO(), iter(["gw7", "", "", "", "yes"])
open(late, "w").write("notify: none\n")
os.replace = ctrl_c_after
try:
    with contextlib.redirect_stdout(said):
        rc = setup.init(["--out", late], ask=lambda prompt: next(typed))
except KeyboardInterrupt:
    rc = "interrupted"
finally:
    os.replace = real
check("init again: Ctrl-C while it's written: it finishes, and says where the old file is",
      rc == 0 and "gw7" in open(late).read() and "late.yaml.before-init-" in said.getvalue(), (rc, said.getvalue()))
class Clock:   # one that stands still, in time's place
    def strftime(self, fmt): return "20260101-000000"
twice, clock = os.path.join(T, "twice.yaml"), setup.time
open(twice, "w").write("notify: none\n")
open(f"{twice}.before-init-20260101-000000", "w").write("older\n")
setup.time = Clock()
try:
    setup._replace(twice, "notify: none\n", "targets: {}\n")
    why = "no error"
except setup.Stop as e:
    why = str(e)
finally:
    setup.time = clock
check("init again: a kept file by that name stops it, said, and both files stay", "run it again" in why
      and open(twice).read() == "notify: none\n" and open(f"{twice}.before-init-20260101-000000").read() == "older\n", why)
accent = os.path.join(T, "accent.yaml")
p = subprocess.run([sys.executable, "-X", "utf8=0", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from labgate "
                    "import setup; setup._write_new(sys.argv[2], '# \\u00e9\\n')", LIB, accent], capture_output=True,
                   text=True, env={"PATH": os.environ.get("PATH", ""), "HOME": T, "LC_ALL": "C",
                                   "PYTHONCOERCECLOCALE": "0", "PYTHONDONTWRITEBYTECODE": "1"})
check("init: the file is UTF-8 whatever the locale", p.returncode == 0
      and open(accent, "rb").read() == b"# \xc3\xa9\n", p.stderr)
if os.geteuid() == 0:   # as in CI's containers
    owned = os.path.join(T, "owned.yaml")
    open(owned, "w").write("notify: none\n")
    os.chown(owned, 1234, 1235)
    setup._replace(owned, "notify: none\n", "targets: {}\n")
    st = os.stat(owned)
    check("init again: the owner and group stay the same", (st.st_uid, st.st_gid) == (1234, 1235), st)
    class Home:   # the machine's users, in pwd's place
        def getpwnam(self, n): return type("P", (), {"pw_uid": 990, "pw_dir": "/var/lib/labgate"})
    pwd, setup.pwd = setup.pwd, Home()
    try:
        cfg = setup._loads("gateway: {secrets_file: /var/lib/labgate/keys/secrets.env}\n", "x")
        check("init as root: a path under the gateway user's home loads", cfg.secrets_file.startswith("/var/lib/"), cfg)
    except config.ConfigError as e:
        check("init as root: a path under the gateway user's home loads", False, e)
    finally:
        setup.pwd = pwd
try:
    setup._loads("#" * config.MAX_BYTES + "\n", "x")
    check("init again: a file that would be too big is refused", False)
except config.ConfigError as e:
    check("init again: a file that would be too big is refused", "over 64 KiB" in str(e), e)

# --- allow suggest -------------------------------------------------------------------------------------------------
def line(i, role, target, method, path, status, reason=""):
    return (f"event=call id=gw-0000-{i} from=192.0.2.1 role={role} target={target} method={method} path={path}"
            + (f" reason={reason}" if reason else "") + f" status={status}")
B = "/proxy/network/api/s/default/cmd/backup"
OLD_CUT = "/nodes/pve-1/qemu/115/snapshot/"
OLD_CUT += "w" * (200 - len(OLD_CUT + "?purge_…&destroy_")) + "?purge_…&destroy_" + "…"   # cut at 200, after a _
J = [
    "-- Boot 1234 --",   # journalctl's own lines aren't audit lines
    line(1, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/105/snapshot/old", "start", "unnotified"),
    line(2, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/105/snapshot/old", "200"),
    line(3, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/105/snapshot/old", "200"),   # twice: one rule
    line(4, "agent", "pve", "GET", "/version", "200"),                              # a read
    line(5, "admin", "pve", "DELETE", "/nodes/pve-1/qemu/999", "200"),               # admin: not limited
    "event=refused id=gw-0000-6 from=192.0.2.1 role=agent target=pve reason=not-allowed",
    line(7, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/101/snapshot/bad", "500"),   # only failed
    line(8, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/107", "error:URLError"),    # never answered
    line(9, "vm", "vm", "rollback", "/vms/110", "200"),                 # role vm's own verb
    line(10, "agent", "pve", "POST", "/nodes/pve%31/qemu/101/x", "200"),           # can't be a rule
    line(11, "agent", "pve", "POST", "/nodes/pve-1/qemu/101/status/start", "200"),   # may have had a body
    line(12, "agent", "pve", "POST", "/nodes/pve-1/qemu/104/snapshot/auto_1", "200"),   # and _ may be rewritten
    line(13, "scoped", "pve", "DELETE", "/nodes/pve-1/qemu/106/snapshot/x", "200"),   # another role: full form
    line(14, "root", "pve", "DELETE", "/nodes/pve-1/qemu/108", "200"),               # not a role here (forged)
    line(15, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/101/snapshot/" + "x" * 170 + "…", "200"),   # cut
    line(33, "agent", "pve", "DELETE", OLD_CUT, "200"),   # an older version's cut, in a query name
    line(28, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/113/snapshot/" + "y" * 250, "200"),   # long, and whole
    line(29, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/114/snapshot/" + "z" * 400, "200"),   # too long for a rule
    line(16, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/109?…", "200"),             # its query string redacted
    line(18, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/110?purge_…&destroy_x_…", "200"),   # names a rule listed
    line(19, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/110?destroy_x_…&purge_…", "200"),   # the same, one rule
    line(26, "agent", "pve", "PUT", "/nodes/pve-1/qemu/111/config?digest_…", "200"),
    line(27, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/112?purge", "200"),       # not as labgate logs one
    line(17, "agent", "other", "DELETE", "/x", "200"),
    line(34, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/116", "\u00b2"),           # no status labgate logs (forged)
    line(35, "agent", "pve", "DELETE", "/nodes/pve-1/qemu/116", "2000"),
    line(20, "agent", "hass", "WS", "type:call_service", "200"),
    line(21, "agent", "hass", "WS", "type:get_states", "200"),                      # a read
    line(22, "agent", "hass", "WS", "type:supervisor/api", "200"),                  # maybe a read (method get)
    line(23, "agent", "hass", "DELETE", "/events/{x}", "200"),                  # a literal {x}: no rule
    line(24, "agent", "hass", "POST", "/webhook/…", "200"),                     # a webhook id, redacted
    line(25, "agent", "hass", "DELETE", "/states/sensor.old", "200"),
    line(30, "agent", "udm", "BACKUP", B, "200"),
    line(31, "agent", "udm", "BACKUPS", B, "200"),                                  # a read
    line(32, "agent", "udm", "POST", B, "200"),                                     # the same path over REST
]
open(fixture, "w").write("\n".join(J) + "\n")
sg = gateway(f"  pve: {{type: proxmox-ve, url: ['{URL}'], writes: open}}\n"
             f"  hass: {{type: home-assistant, url: '{URL}', writes: open}}\n"
             f"  udm: {{type: unifi-network, url: '{URL}', writes: open}}\n", plugins=True)   # scoped: the demo plugin's role
def active(out):
    """The printed rules (the list items not commented out), without their comments."""
    return [l.strip().split("   #")[0] for l in out.splitlines() if l.startswith("    - ")]

rc, out, err, audit = sg.run("allow", "suggest", "pve", "--since", "2026-11-01", "--journal-file", fixture, env=LOCAL)
check("suggest pve: the DELETEs seen, one rule each, sorted; another role's with roles:", rc == 0 and active(out) == [
    '- "DELETE /nodes/pve-1/qemu/105/snapshot/old"',
    '- {method: DELETE, path: "/nodes/pve-1/qemu/106/snapshot/x", roles: [scoped]}',
    '- {method: DELETE, path: "/nodes/pve-1/qemu/110", query: ["destroy_x", "purge"]}',
    '- "DELETE /nodes/pve-1/qemu/113/snapshot/' + "y" * 250 + '"'], (rc, out, err))
check("suggest pve: a path longer than a rule's may be is said, no rule", "too long for a rule" in out
      and "z" * 400 not in out, out)
check("suggest pve: a path an older version cut inside its query string is no rule", len(OLD_CUT) == 201
      and any("/qemu/115/" in l and "a logged field was cut" in l for l in out.splitlines()), out)
check("suggest pve: query: names in a rule still to finish, and said to take any value",
      '#   - {method: PUT, path: "/nodes/pve-1/qemu/111/config", query: ["digest"], body: [<key>, …]}' in out
      and "# The exception is a rule with query:" in out, out)
check("suggest pve: another ? in a path is no rule", "/nodes/pve-1/qemu/112?purge: not a query string" in out, out)
check("suggest pve: a POST is commented out, needing body: keys (the journal has no bodies)",
      '#   - {method: POST, path: "/nodes/pve-1/qemu/101/status/start", body: [<key>, …]}' in out
      and "may send a body" in out, out)
check("suggest pve: a path with _ says the audit log may have rewritten it",
      any("auto_1" in l and "audit log rewrote" in l for l in out.splitlines()), out)
check("suggest pve: no read, admin call, failed-only, unanswered, other target's or vm verb as a rule",
      not any(w in out for w in ("/version", "999", "/qemu/107", '"/x"', "/vms/110", "rollback"))
      and "snapshot/bad: every one failed" in out, out)
check("suggest pve: a line whose status isn't three digits is passed over, not a crash", "/qemu/116" not in out
      and "Traceback" not in err, (out, err))
check("suggest pve: admin and a role the gateway hasn't are left out and said, not a failed run",
      "1 admin call(s) left out" in out and "1 call(s) as role root left out" in out and "/qemu/108" not in out, out)
check("suggest pve: a cut path and a redacted query string each said, neither a rule",
      "a logged field was cut" in out and "x" * 170 not in out
      and "/nodes/pve-1/qemu/109?…: it had a query string" in out
      and "/nodes/pve%31/qemu/101/x: not a rule" in out, out)
check("suggest: the header says the journal isn't signed and what a rule allows", "isn't signed" in out
      and "allows exactly the call seen" in out and "(a file: its lines' origin not checked)" in out, out)

def install(block, name, ttype):
    """A gateway whose target name has the suggested block as its writes:."""
    body = "".join("    " + l + "\n" for l in block.splitlines() if l and not l.startswith("#"))
    return gateway(f"  {name}:\n    type: {ttype}\n    url: '{URL}'\n{body}", plugins=True)

def sent(g, target, *args, role="agent"):
    k, w = len(stub.requests), len(stub.ws_messages)
    rc, out, err, audit = g.run(target, *args, stub=stub, role=role)
    return rc == 0 and (len(stub.requests) > k or len(stub.ws_messages) > w), (rc, err, audit)

def refused(g, target, *args, role="agent"):
    k, w = len(stub.requests), len(stub.ws_messages)
    rc, out, err, audit = g.run(target, *args, stub=stub, role=role)
    return (rc != 0 and len(stub.requests) == k and len(stub.ws_messages) == w
            and audit_has(audit, "event=refused", "reason=not-allowed")), (rc, err, audit)

pg = install(out, "pve", "proxmox-ve")
rc, o2, err2, _ = pg.run("pve", "GET", "/version", stub=stub)
check("the block loads back as labgate.yaml (a read goes)", rc == 0, (rc, err2))
check("installed: the write seen goes", *sent(pg, "pve", "DELETE", "/nodes/pve-1/qemu/105/snapshot/old"))
check("installed: the query: names seen go", *sent(pg, "pve", "DELETE", "/nodes/pve-1/qemu/110?purge=1&destroy_x=0"))
check("installed: another name doesn't", *refused(pg, "pve", "DELETE", "/nodes/pve-1/qemu/110?force=1"))
check("installed: the other role's rule isn't role agent's",
      *refused(pg, "pve", "DELETE", "/nodes/pve-1/qemu/106/snapshot/x"))
for args in (("POST", "/nodes/pve-1/qemu/101/status/start"), ("POST", "/nodes/pve-1/qemu/101/status/start", "{}"),
             ("DELETE", "/nodes/pve-1/qemu/999"), ("DELETE", "/nodes/pve-1/qemu/108"),
             ("DELETE", "/nodes/pve-1/qemu/105/snapshot/new")):
    check(f"installed: a write it didn't make a rule ({' '.join(args)}) refused", *refused(pg, "pve", *args))
doc = "targets:\n  pve:\n    type: proxmox-ve\n    url: https://pve.invalid\n" + "".join(
    "    " + l + "\n" for l in out.splitlines() if l and not l.startswith("#"))
w = writes.resolve(config.parse(doc, "s.yaml", later=True).targets["pve"].writes, {},
                   {"agent", "vm", "probe", "scoped"}, "agent")
X = "/nodes/pve-1/qemu/106/snapshot/x"
check("the other role's rule allows that role only", w.refusal("DELETE", X, None, "scoped") is None
      and w.refusal("DELETE", X, None, "agent") is not None, w.refusal("DELETE", X, None, "scoped"))

rc, out, err, audit = sg.run("allow", "suggest", "hass", "--since", "7 days ago", "--journal-file", fixture, env=LOCAL)
check("suggest hass: its DELETE a rule; the ws type only commented out, needing values:",
      rc == 0 and active(out) == ['- "DELETE /states/sensor.old"'] and "\n  ws:" not in out
      and '#   - {type: "call_service", values: {<key>: <pattern>}}' in out and "get_states" not in out, (rc, out, err))
check("suggest hass: supervisor/api may be a read, so no rule, said",
      "WS type:supervisor/api: may be a read" in out and '"supervisor/api"' not in out, out)
check("suggest hass: a literal {x} segment isn't made a {name} rule",
      "DELETE /events/{x}: not a rule (a { or }" in out and '"DELETE /events' not in out, out)
check("suggest hass: a webhook id (redacted) said, no rule", "POST /webhook/…: a webhook id" in out, out)
hg = install(out, "hass", "home-assistant")
check("installed hass: the write seen goes", *sent(hg, "hass", "DELETE", "/states/sensor.old"))
check("installed hass: the ws type seen isn't allowed (no bare type rule)",
      *refused(hg, "hass", "ws", '{"type":"call_service","domain":"lock","service":"unlock"}'))
check("installed hass: no event is allowed (the {x} line)", *refused(hg, "hass", "DELETE", "/events/door"))

# presets: a POST one covers gets it, in place of a rule to finish; the rest as before
presets_fixture = os.path.join(T, "presets.txt")
RESTART = "/proxy/network/integration/v1/sites/s1/devices/d1/actions"
open(presets_fixture, "w").write("\n".join([
    line(1, "agent", "hass", "POST", "/services/light/turn_on", "200"),
    line(2, "agent", "hass", "POST", "/services/light/toggle", "200"),
    line(3, "agent", "hass", "POST", "/services/scene/turn_on", "200"),
    line(4, "agent", "hass", "POST", "/services/lock/unlock", "200"),
    line(5, "agent", "hass", "POST", "/services/switch/turn_on", "500"),      # only failed
    line(6, "scoped", "hass", "POST", "/services/media_player/media_play", "200"),   # a preset isn't this role's
    line(7, "agent", "hass", "DELETE", "/states/sensor.old", "200"),
    line(8, "agent", "udm", "POST", RESTART, "200")]) + "\n")
rc, out, err, audit = sg.run("allow", "suggest", "hass", "--since", "today", "--journal-file", presets_fixture, env=LOCAL)
check("suggest hass: the presets that cover the POSTs seen, beside the DELETE's rule",
      rc == 0 and out.endswith('\nwrites:\n  presets: [lights, scenes]\n  rules:\n    - "DELETE /states/sensor.old"\n')
      and "1 rule(s) and 2 preset(s)" in out, (rc, out, err))
check("suggest hass: each preset says what it allows, that it's more than was seen, and the narrower rules to finish",
      "allows MORE" in out and "#   scenes: any scene. A scene can unlock a lock" in out
      and '#       - {method: POST, path: "/services/light/toggle", body: [<key>, …]}' in out, out)
check("suggest hass: a write no preset covers, or another role's, is still a rule to finish; a failed one gets none",
      '#   - {method: POST, path: "/services/lock/unlock", body: [<key>, …]}' in out
      and '"/services/media_player/media_play", body: [<key>, …], roles: [scoped]}' in out
      and "/services/switch/turn_on: every one failed" in out, out)
lg = install(out, "hass", "home-assistant")
check("installed presets: a light goes, several at once too", *sent(lg, "hass", "POST", "/services/light/turn_on",
      '{"entity_id":["light.a","light.b"],"brightness_pct":40}'))
check("installed presets: a scene goes", *sent(lg, "hass", "POST", "/services/scene/turn_on", '{"entity_id":"scene.a"}'))
for path in ("lock/unlock", "switch/turn_on", "scene/apply", "homeassistant/turn_on", "light/reload"):
    check(f"installed presets: {path} doesn't", *refused(lg, "hass", "POST", f"/services/{path}", '{"entity_id":"a.b"}'))
doc = "targets:\n  hass:\n    type: home-assistant\n    url: https://hass.invalid\n" + "".join(
    "    " + l + "\n" for l in out.splitlines() if l and not l.startswith("#"))
w = writes.resolve(config.parse(doc, "h.yaml", later=True).targets["hass"].writes, home_assistant.PRESETS,
                   {"agent", "scoped"}, "agent")
L = ("POST", "/services/light/turn_on", {"entity_id": "light.a"})
check("a preset is the caller role's only", w.refusal(*L, "agent") is None and "role scoped" in w.refusal(*L, "scoped"))
rc, out, err, audit = sg.run("allow", "suggest", "udm", "--since", "today", "--journal-file", presets_fixture, env=LOCAL)
check("suggest udm: only a preset, no empty rules:", rc == 0 and out.endswith("\nwrites:\n  presets: [restart-devices]\n")
      and "the router included" in out and "read-only" not in out, (rc, out, err))

rc, out, err, audit = sg.run("allow", "suggest", "udm", "--since", "today", "--journal-file", fixture, env=LOCAL)
check("suggest udm: backup is the call it sends, body and value exact, beside a REST POST to the same path (sorted "
      "with a body and without); backups (a read) left out",
      rc == 0 and active(out) == [f'- {{method: POST, path: "{B}", body: [cmd], values: {{cmd: "backup"}}}}']
      and f'#   - {{method: POST, path: "{B}", body: [<key>, …]}}' in out and "BACKUPS" not in out
      and "BACKUP " not in out, (rc, out, err))
doc = "targets:\n  udm:\n    type: unifi-network\n    url: https://udm.invalid\n" + "".join(
    "    " + l + "\n" for l in out.splitlines() if l and not l.startswith("#"))
w = writes.resolve(config.parse(doc, "u.yaml", later=True).targets["udm"].writes, {}, {"agent"}, "agent")
check("udm's rule allows the backup call and nothing like it",
      w.refusal("POST", B, {"cmd": "backup"}, "agent") is None and w.refusal("POST", B, {"cmd": "x"}, "agent")
      and w.refusal("POST", B, None, "agent") and w.refusal("POST", B, {"cmd": "backup", "x": 1}, "agent"), out)

# a write the printed rules wouldn't allow stops it, nothing printed (load_back made to lose every rule)
p = subprocess.run([sys.executable, "-I", "-c", """if 1:
    import sys
    sys.path.insert(0, sys.argv[1])
    from labgate import cli, setup, writes
    setup.load_back = lambda text, t: writes.resolve(writes.Spec(rules=[writes.rule("POST /nothing")]), {},
                                                     {"agent"}, "agent")
    sys.exit(cli.main(sys.argv[2:]))""", os.path.join(sg.dir, "lib"), "allow", "suggest", "pve", "--since", "today",
                    "--journal-file", fixture], capture_output=True, text=True,
                   env={"PATH": os.environ.get("PATH", ""), "HOME": sg.home})
check("suggest: a seen write the printed rules wouldn't allow fails, nothing printed",
      p.returncode != 0 and p.stdout == ""
      and "wouldn't allow DELETE /nodes/pve-1/qemu/105/snapshot/old" in p.stderr,
      (p.returncode, p.stdout[:200], p.stderr))

empty = os.path.join(T, "empty.txt")
open(empty, "w").write(line(1, "agent", "pve", "GET", "/version", "200") + "\n")
rc, out, err, audit = sg.run("allow", "suggest", "pve", "--since", "today", "--journal-file", empty, env=LOCAL)
check("suggest with no writes seen: no writes: block, read-only said", rc == 0 and "\nwrites:" not in out
      and "keeps the target read-only" in out, (rc, out))
for args, want in ((("suggest", "pve"), 2), (("suggest", "pve", "--since", "-1h"), 2),
                   (("suggest", "pve", "--since", "a;b"), 2), (("list",), 2),
                   (("suggest", "pve", "--since", "today", "--uid", "hl"), 2),
                   (("suggest", "nosuch", "--since", "today", "--journal-file", empty), 1)):
    rc, out, err, audit = sg.run("allow", *args, env=LOCAL)
    check(f"allow {' '.join(args)}: exit {want}", rc == want and out == "", (rc, out, err))

from labgate import setup
class Users:   # the machine's users, in pwd's place
    def __init__(self, **uids): self.uids = uids
    def getpwnam(self, n): return type("P", (), {"pw_uid": self.uids[n]})
def uid(**users):
    real, setup.pwd = setup.pwd, Users(**users)
    try:
        return setup._gateway_uid()
    except KeyError:
        return None
    finally:
        setup.pwd = real
got = [uid(labgate=990), uid(hl=1000), uid(hl=1000, labgate=990), uid(other=5)]
check("suggest: the journal lines' uid is user labgate's, else an older install's (hl), else none", got == [("labgate", 990), ("hl", 1000), ("labgate", 990), None], got)

import contextlib, io
def suggested(**users):
    """What allow suggest prints with these users and an empty journal, or what it exits with."""
    real, text = (setup.pwd, setup._journal, setup.gateway.CFG.targets), io.StringIO()
    setup.pwd, setup._journal = Users(**users), lambda since, uid: []
    setup.gateway.CFG.targets = config.parse("targets:\n  pve: {type: proxmox-ve, url: 'https://pve.invalid'}\n",
                                              "s.yaml").targets
    try:
        with contextlib.redirect_stdout(text):
            setup.allow(["suggest", "pve", "--since", "today"])
        return text.getvalue()
    except SystemExit as e:
        return str(e.code)
    finally:
        setup.pwd, setup._journal, setup.gateway.CFG.targets = real
got = suggested(hl=1000)
check("suggest: its source line names the user the lines are from", "_UID=1000 (only lines logged as user hl)" in got, got)
got = suggested()
check("suggest: with neither user, both are named", "no user labgate or hl here" in got, got)

print("all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
PY
