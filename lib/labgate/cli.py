"""labgate-api: a compact API client for a homelab's devices (UniFi Network, Protect and Access, Home Assistant,
Proxmox VE, Proxmox Backup Server, Frigate), run on the gateway that holds their keys.

Usage:
  labgate-api <target> <METHOD> <path> [body] [--jq FILTER] [--max N] [--raw] [--]
  labgate-api <target> <METHOD> <path> [body] --binary   # the answer's bytes as they come: a picture, any file
  labgate-api <target> <METHOD> <path> --form-file <field>=<name>:<bytes>[:<type>] [--form-field <name>=<value>]
                                                     # send a file in a form, its bytes on stdin (each option repeats)
  labgate-api <target> <METHOD> <path> --upload <bytes> [--upload-type <type>]   # the same, the file as the whole body
  labgate-api <home-assistant target> ws '<json message>' [--jq FILTER]  # Home Assistant WebSocket API
  labgate-api <target> listen '<json message>' [--jq FILTER]   # a device's events for a while
  labgate-api check                                  # test every credential and certificate; SSH keys to replace
  labgate-api help [--json]                          # what this role may run here (--json: labgate-help version 1)
  labgate-api classify <target> <METHOD> <path>      # the gateway's verdict on a call, nothing sent: effect, allowed, why
  labgate-api <unifi-network target> backup          # take an on-demand UniFi Network backup (waits for it)
  labgate-api <unifi-network target> backups         # list the console's backups, automatic and on-demand (a read)
  labgate-api aws <account> <service> <operation> …  # an AWS gateway (docs/aws.md): one AWS CLI read
  labgate-api aws accounts | whoami [<account>]      # an AWS gateway: its accounts and regions; whose session this is
  labgate-api --actions                              # the actions timer only: the plugins' fixed actions
  labgate-api --fetch-secrets                        # the boot fetch only: the secret-refs file's references into /run/labgate
  labgate-api --import-keys <dir>                    # as root on the gateway: a secret source's <dir>/<KEY> files
  labgate-api setkey <NAME>                          # prompt (hidden; needs a terminal: ssh -t) and save a key to secrets.env
  labgate-api delkey <NAME>                          # remove a key from secrets.env (asks to confirm)
  labgate-api init [--add] [--out <path>]            # on the gateway only: write labgate.yaml from questions, or change it
  labgate-api allow suggest <target> --since <when>  # on the gateway only: writes: rules for the writes the journal saw

targets: labgate.yaml's, by the names it gives them (by default their types: unifi-network, unifi-protect,
         unifi-access, home-assistant, proxmox-ve, proxmox-backup, frigate), then the plugins'; HL_TARGETS in secrets.env can
         enable fewer
body:    inline JSON, @file.json, or @- for stdin (only inline/@- through labgate-ssh); none on a GET or HEAD
         that only reads
--jq:    filter the output with jq before printing (saves tokens)
--max:   truncate output to N chars (default 20000, 0 = no limit); the "…[truncated" line goes to stderr
--binary: the answer as a file's bytes on stdout, for the calls labgate.yaml's downloads: allows (any without one);
         its type and size, or the device's error, go to stderr. Not with --jq or --max
--form-file, --upload: a POST, PUT or PATCH that sends files from stdin, each of exactly the size given; several come
         one after another, in the options' order. labgate.yaml's writes: must allow it (files:). Never a file on the
         gateway. Not with a body or --binary
--:      ends the options: every word after it is a path, body or argument, even one starting with -
exit:    0 done, 1 HTTP 400 or more or the device couldn't be reached, 2 usage, 3 refused (nothing sent),
         5 the call was made but --jq failed on its answer, or the answer isn't JSON (it's printed as it came)

Credentials come from the secrets file labgate.yaml names (default ~/.config/labgate/secrets.env, KEY=value lines,
chmod 600), every value the key itself. A key can instead come from a secrets manager: a NAME=<source>:<ref> line in
the secret-refs file beside labgate.yaml, for a source labgate.yaml's secret_sources defines, read by the boot fetch
(--fetch-secrets) into /run/labgate; check says whether each one was fetched.
Paths are relative to each target's API root, e.g.
  labgate-api proxmox-ve GET /cluster/resources --jq '.[]|{id,status}'
  labgate-api home-assistant GET /states/sun.sun
  labgate-api unifi-network GET /proxy/network/integration/v1/sites
"""
# labgate.cli: labgate-api's run: the registry built (the core's device targets, then lib/plugins/), the option
# parser, main()'s dispatch, check, --actions and --slack-flush. The entry, labgate-api, only imports this and calls
# run(). This docstring is the usage text (labgate-api --help). Nothing imports this module but the entry: every
# other module is below it. A name's patch point (tests) is its own module's attribute; every import at the top
# (install.sh swaps lib/ under running calls).
import contextlib, fcntl, json, os, re, resource, shutil, signal, subprocess, sys, tempfile, time

from labgate import (certs, common, config, gateway, http, keys, listen, plugins, policy, secrets, setup, sshkeys,
                     targets, uploads, writes)
from labgate import help as helpdoc   # not the builtin help
from labgate.targets import typemap


# --jq is the client's text, run by jq on the gateway. jq has no eval: a module, a file or the
# environment is reached only through these words, so a filter naming one is refused before the call (bad-jq: exit 2,
# posted through labgate-ssh). One that starts with - gets a space before it (run_jq), so jq never takes it as an
# option of its own (-f, -L, -n) and -1 or -(.x) still works, however a jq version tells the two apart. jq
# then runs with an environment of only HOME, the empty directory (unset, jq would read
# the user's ~/.jq through getpwuid), which is also its cwd
# and its only -L, a time limit, an address-space limit and an output limit (its stdout and stderr go to unnamed
# temporary files under RLIMIT_FSIZE, so labgate-api never holds more than that of jq's output); past any of them it's killed
# and stderr says so. jq failing in any way is exit EXIT_JQ, never an answer on stdout: the call itself was made. An
# answer that isn't JSON (http.PlainText) never gets to jq: it's printed as it came, with the same exit code.
# jq 1.6 (Debian 12's) and older also take spaces, newlines and comments between $ and the name ($ ENV); 1.7 and later
# don't. Two steps, not one pattern that follows the comments: that one took a minute on a long hostile filter.
JQ_VARS = r"(ENV|__loc__|__prog_args)\b"
JQ_WORDS = re.compile(r"\$\s*" + JQ_VARS
                      + r"|\b(?:import|include|modulemeta|get_search_list|get_jq_origin|get_prog_origin|env"
                      + r"|input_filename)\b")
JQ_GAP_COMMENT = re.compile(r"\$\s*#")   # $ then a comment: after it, any of JQ_VARS' names counts, $ or not
JQ_VAR_NAME = re.compile(r"\b" + JQ_VARS)
EXIT_JQ = 5                          # jq's own code for a filter that failed on its input
JQ_ERROR_MIN = 1000                  # a failed --jq's error is cut at --max, but never under this many characters
JQ_TIMEOUT = 10                      # seconds
JQ_MEMORY = 128 * 1024 * 1024        # RLIMIT_AS, bytes
JQ_OUTPUT = 32 * 1024 * 1024         # RLIMIT_FSIZE on its output files, bytes (SIGXFSZ past it)


def jq_refusal(jq):
    """Why a --jq filter is refused (a word it names), or None. A word inside a string or a comment counts
    too: the check fails closed, and `.["env"]`-style keys are rare in the devices' answers. So does a name anywhere
    after a `$` that a comment follows, wherever that comment ends. Only ever the bare word, never the gap's text."""
    jq = jq or ""
    m = JQ_WORDS.search(jq)
    gap = None if m else JQ_GAP_COMMENT.search(jq)
    if gap:
        m = JQ_VAR_NAME.search(jq, gap.end())
    return m and ("$" + m.group(1) if m.group(1) else m.group(0))


def refuse_bad_jq(jq):
    """bad-jq for a filter jq_refusal names, else nothing: exit 2 (a usage reason) but posted through labgate-ssh (a
    security refusal), because it's checked once, right after the options are parsed, before the refusals that
    depend on what the call is (the role checks and a first-word --fetch-secrets come earlier): a journal-only bad-jq
    there would let a caller add `--jq env` to silence the post of whatever it would otherwise have been refused.
    Before anything is read or sent."""
    bad = jq_refusal(jq)
    if bad:
        policy.refuse("bad-jq", f"{gateway.PROG}: --jq may not use {bad} here (no modules, files or environment; "
                                "refused, nothing sent)")


def run_jq(jq, text):
    """jq -c <filter> on text, sandboxed (JQ_WORDS' comment): (its output, None), or (what it printed before it
    failed, why): jq's own error, or a line saying which limit stopped it (nothing printed then). Never raises for
    jq's sake; jq not installed reads as jq's own error would."""
    exe = shutil.which("jq") or "/usr/bin/jq"
    if jq.startswith("-"):   # a filter, never one of jq's own options
        jq = " " + jq
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (JQ_MEMORY, JQ_MEMORY))
        resource.setrlimit(resource.RLIMIT_FSIZE, (JQ_OUTPUT, JQ_OUTPUT))
    narrow = "narrow the call or the filter"   # a big answer can pass the memory limit whatever the filter
    with tempfile.TemporaryDirectory(prefix="hl-jq-") as empty, tempfile.TemporaryFile() as out, \
            tempfile.TemporaryFile() as errf:
        try:
            # The jq binary, the filter as one argument (jq_refusal checked it), no shell
            p = subprocess.run([exe, "-L", empty, "-c", jq], input=text.encode(), stdout=out, stderr=errf,  # noqa: S603
                               env={"HOME": empty},
                               cwd=empty, timeout=JQ_TIMEOUT, preexec_fn=limits)
        except subprocess.TimeoutExpired:   # run() kills it first
            return "", f"{gateway.PROG}: --jq stopped: past its {JQ_TIMEOUT} s time limit (killed); {narrow}"
        except OSError as e:
            return "", f"{gateway.PROG}: --jq couldn't run jq ({type(e).__name__})"
        if p.returncode == -signal.SIGXFSZ:
            return "", (f"{gateway.PROG}: --jq stopped: its output passed {JQ_OUTPUT // (1024 * 1024)} MB (killed); "
                        f"{narrow}")
        out.seek(0); errf.seek(0)
        stdout = out.read(JQ_OUTPUT).decode(errors="replace")
        err = errf.read(JQ_OUTPUT).decode(errors="replace").strip()
    # past RLIMIT_AS jq says so, aborts, or crashes on the failed allocation; any other signal is something else
    if p.returncode in (-signal.SIGABRT, -signal.SIGSEGV) or "out of memory" in err.lower() \
            or "cannot allocate" in err.lower():
        return "", (f"{gateway.PROG}: --jq stopped: past its {JQ_MEMORY // (1024 * 1024)} MB memory limit "
                    f"({'signal ' + str(-p.returncode) if p.returncode < 0 else 'out of memory'}); {narrow}")
    if p.returncode < 0:
        return "", f"{gateway.PROG}: --jq stopped: jq was killed by signal {-p.returncode}"
    if p.returncode:
        return stdout.strip(), err or f"{gateway.PROG}: --jq failed: jq exit {p.returncode}"
    return stdout.strip(), None


def emit(status, out, jq, limit, raw):
    text = out if isinstance(out, str) and (not jq or isinstance(out, http.PlainText)) else \
        json.dumps(out, separators=(",", ":"))
    failed = None
    if jq and isinstance(out, http.PlainText):
        if out.strip():   # nothing at all is no answer to filter
            failed = f"{gateway.PROG}: --jq wasn't used: the answer isn't JSON"
    elif jq:
        text, failed = run_jq(jq, text)
    cut = len(text) - limit if limit and len(text) > limit else 0
    if cut:   # stdout has only the device's text, cut; the marker goes to stderr
        text = text[:limit]
    if not raw and status >= 400:
        print(f"HTTP {status}", file=sys.stderr)
    if text or not failed:
        print(text, flush=bool(cut or failed))   # flushed first, so with 2>&1 the lines below follow the answer
    if cut:
        print(f"…[truncated {cut} chars; narrow with --jq, or --max 0 for all of it]", file=sys.stderr)
    if failed:   # never as the answer, exit 0: a script would read it as data
        over = len(failed) - (max(limit, JQ_ERROR_MIN) if limit else len(failed))
        if over > 0:   # `debug` or error(.) can write the whole answer here; its end is kept, where jq's own error is
            failed = f"[jq's error: its first {over} characters left out; --max 0 for all of it]…\n{failed[over:]}"
        print(failed, file=sys.stderr)
        if status < 400:
            print(f"{gateway.PROG}: only --jq failed: the answer had come (HTTP {status}), so don't repeat a write",
                  file=sys.stderr)
            return EXIT_JQ
    return 0 if status < 400 else 1


def check(env, ts):
    """The secret sources (source_check, on a gateway that uses one), each enabled target's probe (its Target's), then
    the plugins' lines (a plugin's own), then the certificates, then the SSH keys to replace (sshkeys.key_lines). A
    target whose credential can't be read says why, not probed. With notify: none it says first that nobody is
    alerted."""
    if not policy.notifying():
        print("notify: none: nothing is posted (writes, admin calls, refusals, certificate and key warnings): "
              "the start line of each write, admin call, setkey and delkey made over ssh is marked "
              "reason=unnotified in the audit log, and the warnings are 'notice:' lines in the journal "
              f"({gateway.hint('log')})")
    opened = [n for n in ts if policy.TARGETS[n].writes is not None and policy.TARGETS[n].writes.open]
    if opened:   # writes: open is the easy start, not the end: flagged; a warning without a notifier
        print(f"writes open: {' '.join(opened)}: any write goes, file uploads included, posted first"
              if policy.notifying() else
              f"writes WARNING: open on {' '.join(opened)} and notify: none: any write goes, file uploads "
              "included, and nobody is told (the audit log only)")
    for name, unknown in policy.UNKNOWN_RULE_ROLES.items():   # loaded only while a plugin is left out
        print(f"writes WARNING: targets.{name}.writes names role {' '.join(sorted(unknown))}, which nothing has (a "
              "left-out plugin may add it; else a typo, refused once nothing is left out)")
    files = [n for n in ts if policy.TARGETS[n].downloads is not None and policy.TARGETS[n].downloads.open]
    if files:
        print(f"downloads open: {' '.join(files)}: any file a call returns, in the audit log only "
              "(downloads: none on a target turns it off)")
    for name, unknown in policy.UNKNOWN_DOWNLOAD_ROLES.items():
        print(f"downloads WARNING: targets.{name}.downloads names role {' '.join(sorted(unknown))}, which nothing has "
              "(a left-out plugin may add it; else a typo, refused once nothing is left out)")
    for line in secrets.source_check(env):
        print(line)
    width = max([5, *map(len, ts)])   # the names' column: the longest target's (the cert lines below keep 5)
    conns = {}
    for name in ts:
        # it reads its own credentials (per box, say): none connected first
        if policy.TARGETS[name].probe_fn:
            conns[name] = None
            continue
        try:
            conns[name] = ts[name]
        except (secrets.SecretUnavailable, targets.SignInFailed) as e:
            conns[name] = e
    for name, c in conns.items():
        if c is not None and not isinstance(c, Exception) and getattr(c[3], "hl_insecure", False):
            print(f"{name:{width}} WARNING: {c[3].hl_override}=1, its certificate is NOT verified")
    for name, c in conns.items():
        if isinstance(c, Exception):
            print(f"{name:{width}} error: {c}")
            continue
        if policy.TARGETS[name].probe_fn:
            got = policy.TARGETS[name].probe_fn(env)   # a line, or a list of them (one per box, say)
            for line in (got if isinstance(got, list) else [got]):
                print(f"{name:{width}} {line}")
            continue
        m, p = policy.TARGETS[name].probe
        try:
            status, _ = http.rest(*c, m, p, None)
            print(f"{name:{width}} {'ok' if status < 400 else f'HTTP {status}'}")
        except Exception as e:
            print(f"{name:{width}} error: {e}")
    for fn in policy.PLUGINS.check_lines:
        try:   # a plugin's own line: its fault is its line, never check's
            got = fn(env, ts)
        except (Exception, SystemExit) as e:
            got = f"plugin check line error: {type(e).__name__}: {policy._clean(e)[:200]}"
        for line in (got if isinstance(got, list) else [got]):
            print(line)
    for name, why in policy.PLUGINS.left_out.items():
        print(f"plugin {name}: left out, {why}")
    for _kind, text in certs.cert_statuses(env, time.time()):
        print(f"cert  {text}")
    for line in sshkeys.key_lines():
        print(line)


def slack_flush():
    """labgate-api --slack-flush, run every minute by labgate-slack.timer as labgate-api: summaries of ended windows, then the
    spooled posts, oldest first, marked late. Slack unreachable: stop and keep them all, however long that lasts.
    A post Slack itself refuses (it's up) is skipped for now and dropped after 10 refusals, logged."""
    policy._notifier().flush()
    certs.cert_flush()
    return 0

# Fixed actions: what labgate-api does by itself, from an actions timer (run as the gateway user, restricted, with the
# caller role), each in fixed code with its own check against the service's API, and no model anywhere in them. The
# core ships none (and no timer): a plugin adds rows (api.action). (target, command, at most every N seconds): run
# when that target is enabled on this instance, each row once its interval has passed (gateway's ACTIONS_STATE), so
# a gateway with no plugin actions runs none and reads no secret. A credential from the secret-refs file comes from
# the boot fetch's copy: no row runs a secret source.
ACTIONS_SLACK = 30   # seconds early a row may run: the timer's own jitter must not skip a tick


def actions_role():
    """labgate-api --actions runs restricted, as gateway.caller_role, whatever its unit sets, so an action's writes are
    counted, logged and posted as the caller's (policy.announce_call, policy.audit). Set before anything reads
    gateway.restricted() or gateway.role(). An environment naming any other role (HL_ROLE or LABGATE_ROLE) is
    refused: never run as another role, admin's included. Anywhere in argv: it only narrows a run."""
    os.environ["LABGATE_RESTRICTED"] = "1"   # first, so a refusal below is audited
    if gateway.role(gateway.CALLER_ROLE) != gateway.CALLER_ROLE:
        policy.refuse("actions-role", f"{gateway.PROG}: --actions runs as the caller role "
                                      f"{gateway.CALLER_ROLE} only, not {policy._clean(gateway.role(''))[:20]}")
    os.environ["LABGATE_ROLE"] = gateway.CALLER_ROLE


def run_actions(ts):
    """labgate-api --actions: each ACTIONS row whose target is enabled and whose interval has passed since it last ran, in order;
    one JSON line of their answers. A row's last start is kept in gateway.ACTIONS_STATE (unreadable: every row is due,
    so a lost file costs one extra run, never a skipped one), saved as each row starts: a row a run never reached (a
    run stopped by its timeout) stays due. Exit 1 when any answered 400 or more. A credential that can't be read
    refuses that row (fail closed, posted); the other rows still run. A run while another holds gateway.ACTIONS_LOCK
    runs nothing: {"actions": "already running"}, exit 0."""
    if os.environ.get("SSH_CONNECTION"):   # a client runs the commands themselves, not this
        policy.refuse("actions-timer", f"{gateway.PROG}: --actions is for the actions timer only")
    # One run at a time: the timer's runs can't overlap, but a hand run during one could, and both would see the same
    # rows due (an action that posts, posted twice). A second run runs nothing and exits 0; the lock goes with the
    # run (its process ends, killed or not). No lock (the state directory can't be written, or can't be locked): it
    # runs unlocked, as the last-run file's write: more often than its interval, never less.
    try:
        os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
        lock = os.open(gateway.ACTIONS_LOCK, os.O_WRONLY | os.O_CREAT, 0o600)
    except OSError:
        lock = None
    try:
        locked = False
        if lock is not None:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError:
                policy.audit("call", target="actions", status="already-running")
                print(json.dumps({"actions": "already running"}, separators=(",", ":")))
                return 0
            except OSError:
                pass   # a filesystem without flock: unlocked, as above
        if not locked:   # in the journal, so a lasting cause doesn't turn the guard off unseen
            policy.audit("call", target="actions", status="unlocked")
        return _run_due(ts)
    finally:
        if lock is not None:
            os.close(lock)


def _run_due(ts):
    """run_actions' run, with its lock held."""
    try:
        with open(gateway.ACTIONS_STATE) as f:
            last = json.load(f)
        last = last if isinstance(last, dict) else {}
    except (OSError, ValueError):
        last = {}
    rc, out, now = 0, {}, time.time()
    rows = []
    for target, word, every in policy.PLUGINS.actions:   # the plugins' rows (api.action), in order
        if not callable(every):
            rows.append((target, word, f"{target} {word}", every, None))
        elif target in ts:
            try:   # one row per key; a plugin's bad file stops its own rows, never another plugin's
                rows += [(target, word, key, secs, prepare) for key, secs, prepare in every()]
            except SystemExit as e:
                out[target], rc = {"error": policy.exit_text(e)[:300]}, 1
            except Exception as e:   # a plugin's bug stops its rows alone
                out[target], rc = {"error": type(e).__name__}, 1
    for target, word, key, every, prepare in rows:
        prev = last.get(key)
        if target not in ts or (isinstance(prev, (int, float)) and 0 <= now - prev < every - ACTIONS_SLACK):
            continue
        last[key] = now   # before it runs: a row that's refused or fails (it fails alone) still waits its interval
        try:
            os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
            with open(os.open(gateway.ACTIONS_STATE + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                json.dump(last, f)
            os.replace(gateway.ACTIONS_STATE + ".new", gateway.ACTIONS_STATE)
        except OSError:
            pass   # runs anyway: more often than its interval, never less
        try:   # one row's refusal or failure (posted, logged) ends that row, not the run: the next box still runs
            if prepare:   # its refusal too: a failed row, not the run's exit 3
                prepare()
            status, res = policy.TARGETS[target].commands[word](word, ts)
        except SystemExit as e:
            status, res = 500, {"error": policy.exit_text(e)[:300]}
        except Exception as e:   # a bug in one row's command: that row fails, the next still runs
            status, res = 500, {"error": type(e).__name__}
        out[key] = res
        rc |= status >= 400
    policy.audit("call", target="actions", status=f"done:{len(out)}")
    print(json.dumps(out, separators=(",", ":")))
    return int(rc)


# The plugins (labgate.plugins): lib/plugins/*.py beside labgate-api, root 0644 in a root 0755
# directory, loaded at this module's import, once the core's targets are in. A plugin imports the core's
# modules (never this one). Each adds its targets (after the core's, in plugin
# name order), refusal reasons, notification kinds, actions, check lines, settings, commands, --help lines and secrets. A plugin that can't be used is
# left out alone: the core and the other plugins keep working, a call to its
# target or role is refused naming it (plugin_refused), check lists it and it's posted once (plugins_report).
# The plugins first, with every name labgate.yaml's targets: and the core take (a writes: rule may name a
# plugin's role, so the roles are known before the targets are made). Then the core's device targets: one per
# labgate.yaml targets: entry, in file order, each made by its type's module under the name the file gives it; then
# the plugins' targets after them.
policy.PLUGINS = plugins.load(gateway.PLUGIN_DIR, gateway.OWNER, None,
                       {"target": set(gateway.CFG.targets) | gateway.VERBS,
                        "role": policy.ROLES, "group kind": set(policy.GROUP_ICONS)})
policy.ROLES |= set(policy.PLUGINS.roles)
TYPE_MODULES = typemap.TYPE_MODULES
for _name, _t in gateway.CFG.targets.items():
    try:
        policy.TARGETS[_name] = TYPE_MODULES[_t.type].make(_t)
        policy.TARGETS[_name].downloads = targets.downloads_for(_t)   # the same for every type
        policy.TARGETS[_name].uploads = True
    except writes.RuleError as e:   # writes: names a preset its module hasn't, or a role (downloads: too) this
        # gateway hasn't
        gateway.CONFIG_ERROR = gateway.CONFIG_ERROR or f"{gateway.CONFIG_FILE}:{e.line}: {e}"
for _t in gateway.CFG.targets.values():   # a plugin's own secret (SECRET_KEYS, api.secret_key) is never a device's key,
    _why = gateway.target_problem(_t, (), policy.PLUGINS.secret_keys)   # a left-out plugin's either
    if _why:
        gateway.CONFIG_ERROR = gateway.CONFIG_ERROR or f"{gateway.CONFIG_FILE}:{_t.line}: {_why}"
policy.TARGETS.update(policy.PLUGINS.targets)
policy.SECURITY_REFUSALS |= policy.PLUGINS.refusals
policy.GROUP_ICONS.update(policy.PLUGINS.group_kinds)
policy.TIMER_KINDS |= policy.PLUGINS.timer_kinds
# the plugins' own settings, now they've said which they take; a left-out one's are skipped
if not gateway.CONFIG_ERROR:
    try:
        gateway.CFG.add_plugins(policy.PLUGINS.config_keys, skip=set(policy.PLUGINS.left_out),
                                skip_all="*" in policy.PLUGINS.left_out)
    except config.ConfigError as e:
        gateway.CONFIG_ERROR = str(e)


def main(argv):
    """One run's dispatch (_main): its exit code. A refusal (policy.Refused, exit 3, or 2 for usage) prints its
    message to stderr here, once, as it ends the run."""
    try:
        return _main(argv)
    except SystemExit as e:   # by attribute, not class: the tests' labgatecore loads a fresh copy of the modules
        if isinstance(getattr(e, "message", None), str):
            with contextlib.suppress(OSError):   # a dropped ssh session (BrokenPipeError) mustn't replace the exit
                print(e.message, file=sys.stderr)
        raise


def _main(argv):
    if "--actions" in argv:   # the actions timer's run (run_actions): always restricted, as the caller role
        actions_role()
    if argv[:1] == ["init"] and not gateway.restricted():   # on the gateway, before any labgate.yaml
        return setup.init(argv[1:])
    if gateway.CONFIG_ERROR:   # labgate.yaml can't be used: every call refused, first, naming the file and line
        policy.refuse("bad-config", f"{gateway.PROG}: {gateway.CONFIG_ERROR}")
    if "|" in (gateway.role() or ""):   # HL_ROLE and LABGATE_ROLE differ: neither is taken, restricted or not
        policy.refuse("unknown-role", f"{gateway.PROG}: role {policy._clean(gateway.role())[:20]} isn't one "
                                      f"{gateway.PROG} knows")
    if gateway.restricted() and gateway.role() not in policy.ROLES:   # fail closed, first
        # A role a left-out plugin asked for: refused naming it. A role nobody claimed: unknown-role, unless a plugin
        # whose register never ran (or an unreadable directory) is left out, when it may be one that plugin would have
        # added (a role its register adds, when the plugin fails on import): refused naming the left-out plugins.
        # Every role refusal is posted, whichever reason (a stray or forged key's probe), unlike a target's left-out
        # refusal. Never run as the caller role.
        if gateway.role() in policy.PLUGINS.role_claims or policy.PLUGINS.blind:
            policy.plugin_refused(gateway.role(""), post=True)
        policy.refuse("unknown-role",
                      f"{gateway.PROG}: role {policy._clean(gateway.role(''))[:20]} isn't one {gateway.PROG} knows")
    # init and allow: an admin on the gateway only, never from an SSH key (admin's and a
    # plugin role's included, before its prefix), before anything else they'd read
    if argv[:1] in (["init"], ["allow"]):
        if gateway.restricted():
            policy.refuse("setup-not-local", f"{gateway.PROG}: {argv[0]} is for an admin on the gateway itself, "
                                             "not over ssh")
        return setup.allow(argv[1:])
    # --import-keys is whatever deploys the gateway's, run as root on it (labgate.keys.import_keys): never through
    # labgate-ssh, as any word (as setkey there), before the option loop
    if "--import-keys" in argv and gateway.restricted():
        policy.refuse("import-keys-restricted", f"{gateway.PROG}: --import-keys is for the gateway's own host only")
    if argv[:1] == ["--import-keys"]:
        if len(argv) != 2:
            policy.refuse("usage", f"{gateway.PROG}: --import-keys takes one directory")
        return keys.import_keys(argv[1])
    # --fetch-secrets is the boot fetch's: through labgate-ssh, as the first word, refused before the option loop and
    # whatever comes after it (an option without a value, --help, --box, --slack-flush), after only the role checks
    # above (refusals too). A later first word (`--raw --fetch-secrets`) is refused
    # the same below, once the options are parsed.
    if argv[:1] == ["--fetch-secrets"] and gateway.restricted():
        policy.refuse("fetch-secrets-restricted", f"{gateway.PROG}: --fetch-secrets is for the boot fetch only")
    # A plugin's role (labgate.plugins.Role): through labgate-ssh its prefix goes first (`rollback 110` from a role
    # with prefix vm is `vm rollback 110`), so its words are parsed as any call's
    role = policy.PLUGINS.roles.get(gateway.role())
    if role is not None and role.prefix and gateway.restricted():
        argv = [role.prefix] + list(argv)
    if argv[:1] != ["--fetch-secrets"]:   # the fetch posts nothing before its reads: no Slack thread then
        policy.plugins_report()
    target_opts = {o: (n, fn) for n, t in policy.TARGETS.items() for o, fn in t.options.items()}   # a plugin target's --box, say
    opts = {"--jq": None, "--max": gateway.DEFAULT_MAX, **{o: None for o in target_opts}}
    raw, binary, args, i, given, sends = False, False, [], 0, set(), []
    ended = len(argv)   # where the options ended: at a -- the loop took as one (not an option's value), else the end
    while i < len(argv):
        a = argv[i]
        if a in opts or a in uploads.OPTIONS:
            if i + 1 >= len(argv) or (a == "--max" and not re.fullmatch(r"[0-9]{1,9}", argv[i + 1])):
                policy.audit("refused", target=a, reason="usage")
                print(f"{gateway.PROG}: {a} needs a value" + (" (a number, at most 9 digits)" if a == "--max" else ""),
                      file=sys.stderr)
                print(usage(), file=sys.stderr); return 2
            if a in uploads.OPTIONS:   # in order, and more than once
                sends.append((a, argv[i + 1]))
            else:
                opts[a] = int(argv[i + 1]) if a == "--max" else argv[i + 1]
                given.add(a)
            i += 2; continue
        if a == "--":   # the end of the options: what follows is words, so a path may start with - (--jq)
            args += argv[i + 1:]
            ended = i
            break
        if a == "--raw":
            raw = True
        elif a == "--binary":
            binary = True
        elif a in ("-h", "--help"):
            print(usage()); return 0
        else:
            args.append(a)
        i += 1
    refuse_bad_jq(opts["--jq"])   # before anything is read or sent; posted, so it never hides a later refusal
    if binary:   # only for a REST call: nothing else answers with a file; posted, as bad-jq is
        refuse_bad_binary(args, given)
    upload = upload_of(args, sends, binary) if sends else None   # posted when it can't be used, as those are
    # The plugins' roles, before anything reads secrets.env: a role with a prefix runs its commands and nothing else;
    # then another role's prefix is that role's alone (`vm …` from the caller role: vm-role); then a role without one
    # runs its commands or a REST call to its plugin's own targets, nothing else
    if role is not None and role.prefix:
        return _role_call(role, args, argv, opts, raw)
    for name, r in policy.PLUGINS.roles.items():
        if r.prefix and args[:1] == [r.prefix] and gateway.role() != name:
            policy.refuse(f"{name}-role", f"{gateway.PROG}: {r.prefix} is only for the {name} key")
    # help [--json] and classify (labgate.help): what this role may run, and the gateway's verdict on a call,
    # nothing sent; a plugin role's too (its own targets' call), unless its Role has help=False. A role with a prefix
    # never gets here: its one command took the call above (`vm help` is that role's own).
    # The enabled targets read secrets.env (HL_TARGETS, a key a target needs), never a credential; a Role with
    # reads_secrets=False gets them from the instance's default alone.
    if args[:1] in (["help"], ["classify"]):
        if gateway.restricted() and "--slack-flush" in argv:   # refused wherever it is through labgate-ssh, here too
            policy.refuse("slack-flush-restricted", f"{gateway.PROG}: --slack-flush is for the gateway's timer only")
        names = policy.enabled_targets(secrets.load_env() if role is None or role.reads_secrets else {})
        # the whole document unless --max was given (a client parsing it can't use a cut one)
        limit = opts["--max"] if "--max" in given else 0
        who = (gateway.role() if role is not None else gateway.role("") if gateway.restricted()
               else gateway.CALLER_ROLE, role)   # the role this run's calls are judged as
        return emit(*helpdoc.answer(args, names, who, opts["--jq"], binary), opts["--jq"], limit, raw)
    if role is not None:
        done = _role_call(role, args, argv, opts, raw)
        if done is not None:
            return done
    # Through labgate-ssh refused wherever it is, after -- too (the safe direction); on the gateway itself only as an
    # option, before --: `labgate-api pve GET -- --slack-flush` sends that path
    # (`--jq -- --slack-flush`: that -- is --jq's value, so the flush, as before)
    if "--slack-flush" in (argv if gateway.restricted() else argv[:ended]):
        if gateway.restricted():   # only labgate-slack.timer, never a client
            policy.refuse("slack-flush-restricted", f"{gateway.PROG}: --slack-flush is for the gateway's timer only")
        return slack_flush()
    for o, (name, fn) in target_opts.items():   # each once a run, None when not given: it checks and sets its target's
        try:   # its refusal (SystemExit) stands; a bug in it stops only calls to its own target
            fn(opts[o], args)
        except Exception as e:
            if args[:1] == [name]:
                policy.refuse("plugin-error",
                              f"{gateway.PROG}: {name}'s {o} option failed ({type(e).__name__}; refused, nothing sent)",
                       name)
    if args[:1] == ["--fetch-secrets"]:   # the boot fetch only
        # through labgate-ssh refused with anything else too, before the usage check (`--raw --fetch-secrets` must
        # be posted, not refused usage); a later word (a search query) is only a word
        if gateway.restricted():
            policy.refuse("fetch-secrets-restricted",
                          f"{gateway.PROG}: --fetch-secrets is for the boot fetch only")
        if argv != ["--fetch-secrets"]:
            policy.refuse("usage", f"{gateway.PROG}: --fetch-secrets takes nothing else")
        return secrets.fetch_secrets()
    if args[:1] == ["setkey"] and len(args) == 2:
        return keys.setkey(args[1])
    if args[:1] == ["delkey"] and len(args) == 2:
        return keys.delkey(args[1])
    env = secrets.load_env()
    ts = targets.connections(env)
    if args and args[0] in policy.PLUGINS.commands:   # a plugin's own command (api.command)
        policy.audit("call", target=args[0], status="start")   # so one whose plugin logs nothing leaves a line
        policy._LOGGED = False   # that line doesn't say how it ended: run still logs one that fails without its own
        return policy.PLUGINS.commands[args[0]](args, argv, env, ts)
    if args == ["--actions"]:
        return run_actions(ts)
    if args[:1] == ["check"]:
        policy.announce_admin("check")
        check(env, ts)
        policy.audit("call", target="check", status="done"); return 0
    if args and args[0] not in policy.TARGETS and policy.plugin_claim(args[0]):   # maybe a left-out plugin's target
        policy.plugin_refused(args[0])
    if args and args[0] in policy.TARGETS and args[0] not in ts:
        policy.refuse_disabled(args[0], env)
    if args and args[0] in ts and policy.TARGETS[args[0]].precheck:   # e.g. a mailbox's own verbs
        policy.TARGETS[args[0]].precheck(args)
    if args and args[0] in ts and policy.TARGETS[args[0]].words \
            and not (len(args) == 2 and args[1] in policy.TARGETS[args[0]].commands):   # aws: its own words, any number
        return emit(*policy.TARGETS[args[0]].words(args, ts), opts["--jq"], opts["--max"], raw)
    if len(args) == 2 and args[0] in ts and args[1] in policy.TARGETS[args[0]].commands:   # udm backup, udm backups
        write_call = policy.TARGETS[args[0]].help.get("write_calls", {}).get(args[1])
        if write_call:   # writes: before its credentials, as a REST call's (it checks again: --actions runs it too)
            policy.check_write(args[0], *write_call())
        targets.connect(ts, args[0])
        return emit(*policy.TARGETS[args[0]].commands[args[1]](args[1], ts), opts["--jq"], opts["--max"], raw)
    if len(args) < 3 or args[0] not in ts:
        # Only a short word as target=: a token pasted in the wrong place mustn't land in the journal
        first = args[0] if args else ""
        policy.audit("refused", target=first if re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,15}", first) else "?",
                     reason="usage")
        print(usage(), file=sys.stderr); return 2

    target, method, path = args[0], args[1], args[2]
    # help --json's access.methods: nothing else is sent, on any target, before its body is read or its own
    # gate asked; a security refusal (posted), as an odd method on a read-only or rules target was before
    if not policy.TARGETS[target].methods.get(method.lower()) and method.upper() not in writes.METHODS:
        policy.refuse("not-allowed", f"{gateway.PROG}: {target}: {policy._clean(method)[:20]} isn't a method "
                                     f"{gateway.PROG} sends, only {', '.join(writes.METHODS)} (refused, nothing sent)",
                      target)
    gate = policy.TARGETS[target].allowed
    sent = path if path.startswith("/") else "/" + path   # the path as it's sent (main adds the / below)
    rest_call = not policy.TARGETS[target].methods.get(method.lower())
    why = rest_call and policy.path_problem(sent)
    if why:   # for every role: its audit line and post must show what the device would get
        policy.refuse("not-allowed", f"{gateway.PROG}: {target}: {why} (refused, nothing sent)", target)
    # What's wrong with the words after the path is only noted: a usage refusal is journal only, so every check that
    # posts its refusal runs first, as if the words were right, and the call is refused below, before its credentials.
    body, fault = upload, None   # body None without one; writes: and the gates see what's sent, not the bytes
    if len(args) > 3 and rest_call:
        body, fault = read_body(target, method, sent, gate, args[3])
        fault = words_fault(target, method, sent, args) or fault
    elif len(args) > 3:   # hass ws, a plugin's verbs: one argument
        fault = ("usage", f"{target} {method.lower()} takes one argument (quote it: "
                          f"\"{target} {method.lower()} '…'\" over ssh)")

    why = gate and rest_call and gate_refusal(gate, method, sent, body, fault)
    if why:   # before its credentials: a refused call reads none
        policy.refuse("not-allowed", f"{gateway.PROG}: {target}: {why} (refused, nothing sent)", target)
    if rest_call:   # labgate.yaml's writes:, before its credentials
        policy.check_write(target, method, sent, body)
    elif method.lower() == "ws" and policy.TARGETS[target].ws_read:   # hass ws: its message (hass_ws_call checks again,
        try:   # and refuses one that isn't JSON)
            policy.check_write(target, "WS", "", msg=common.load_json(path))
        except json.JSONDecodeError:
            pass
    elif method.lower() == "listen" and policy.TARGETS[target].listen and (not fault or is_json(path)):
        listen.check(target, path)   # its message too (listen.call checks again); not one split up for want of quotes
    if binary:   # labgate.yaml's downloads:, after writes: (a download that counts as a write needs both)
        policy.check_download(target, method, sent)
    if upload and gateway.MAX_UPLOAD and upload.size > gateway.MAX_UPLOAD:
        policy.refuse("not-allowed", f"{gateway.PROG}: {target}: {upload.size} bytes is over "
                                     f"{gateway.MAX_UPLOAD // (1024 * 1024)} MiB (gateway.max_upload_mib; refused, "
                                     "nothing sent)", target)
    if fault:
        policy.refuse(fault[0], f"{gateway.PROG}: {fault[1]} (refused, nothing sent)", target)
    # its credentials first (the boot fetch's copy for a secret-refs key): a failure refuses before anything is sent
    conn = targets.connect(ts, target)
    owner = policy.TARGETS[target].owner
    why = owner and not policy.TARGETS[target].methods.get(method.lower()) and owner(conn, method.upper(), sent, body)
    if why:   # e.g. a plugin target's own check: its own read went, the call itself didn't
        policy.refuse("not-allowed", f"{gateway.PROG}: {target}: {why} (refused, the edit wasn't sent)", target)
    special = policy.TARGETS[target].methods.get(method.lower())   # hass ws
    if special:
        status, out = special(env, path)
        if getattr(out, "lost", False):   # listen's: the events that came, then exit 1, as the device went away
            return emit(status, out, opts["--jq"], opts["--max"], raw) or 1
    else:
        if not path.startswith("/"):
            path = "/" + path
        logged = (target, method.upper(), policy.logged_path(target, method, path, body))
        policy.announce_call(*logged)
        if binary:
            return download(conn, method, path, body, logged, raw)
        # an upload's audit line has the files' names and size, never what's in them
        sent_files = {"fname": upload.names, "size": upload.size} if upload else {}
        with policy.no_hangup():
            try:
                if upload:
                    status, out = http.upload(*conn, method, path, uploads.Stream(upload))
                else:
                    status, out = http.rest(*ts[target], method, path, body,
                                            redirects=policy.TARGETS[target].redirects)
            except Exception as e:
                if isinstance(e, uploads.UploadStopped):
                    sent_files["size"] = e.size   # what was passed on
                policy.audit("call", *logged, status=f"error:{type(e).__name__}", **sent_files)
                sys.exit(f"{gateway.PROG}: {type(e).__name__}: {e}")
            policy.audit("call", *logged, status=status, **sent_files)
    return emit(status, out, opts["--jq"], opts["--max"], raw)


MAX_BODY = 16 * 1024 * 1024   # characters of a JSON body on stdin (a file goes by --form-file or --upload, not held)


def read_body(target, method, sent, gate, src):
    """(a REST call's JSON body, None), or (writes.UNKNOWN_BODY, why it can't be used: a refusal's reason and message)
    for _main to refuse with once the checks that post have run. Stdin isn't read for a call that takes no body."""
    try:
        if src in ("@-", "@/dev/stdin"):
            fault = read_fault(target, method, sent)
            if fault:
                return writes.UNKNOWN_BODY, fault
            refuse_early(target, method, sent, gate)
            text = sys.stdin.read(MAX_BODY + 1)
            if len(text) > MAX_BODY:
                return writes.UNKNOWN_BODY, ("bad-body", f"body is over {MAX_BODY // (1024 * 1024)} MiB")
        elif src.startswith("@"):
            # Through labgate-ssh a body must not come from a file on the gateway: it could be the secrets.
            if gateway.restricted():
                return writes.UNKNOWN_BODY, ("file-body", "@file bodies are disabled here; pipe the JSON and use @-")
            with open(src[1:]) as f:
                text = f.read()
        else:
            text = src
        return common.load_json(text), None
    except OSError as e:   # only on the gateway itself: no such file, or not one this user can read
        return writes.UNKNOWN_BODY, ("bad-body", f"body: {policy._clean(src[1:])[:200]} can't be read "
                                                 f"({type(e).__name__})")
    except ValueError:   # not JSON, nested too deep, or not UTF-8
        return writes.UNKNOWN_BODY, ("bad-body", "body is not valid JSON")


def words_fault(target, method, sent, args):
    """Why a REST call can't have the words after its path (a refusal's reason and message), or None: more than a body,
    or a body on a read."""
    if len(args) > 4:
        return "usage", (f"{target}: {len(args) - 4} word(s) too many after the body: a call is <target> <METHOD> "
                         "<path> [body], a body with spaces in it in quotes")
    return read_fault(target, method, sent)


def read_fault(target, method, sent):
    """Why this call can't have a body at all (as words_fault), or None: a GET or HEAD that is a read (the journal shows
    no body, so a read is only its path; role admin may send one: a few APIs read a query from it). A GET that counts
    as a write is writes:'s to judge, body included."""
    if method.upper() in ("GET", "HEAD") and policy.is_read(target, method, sent) \
            and not (gateway.restricted() and gateway.role() == "admin"):
        return "bad-body", f"{target}: a {method.upper()} that only reads takes no body: leave it out"
    return None


def gate_refusal(gate, method, sent, body, fault):
    """A target's own gate (Target.allowed) on a call: why not, or None. A body that can't be used
    (writes.UNKNOWN_BODY) is refused after this anyway: a gate that can't judge without one is asked as if there were
    none, so what it refuses for the path alone is still posted. Its reason may then only be that there's no body, so
    what's wrong with the words (fault) is said beside it. None if it can't judge that either."""
    if body is not writes.UNKNOWN_BODY:
        return gate(method.upper(), sent, body)
    with contextlib.suppress(Exception):
        return gate(method.upper(), sent, body)
    try:
        why = gate(method.upper(), sent, None)
    except Exception:
        return None
    return why and f"{why} (judged without the body; also: {fault[1]})"


def is_json(text):
    try:
        common.load_json(text)
    except ValueError:
        return False
    return True


def refuse_early(target, method, sent, gate):
    """Before a REST call's body is read from stdin: the refusals no body could change, as classify finds them
    (writes.UNKNOWN_BODY), so a call that can't go is refused unread. The call's own checks follow, with the body. A
    gate that can't judge without one (a plugin's) is left to those."""
    try:
        why = gate and gate(method.upper(), sent, writes.UNKNOWN_BODY)
    except Exception:
        why = None
    if why:
        policy.refuse("not-allowed", f"{gateway.PROG}: {target}: {why} (refused, nothing sent)", target)
    policy.check_write(target, method, sent, writes.UNKNOWN_BODY)


def refuse_bad_binary(args, given):
    """--binary where it means nothing: bad-binary, before anything is read or sent. Exit 2 but posted through
    labgate-ssh, for refuse_bad_jq's reason: it's checked right after it, before the call's own refusals, so a journal-only
    one would let a caller add --binary to silence the post of whatever it would otherwise have been refused."""
    if args[:1] == ["classify"]:   # answers with JSON, about the call --binary would make
        return
    if given & {"--jq", "--max"}:
        policy.refuse("bad-binary", f"{gateway.PROG}: --binary gives the file as it is: not with --jq or --max "
                                    "(refused, nothing sent)")
    t = policy.TARGETS.get(args[0]) if len(args) > 2 else None
    if t is None or t.words or args[1].upper() not in set(writes.METHODS) - {"HEAD"}:
        policy.refuse("bad-binary", f"{gateway.PROG}: --binary is for a REST call that can return a file: "
                                    "<target> <METHOD> <path> --binary (any method but HEAD; refused, nothing sent)")


def upload_of(args, sends, binary):
    """The uploads.Upload that sends (the upload options as given) describes, or bad-upload: options that can't be used,
    a call that can't take a file, or one on the read allowlist, since an upload is always a write (announced first,
    refused on a read-only target). Before anything is read or sent; exit 2 but posted, for refuse_bad_binary's
    reason."""
    def bad(why):
        policy.refuse("bad-upload", f"{gateway.PROG}: {why} (refused, nothing sent)")
    t = policy.TARGETS.get(args[0]) if len(args) == 3 else None
    if t is None or t.words or args[1].upper() not in uploads.METHODS:
        bad(f"{', '.join(uploads.OPTIONS)} are for a REST call without another body: <target> "
            f"<{'|'.join(uploads.METHODS)}> <path>")
    if binary:
        bad("a call that sends a file can't ask for one: not with --binary")
    if not t.uploads:
        bad("this target takes no files")
    if policy.is_read(args[0], args[1], args[2] if args[2].startswith("/") else "/" + args[2]):
        bad("this call only reads, so it takes no file")
    try:
        return uploads.parse(sends)
    except uploads.BadUpload as e:
        bad(e)


def _to_stdout(data):
    """data straight to stdout, unbuffered: a client that went away fails here (BrokenPipeError), not at exit."""
    view = memoryview(data)
    while view:
        view = view[os.write(sys.stdout.fileno(), view):]


def download(conn, method, path, body, logged, raw):
    """A --binary call, once it's allowed and announced: the file's bytes on stdout as they come, and on stderr its
    type and size (not with --raw) or why it failed; stdout then has nothing, or the part that came. Its audit line has
    the type and size, never the content. Exit 0 for a whole file, or for one whose size the device never gave: that
    can't be checked, so stderr says it, with --raw too."""
    base, headers, _, ctx = conn
    with policy.no_hangup():
        try:
            status, size, ctype, sized, error = http.download(base, headers, ctx, method, path, body, _to_stdout,
                                                             policy.TARGETS[logged[0]].redirects)
        except http.DownloadStopped as e:
            policy.audit("call", *logged, status="error:DownloadStopped", size=e.size, ctype=e.ctype)
            sys.exit(f"{gateway.PROG}: DownloadStopped: {e}")
        except Exception as e:
            policy.audit("call", *logged, status=f"error:{type(e).__name__}")
            sys.exit(f"{gateway.PROG}: {type(e).__name__}: {e}")
        if error is not None:
            policy.audit("call", *logged, status=status)
        else:
            policy.audit("call", *logged, status=status, size=size, ctype=ctype)
    if error is not None:   # never on stdout: it would be saved as the file
        print(f"HTTP {status}\n{error[:gateway.DEFAULT_MAX]}".rstrip(), file=sys.stderr)
        return 1
    if not raw:
        print(f"{ctype}, {size} bytes", file=sys.stderr)
    if not sized:
        print(f"{gateway.PROG}: the device didn't say how big the file is, so it can't be checked that all of it came",
              file=sys.stderr)
    return 0


def _role_call(role, args, argv, opts, raw):
    """A plugin role's call (labgate.plugins.Role): one of its commands (its exit code), None for a REST call to one
    of its plugin's own targets (main goes on with it), else refused (role.only). Its targets must still be a
    plugin's: never a labgate.yaml target of that name (refused at load, gateway; checked here in case the plugin
    directory couldn't be listed then)."""
    if args[:1] and args[0] in role.commands:
        return emit(*role.commands[args[0]](args, argv), opts["--jq"], opts["--max"], raw)
    if len(args) >= 3 and args[0] in role.targets and args[0] in policy.PLUGINS.targets \
            and args[0] not in gateway.CFG.targets:
        return None
    policy.refuse(*role.only)


USAGE_END = "\n\ntargets:"   # what follows the commands in the docstring: the plugins' lines go before it


def usage():
    """The usage text: this module's docstring, with each loaded plugin's lines (api.usage) after the core's commands,
    naming the program as it was run."""
    lines = policy.PLUGINS.usage_lines if policy.PLUGINS else []
    full = __doc__.replace(USAGE_END, "".join(f"\n  labgate-api {c:<38} # {n}" for c, n in lines) + USAGE_END, 1)
    if gateway.PROG == "labgate-api":
        return full
    grow = len(gateway.PROG) - len("labgate-api")

    def line(m):   # the name in place of labgate-api, a usage line's # comment kept in its column where its padding allows
        text = f"{m.group(1)}{gateway.PROG}{m.group(2)}"
        pad = re.search(r"( +)(# .*)$", text)
        if pad and len(pad.group(1)) > 1:
            text = text[:pad.start()] + " " * max(1, len(pad.group(1)) - grow) + pad.group(2)
        return text
    return re.sub(r"(?m)^( *)labgate-api(:? .*)$", line, full)


def run(argv):
    """labgate-api's whole run (the entry's): main(argv)'s exit code. The program's name in messages is gateway.PROG, which the
    entry sets from its argv[0] (labgate-api, or a link's name)."""
    try:
        return main(argv)
    except BaseException as e:
        # Anything that ends the run before a line was written (bad options, secrets.env mode, a bad url…)
        # is still logged, so no run through labgate-ssh goes unrecorded (usage errors log refused/usage in main; --help
        # and a clean exit stay unlogged).
        if not policy._LOGGED and not (isinstance(e, SystemExit) and e.code in (0, None)):
            policy.audit("refused", reason=f"error:{type(e).__name__}")
        raise

