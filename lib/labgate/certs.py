"""labgate.certs: the daily certificate check, run from labgate-api --slack-flush, and check's cert lines.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import json, os, socket, ssl, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urlparse

from labgate import gateway, http, policy, secrets

CERT_FILE = os.path.join(gateway.STATE_DIR, "certs.json")         # the daily certificate check's last day and problems
CERT_MIN_DAYS = gateway.CFG.min_days                               # days left before a certificate is a problem
# local time: the daily check runs at the first flush from it
CERT_HOUR = gateway.CFG.check_hour
# s, connect and handshake each; endpoints are checked in parallel
CERT_TIMEOUT = 5

def cert_endpoints(env, pins=None):
    """(host, port) of every https endpoint of the enabled targets, in TARGETS order, once each:
    each device target's URL, each Proxmox VE node's included. With pins, a dict, a pinned target's endpoint (access)
    is listed once per pin instead, as (host, port, pin), and pins gets {(host, port, pin): the first target with
    it, for the message}: each is checked by its pin instead of by chain and name, so two targets on one endpoint
    with different pins both have theirs checked."""
    seen = []
    for n in policy.enabled_targets(env):
        base = policy.TARGETS[n].base(env)   # the URLs only: no credential is read
        pin = policy.TARGETS[n].pin if pins is not None else None   # "": pinned, no pin set (refused)
        for b in (base if isinstance(base, list) else [base]):
            u = urlparse(b)
            port = u.port or {"https": 443, "imaps": 993}.get(u.scheme)
            ep = (u.hostname, port) if pin is None else (u.hostname, port, pin)
            if u.scheme in ("https", "imaps") and u.hostname and ep not in seen:   # imaps: a plugin's (implicit TLS)
                seen.append(ep)
                if pin is not None:
                    pins[ep] = n
    return seen


def negotiated(sock):
    """A TLS connection's version, and its key exchange where Python can tell (3.15 and later): "TLS 1.3, key exchange
    X25519MLKEM768". For check to show: never a problem by itself."""
    try:
        group = getattr(sock, "group", lambda: None)()
    except NotImplementedError:   # Python 3.15 or later built with an OpenSSL before 3.2
        group = None
    return (sock.version() or "TLS").replace("TLSv", "TLS ") + (f", key exchange {group}" if group else "")


def pinned_status(host, port, pin, name=None):
    """cert_status for a pinned endpoint: ok when it serves exactly the pinned certificate (its expiry isn't checked:
    the pin is the check, and a new certificate is a problem until the pin changes)."""
    where = f"{host}:{port}"
    try:
        with socket.create_connection((host, port), timeout=CERT_TIMEOUT) as sock:
            with http.pinned_tls(pin, name, port).wrap_socket(sock, server_hostname=host) as tls:
                how = negotiated(tls)
    except ssl.SSLCertVerificationError as e:
        return "problem", f"{where}: {e.verify_message}"
    except ssl.SSLError as e:
        return "problem", f"{where}: TLS failed ({e.reason or type(e).__name__})"
    except OSError as e:
        return "unreachable", f"{where}: unreachable ({type(e).__name__}), not checked"
    return "ok", f"{where}: ok, the pinned certificate; {how}"


def cert_status(host, port, now):
    """("ok" | "problem" | "unreachable", text) for one endpoint's certificate, fully verified (chain and name).
    Can't connect or the connection drops: "unreachable", never a problem (other checks own reachability).
    A TLS failure, a certificate that doesn't verify or has fewer than CERT_MIN_DAYS left: "problem"."""
    where = f"{host}:{port}"
    try:
        with socket.create_connection((host, port), timeout=CERT_TIMEOUT) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                cert, how = tls.getpeercert(), negotiated(tls)
    except ssl.SSLCertVerificationError as e:
        return "problem", f"{where}: doesn't verify ({e.verify_message})"
    except ssl.SSLError as e:
        return "problem", f"{where}: TLS failed ({e.reason or type(e).__name__})"
    except OSError as e:
        return "unreachable", f"{where}: unreachable ({type(e).__name__}), not checked"
    try:
        end = ssl.cert_time_to_seconds(cert["notAfter"])
    except (KeyError, TypeError, ValueError):
        return "problem", f"{where}: no expiry date in the certificate"
    days = int((end - now) // 86400)
    when = datetime.fromtimestamp(end, gateway.LOCAL_TZ).strftime("%a %d %b %Y")
    if days < CERT_MIN_DAYS:
        return "problem", f"{where}: expires {when} ({days} days left)"
    return "ok", f"{where}: ok, expires {when} ({days} days); {how}"


def cert_statuses(env, now):
    """cert_status for every endpoint, in parallel (at most about 2 × CERT_TIMEOUT in all), in endpoint order."""
    pins = {}
    eps = cert_endpoints(env, pins)
    with ThreadPoolExecutor(max_workers=max(1, len(eps))) as ex:
        return list(ex.map(lambda ep: pinned_status(*ep, pins[ep]) if ep in pins else cert_status(*ep, now), eps))


def cert_flush():
    """The daily certificate check, from labgate-api --slack-flush: once a local day (gateway.timezone), at the first
    flush from CERT_HOUR, check every endpoint and post to the alerts channel while any has a problem (so a reminder
    each day), and once "OK again" when the last one clears. The day is saved before posting, so a failure here
    never repeats it every minute. Fails open: any error skips today's check; it never stops the flush. A
    configuration targets.connections() refuses (a name in HL_TARGETS labgate-api doesn't know) skips it too, but
    says so in a post, once a day.
    HL_TEST_NOW (epoch seconds) stands in for the clock in tests; clients can't set it (sshd passes no
    environment, labgate-ssh drops it, and --slack-flush is refused to them)."""
    try:
        now = float(os.environ.get("HL_TEST_NOW") or time.time())
        local = datetime.fromtimestamp(now, gateway.LOCAL_TZ)
        day = local.strftime("%Y-%m-%d")
        try:
            with open(CERT_FILE) as f:
                st = json.load(f)
            if not isinstance(st, dict):
                st = {}
        except (OSError, ValueError):
            st = {}
        if local.hour < CERT_HOUR or st.get("day") == day:
            return
        try:
            env = secrets.load_env()
        except (SystemExit, OSError):   # secrets.env unreadable or not 600: the default URLs still say where to look
            env = {}
        prev = st.get("problems")
        prev = [p for p in prev if isinstance(p, str)] if isinstance(prev, list) else []
        try:
            statuses = cert_statuses(env, now)
        except (SystemExit, secrets.SecretUnavailable) as e:
            # targets.connections() refuses the configuration (a target with no url, a name in HL_TARGETS
            # labgate-api doesn't know): every call fails on it too, but this check would otherwise skip every day without a
            # word. Said once a day; yesterday's problems are kept, not cleared.
            _cert_save(day, prev)
            why = policy.exit_text(e) if isinstance(e, SystemExit) else str(e)
            policy.post_or_spool(f":warning: {gateway.GW}: today's certificate check didn't run: "
                          f"`{policy.slack_text(why[:300])}`. "
                          "Every call fails on it too until it's fixed")
            return
        problems = sorted(t for k, t in statuses if k == "problem")
        # A previous problem whose endpoint is unreachable today wasn't re-checked: it's kept in the state (not
        # posted as today's), and there's no "OK again" for it while it is (review).
        unreachable = {t.split(": ", 1)[0] for k, t in statuses if k == "unreachable"}
        carried = [p for p in prev if p.split(": ", 1)[0] in unreachable]
        # Fixed: a previous problem whose endpoint was checked today and is no problem now. With none carried
        # that's the usual "OK again"; with some carried, the fixed ones are still announced.
        bad_now = {t.split(": ", 1)[0] for t in problems}
        fixed = [p for p in prev if p not in carried and p.split(": ", 1)[0] not in bad_now]
        _cert_save(day, sorted(problems + carried))
        if problems:
            lines = "\n".join(policy.slack_text(p) for p in problems)
            policy.post_or_spool(f":lock: {gateway.GW}: certificates (fewer than {CERT_MIN_DAYS} days left, or not "
                                 "verifying):"
                          f"\n```{lines}```\nAll of them: `{gateway.hint('client_ssh')} check`")
        elif prev and not carried:
            lines = "\n".join(policy.slack_text(p) for p in prev)
            policy.post_or_spool(f":white_check_mark: {gateway.GW}: certificates OK again. Was:\n```{lines}```")
        elif fixed:
            lines = "\n".join(policy.slack_text(p) for p in fixed)
            still = "\n".join(policy.slack_text(p) for p in carried)
            policy.post_or_spool(f":white_check_mark: {gateway.GW}: certificates OK again. Was:\n```{lines}```\n"
                          f"Not checked today (unreachable), still listed:\n```{still}```")
    except (Exception, SystemExit):   # SystemExit: load_env's, or anything else; never stops the flush
        pass


def _cert_save(day, problems):
    """certs.json: the day checked and the problems to carry, written before anything is posted."""
    os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
    tmp = CERT_FILE + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump({"day": day, "problems": problems}, f)
    os.rename(tmp, CERT_FILE)
