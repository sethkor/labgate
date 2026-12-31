"""labgate.targets.frigate: Frigate, the NVR (type frigate): signed in to on each call, its reads from a fixed list,
read-only until writes: allows a call.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import re
from urllib.parse import urlparse

from labgate import help as helpdoc   # not the builtin help
from labgate import http, policy, targets
from labgate.targets import NoUserName, SignInFailed, Target

# Frigate has no long-lived API token: POST /api/login takes a user name and password, and its answer sets a cookie that
# holds a JWT, which is then sent as a Bearer token. labgate signs in on every call and keeps the token nowhere, so it
# has none to renew or to leak from a file. (As Frigate 0.18.4 does it.)
JWT = r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
COOKIE = re.compile(rf"\s*([A-Za-z0-9_-]+)=\"?({JWT})\"?\s*(?:;.*)?", re.DOTALL)
COOKIE_NAME = "frigate_token"   # its default (auth.cookie_name); under another name, the one cookie that holds a JWT


def token_in(cookies):
    """The JWT in a sign-in's Set-Cookie headers, or None."""
    found = dict(m.groups() for m in map(COOKIE.fullmatch, cookies) if m)
    return found.get(COOKIE_NAME) or (next(iter(found.values())) if len(found) == 1 else None)


def sign_in(base, ctx, user, password):
    """A token for user, or SignInFailed. Frigate's own error text isn't passed on: the status says it all."""
    try:
        status, got, ok = http._send(base, {}, ctx, "POST", "/login", {"user": user, "password": password},
                                     lambda r: r.headers.get_all("Set-Cookie") or [])
    except http.CertNotVerified as e:
        raise SignInFailed(str(e)) from None
    except http.WriteUnsure as e:   # a sign-in changes nothing: only why
        raise SignInFailed(f"couldn't sign in ({e.why})") from None
    except Exception as e:   # unreachable, a dropped connection…
        raise SignInFailed(f"couldn't sign in ({type(e).__name__}: {e})") from None
    if not ok:
        why = {401: "it refused the user name or password",
               404: "no sign-in there: its authentication is off (auth: enabled: false), or url: isn't its port 8971",
               429: "too many sign-ins: its failed_login_rate_limit counts every sign-in, and labgate makes one for each "
                    "call, so raise it"}.get(status, "it refused the sign-in")
        raise SignInFailed(f"couldn't sign in (HTTP {status}): {why}")
    token = token_in(got)
    if not token:
        raise SignInFailed("couldn't sign in: the answer had no token. Is url: Frigate's port 8971?")
    return token


# The paths that may be read. A list, not everything but a few: /config leaves some passwords in, /metrics has the
# cameras' ffmpeg command lines, /go2rtc/streams and /ffprobe deal in stream addresses, /logs can hold the first admin
# password, and some GETs make Frigate connect to an address the caller gives. A path is added with a test, once its
# answer is known to hold no secret and never to end (GET /<camera> is an endless video). Known for a viewer: an
# administrator's /stats has the ffmpeg command lines too, and gave a camera's password on a real 0.18.4.
_S = "[A-Za-z0-9_-][A-Za-z0-9_.-]*"   # one segment, never . or ..; short, as an MCP tool's description lists every path
_CAMERA = "(?!(?:logs|go2rtc)/)" + _S   # /logs/<service> and /go2rtc/streams/<name> can have a camera path's shape
_SPAN = f"/start/{_S}/end/{_S}"
READS = (
    r"/(?:version|profile|stats|labels|sub_labels|recognized_license_plates|event_ids|review_ids)",
    r"/timeline(?:/hourly)?",
    rf"/events(?:/{_S})?",   # /events/<id>, and /events/summary, explore and search
    rf"/events/{_S}/(?:snapshot\.jpg|snapshot-clean\.webp|thumbnail\.(?:jpg|webp)|clip\.mp4|preview\.gif)",
    rf"/review(?:/{_S})?",   # /review/<id>, and /review/summary
    rf"/review/(?:activity/motion|event/{_S}|{_S}/clip\.mp4|{_S}/preview)",
    rf"/exports(?:/{_S})?",
    r"/recordings/(?:summary|unavailable)",
    rf"/preview/{_S}{_SPAN}(?:/frames)?",
    rf"/preview/{_S}/thumbnail\.(?:jpg|webp)",
    rf"/{_CAMERA}/latest\.(?:jpg|jpeg|png|webp)",
    rf"/{_CAMERA}/recordings(?:/summary)?",
    rf"/{_CAMERA}/recordings/{_S}/snapshot\.(?:jpg|jpeg|png)",
    rf"/{_CAMERA}{_SPAN}/(?:clip\.mp4|preview\.mp4|preview\.gif)",
    rf"/{_CAMERA}/{_S}/(?:best\.jpg|snapshot\.jpg|thumbnail\.jpg|clip\.mp4)",
)


def frigate_allowed(method, path, body):
    """None when this call may go on, else why not, for every role: no path Frigate would read as another one, a GET or
    HEAD only of READS, and no call of the sign-in, which is the gateway's. What may be written is writes:'s to say
    (policy.check_write)."""
    p = path.split("?", 1)[0]
    # Frigate's nginx decodes and tidies a path before it looks at it, so /%6cogin and /x/../login are its sign-in too
    if "%" in p or "\\" in p or "//" in p or "#" in p or any(s in (".", "..") for s in p.split("/")):
        return f"{method} {policy.path_only(path)}: no encoded characters, ., .., //, # or \\ in a Frigate path"
    if p.strip("/").lower() == "login":
        return f"{method} /login: the gateway signs in itself"
    if method in ("GET", "HEAD") and not any(re.fullmatch(r, p) for r in READS):
        return (f"{method} {policy.path_only(path)}: not one of the reads labgate allows on Frigate, since some of its "
                "answers hold passwords or never end (GET /stats names the cameras; docs/devices.md, \"Frigate\", has "
                "the list)")
    return None


# Named write rule sets for writes: [<preset>, …] (none yet)
PRESETS = {}


def frigate_doc(w, role):
    """help --json's access entry for a target whose writes: is w (a labgate.writes.Writes)."""
    return {"methods": helpdoc.METHODS, "path_guards": [*helpdoc.GUARDS, helpdoc.DOTDOT],
            "reads": [{"methods": ["GET", "HEAD"], "path": p} for p in READS],
            "writes": helpdoc.writes_doc(w, role)}


TYPE = "frigate"


def make(t):
    """The Target for labgate.yaml's entry t (a config.Target of this type). Its certificate is checked by chain and name,
    or, with cert_sha256, pinned: Frigate makes itself one that names no host. Enabled only once its password is in
    secrets.env (needs)."""
    user, password = t.key("username"), t.key("password")
    w = targets.writes_for(t, PRESETS)

    def base(env):
        return targets.device_url(t.name) + "/api"

    def ctx(env):
        if t.cert_sha256:
            return http.pinned_tls(t.cert_sha256, t.name, urlparse(base(env)).port or 443, t.min_tls)
        return http.tls(env, t.prefix, t.min_tls)

    def auth(env):
        name, secret = env.get(user), env.get(password)
        if not name:
            raise NoUserName(f"no {user} in secrets.env (an admin's setkey {user})")
        return {"Authorization": f"Bearer {sign_in(base(env), ctx(env), name, secret)}"}
    return Target(
        base=base,
        auth=auth,
        ctx=ctx,
        probe=("GET", "/version"),
        allowed=frigate_allowed,
        pin=t.cert_sha256,
        needs=password,
        writes=w,
        title="Frigate", help={"call": "REST call under /api, reads from a fixed list, e.g. GET /events?limit=10",
                               "access": lambda role: frigate_doc(w, role)})
