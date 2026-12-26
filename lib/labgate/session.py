"""labgate.session: signing in to a UniFi OS console as a local user (LocalUser), for the few calls its API key can't make.

The console answers a sign-in with a cookie, which works until it runs out. Each labgate call is a run of its own, so the
session is kept in a file only the gateway user can read, and used until it ends: signing in for every call would soon
meet the console's limit on sign-ins. A name's patch point (tests) is this module's attribute, read at each call. Stdlib
only; every import at the top (install.sh swaps lib/ under running calls).
"""
import base64, contextlib, fcntl, hashlib, hmac, json, os, re, tempfile, time

from labgate import gateway, http, targets
from labgate.secrets import SecretUnavailable
from labgate.targets import NoUserName, SignInFailed

JWT = r"[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+"
COOKIE = re.compile(rf"\s*((?:UOS_)?TOKEN)=({JWT})\s*(?:;.*)?", re.DOTALL)   # the two names UniFi OS gives it
CSRF = re.compile(r"[!-~]{1,512}")
AGAIN = 60          # s: after a sign-in, good or refused, no other for this long, whatever the calls answer
EARLY = 60          # s before a session ends when it's no longer used
LIFE = 3600         # s a session is used when its cookie doesn't say
LONGEST = 86400     # s it's used at most
LOCK_WAIT = 45      # s to wait for another call's sign-in


class SignInRefused(SignInFailed):
    """The console answered the sign-in, but not with a session: not tried again for AGAIN seconds."""


def lifetime(payload):
    """How long a session lasts, in seconds, from its cookie's middle part. Its own two times are compared, not one with
    the gateway's clock, which may differ from the console's."""
    try:
        got = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        life = int(got["exp"]) - int(got["iat"])
    except (ValueError, KeyError, TypeError, OverflowError):
        return LIFE
    return min(life, LONGEST) if life > 0 else LIFE


def sign_in(base, ctx, user, password):
    """A new session: {"cookie", "csrf", "life"}, or SignInFailed. The console's own error text isn't passed on."""
    try:
        status, got, ok = http._send(base, {}, ctx, "POST", LocalUser.LOGIN,
                                     {"username": user, "password": password, "rememberMe": False},
                                     lambda r: (r.headers.get_all("Set-Cookie") or [], r.headers.get("X-CSRF-Token")))
    except http.CertNotVerified as e:
        raise SignInFailed(str(e)) from None
    except Exception as e:   # unreachable, a dropped connection…
        raise SignInFailed(f"couldn't sign in ({type(e).__name__}: {e})") from None
    if not ok:
        why = {401: "it refused the user name or password",
               403: "it refused the user name or password",
               429: "too many sign-ins: wait a few minutes"}.get(
                   status, "the console has a problem of its own" if status >= 500 else
                   "it refused the sign-in. The user must be a local one, without a second sign-in step")
        raise SignInRefused(f"couldn't sign in (HTTP {status}): {why}")
    found = next((m for m in map(COOKIE.fullmatch, got[0]) if m), None)
    if not found:
        raise SignInRefused("couldn't sign in: the answer had no session. Is url: a UniFi OS console?")
    csrf = got[1] if got[1] and CSRF.fullmatch(got[1]) else ""
    return {"cookie": f"{found[1]}={found[2]}", "csrf": csrf, "life": lifetime(found[3])}


class LocalUser:
    """A target's login (Target.login): t is its config.Target, ctx(env) its TLS context, takes(method, path) says
    whether a call goes with this session, and probe is check's path. Its user name and password are the target's
    optional key slots, read only for a call it takes."""
    LOGIN = "/api/auth/login"

    def __init__(self, t, ctx, takes, probe):
        self.t, self.ctx, self.takes, self.probe = t, ctx, takes, probe

    def key_names(self):
        """Its two secrets.env keys' names, user name first; [] when a name is taken by something else."""
        names = [self.t.key("username"), self.t.key("password")]
        return [] if None in names else names

    def set_up(self, env):
        """Whether an admin has saved either."""
        return any(k in env for k in self.key_names())

    def credentials(self, env):
        names = self.key_names()
        if not names:
            raise NoUserName(f"this needs a local user, and the usual names for its keys are taken: name two others in "
                             f"targets.{self.t.name}.keys (username, password)")
        values = [env.get(k) for k in names]
        lacking = [k for k, v in zip(names, values, strict=True) if not v]
        if lacking:
            raise NoUserName("this needs a local user on the console as well as the API key: no "
                             f"{' or '.join(lacking)} in secrets.env (docs/devices.md, \"UniFi Protect\", says how)")
        return values

    def connect(self, env, refused=None):
        """(base, headers, unwrap, ctx), as Target.connect, with the session's headers: the kept session, else a new one.
        refused: the headers the console has just answered 401, so that session isn't used again; None then means that
        it was new, and signing in again wouldn't help."""
        user, password = self.credentials(env)
        base, ctx = targets.device_url(self.t.name), self.ctx(env)
        with self._locked() as keep:
            now, who = time.time(), json.dumps([base, user, password]).encode()
            s = self._read(who) if keep else None
            recent = s is not None and 0 <= now - s["at"] < AGAIN
            if s and "failed" in s:
                if recent:
                    raise SignInFailed(f"{s['failed']} (that was less than a minute ago: not tried again yet)")
                s = None
            if s and refused and s["cookie"] == refused["Cookie"]:
                if recent:
                    return None
                s = None
            if s and not 0 <= now - s["at"] < max(s["life"] - EARLY, s["life"] / 2):
                s = None
            if s is None:
                try:
                    s = sign_in(base, ctx, user, password)
                except SignInRefused as e:
                    if keep:
                        self._write(who, {"failed": str(e), "at": now})
                    raise
                if keep:
                    self._write(who, dict(s, at=now))
        headers = {"Cookie": s["cookie"]}
        if s["csrf"]:
            headers["X-CSRF-Token"] = s["csrf"]
        return base, headers, False, ctx

    def send(self, env, conn, send):
        """send(conn)'s answer, a tuple with its status first. A 401 means the session ended early (the console was
        restarted, say): once more, with a new one. Only for calls that just read."""
        got = send(conn)
        if got[0] == 401:
            again = self.connect(env, refused=conn[1])
            if again:
                got = send(again)
        return got

    def explain(self, status):
        """What an error most likely means, or None."""
        return {401: "the console refused a session it had just given out",
                403: "the local user may not see this: check its role in Protect",
                404: "Protect has nothing there: no such camera, event or recording, or a Protect update moved the "
                     "address, which Ubiquiti doesn't document"}.get(status)

    def check(self, env):
        """check's words on it: ok, or what's wrong."""
        try:
            status, _ = self.send(env, self.connect(env), lambda c: http.rest(*c, "GET", self.probe, None))
        except (SecretUnavailable, SignInFailed) as e:
            return f"error: {e}"
        except Exception as e:
            return f"error: {type(e).__name__}: {e}"
        why = self.explain(status)
        return "ok" if status < 400 else f"HTTP {status}" + (f": {why}" if why else "")

    def forget(self):
        """Remove the kept session, once its user name or password is (delkey)."""
        with contextlib.suppress(OSError):
            os.unlink(self._path("json"))

    # --- the kept session: one file per target in the state directory, 0600, replaced whole, changed under a lock ---

    def _path(self, end):
        return os.path.join(gateway.STATE_DIR, f"session-{self.t.name}.{end}")

    @contextlib.contextmanager
    def _locked(self):
        """One sign-in at a time for a target, so calls made together share it. Gives whether a session may be kept: not
        in a directory that can't be used, or is another user's (root's run mustn't leave files there)."""
        fd = None
        try:
            os.makedirs(gateway.STATE_DIR, mode=0o700, exist_ok=True)
            if os.stat(gateway.STATE_DIR).st_uid == os.geteuid():
                fd = os.open(self._path("lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError:
            pass
        try:
            end = time.monotonic() + LOCK_WAIT
            while fd is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > end:
                        raise SignInFailed("another call is still signing in: try again soon") from None
                    time.sleep(0.05)
                except OSError:   # a filesystem without flock: unlocked
                    break
            yield fd is not None
        finally:
            if fd is not None:
                os.close(fd)

    @staticmethod
    def _tag(who, salt):
        """What ties a kept session to its URL, user and password. Slow to compute on purpose: the file mustn't make the
        password easy to guess."""
        return hashlib.scrypt(who, salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()

    def _read(self, who):
        """The kept session, or refused sign-in, of this URL, user and password; None without a usable one."""
        try:
            with open(os.open(self._path("json"), os.O_RDONLY | os.O_NOFOLLOW)) as f:
                s = json.loads(f.read(16384))
            if not hmac.compare_digest(s["tag"], self._tag(who, bytes.fromhex(s["salt"]))):
                return None
            if "failed" in s:
                return {"failed": str(s["failed"]), "at": float(s["at"])}
            if not COOKIE.fullmatch(s["cookie"]) or ";" in s["cookie"] or (s["csrf"] and not CSRF.fullmatch(s["csrf"])):
                return None
            return {"cookie": s["cookie"], "csrf": s["csrf"], "at": float(s["at"]), "life": float(s["life"])}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _write(self, who, s):
        """Best effort: a session that can't be kept costs a sign-in on the next call."""
        salt = os.urandom(16)
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=gateway.STATE_DIR, prefix=f"session-{self.t.name}.")   # 0600
            with os.fdopen(fd, "w") as f:
                json.dump(dict(s, salt=salt.hex(), tag=self._tag(who, salt)), f)
            os.replace(tmp, self._path("json"))
        except (OSError, ValueError):   # ValueError: an OpenSSL that won't do scrypt
            if tmp:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
