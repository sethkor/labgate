"""labgate.http: TLS contexts (verified, pinned, the emergency override), redirects (refused, or to another host
without the credentials), rest(), the one REST call every target makes, download(), the same call with its answer
passed on as bytes, and upload(), the same call with a file from the client as its body.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import hashlib, hmac, http.client, ipaddress, json, re, ssl, sys, time, urllib.error, urllib.request
from urllib.parse import urlparse

from labgate import common, gateway, uploads

# Every device's certificate is verified, chain and name, but Access's port
# 12445, whose own certificate is pinned instead (labgate.yaml's targets.<name>.cert_sha256; no pin, no connection).
# Frigate's is pinned too where its target has a cert_sha256.
# The emergency override is per device (UDM, UNVR, PVE, PBS, Frigate; not HA, and never a pin): <DEV>_TLS_INSECURE=1
# in secrets.env, set with the admin key's setkey (which posts), makes that device's calls encrypted only, and every
# run that uses it warns on stderr. A plugin role that reads no secrets.env always verifies (the daily certificate
# check says first when a certificate stops verifying).

# The oldest TLS version is 1.2 (Python's default already, spelled out), or 1.3 for a target whose labgate.yaml entry has
# min_tls: 1.3 (min_tls below, a context's hl_min_tls).
def _minimum(ctx, min_tls):
    """ctx, taking no TLS older than min_tls ("1.3"; anything else: 1.2)."""
    ctx.hl_min_tls = min_tls
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if min_tls == "1.3" else ssl.TLSVersion.TLSv1_2
    return ctx


VERIFIED = _minimum(ssl.create_default_context(), None)
VERIFIED_1_3 = _minimum(ssl.create_default_context(), "1.3")
_INSECURE_WARNED = set()


class CertNotVerified(Exception):
    """A device's certificate didn't verify; the text names the host, OpenSSL's reason and the override."""


class TlsTooOld(CertNotVerified):
    """A device didn't agree to the TLS version its target's min_tls asks for; the text says what to change."""


def verified(min_tls=None):
    """The context of a target with no override (Home Assistant)."""
    return VERIFIED_1_3 if min_tls == "1.3" else VERIFIED


def tls(env, dev, min_tls=None):
    """dev's context: verified, knowing its override's name for the error; with <DEV>_TLS_INSECURE=1, a context
    with no chain or name check (encrypted only), which min_tls still applies to."""
    ctx = _minimum(ssl.create_default_context(), min_tls)
    ctx.hl_override = f"{dev}_TLS_INSECURE"
    ctx.hl_insecure = env.get(ctx.hl_override) == "1"
    if ctx.hl_insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fingerprint_command(host, port):
    """The one-liner that prints host:port's certificate SHA-256, in the form cert_sha256 takes (after the =). A name
    is sent as SNI (-servername: some s_client builds send none, and a server that picks its certificate by SNI
    would show another one); an IP address isn't (SNI takes no address)."""
    host = str(host).strip("[]")
    try:
        ipaddress.ip_address(host)
        sni = ""
    except ValueError:
        sni = f" -servername {host}"
    where = f"[{host}]" if ":" in host else host   # an IPv6 address
    return (f"openssl s_client -connect {where}:{port}{sni} </dev/null 2>/dev/null "
            "| openssl x509 -noout -fingerprint -sha256")


class PinnedContext(ssl.SSLContext):
    """A client context that checks the server certificate's SHA-256 (hl_pin) right after the handshake, before a
    byte of the request (the credential) is sent. Fail closed: no pin (None or "") refuses every connection, and
    nothing skips the check (no override, no trust on first use)."""

    def wrap_socket(self, *args, **kwargs):
        s = super().wrap_socket(*args, **kwargs)
        der = s.getpeercert(binary_form=True)
        got = hashlib.sha256(der).hexdigest() if der else ""
        if not self.hl_pin or not got or not hmac.compare_digest(got, self.hl_pin):
            try:   # the host and port as labgate.yaml names them (behind a CONNECT proxy, the peer is the proxy)
                peer, port = s.getpeername()[:2]
            except OSError:
                peer, port = "<host>", "<port>"
            host = kwargs.get("server_hostname") or peer
            port = self.hl_port or port
            s.close()
            where = f"targets.{self.hl_name}.cert_sha256" if self.hl_name else "cert_sha256"
            if not self.hl_pin:
                why = (f"no certificate pin: set {where} in labgate.yaml to its SHA-256, after checking it's your "
                       f"console's: {fingerprint_command(host, port)}")
            else:
                why = (f"not the pinned certificate (SHA-256 {got[:16] or 'none'}…; find out why it changed before "
                       f"changing {where})")
            e = ssl.SSLCertVerificationError(1, why)
            e.verify_message = e.reason = why
            raise e
        return s


def pinned_tls(pin, name=None, port=None, min_tls=None):
    """The context for a target whose certificate is pinned (Access, Frigate if set; labgate.yaml's targets.<name>.cert_sha256):
    encrypted, no chain or name check, the pin checked instead (PinnedContext). No pin: every connection refused.
    name and port (the target's, as its URL has them) are for the messages only. No <DEV>_TLS_INSECURE override
    applies (hl_insecure stays False)."""
    ctx = _minimum(PinnedContext(ssl.PROTOCOL_TLS_CLIENT), min_tls)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.hl_pin, ctx.hl_name, ctx.hl_port, ctx.hl_insecure = pin or "", name, port, False
    return ctx


class Redirected(Exception):
    """A device answered with a redirect that isn't followed; the text says where to, without its query string. One text
    for a device's url:, the gh plugin's api_url: and any plugin's own setting: which one it was isn't known here."""

    def __init__(self, code, to):
        to = common.clean((to or "nowhere").split("?", 1)[0].split("#", 1)[0], 200)
        super().__init__(f"HTTP {code}: the device answered with a redirect to {to}, which isn't followed. The call "
                         "was sent. Is its address in labgate.yaml (url:, or api_url: for the gh plugin) the one it "
                         "answers at itself? On GitHub, a renamed or moved repository redirects too: use its new name")


class Redirects(urllib.request.HTTPRedirectHandler):
    """No redirect is followed: every check was made on the path the caller gave, not on the one a device answers with.
    But for a request whose redirects is True (Target.redirects: GitHub sends a job's log, an archive or an artifact to
    a storage host with a signed URL): its GET goes on to another host, over https and with no header but Accept, so
    no credential leaves home, whatever its name."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        home = getattr(req, "home", None) or origin(req.full_url)
        if (getattr(req, "redirects", False) and req.get_method() == "GET" and newurl.lower().startswith("https://")
                and origin(newurl) != home):
            new = super().redirect_request(req, fp, code, msg, headers, newurl)
            if new is not None:
                new.headers = {k: v for k, v in new.headers.items() if k.lower() == "accept"}
                new.unredirected_hdrs = {}
                new.redirects, new.home = True, home   # never back to where the credentials belong
                return new
        raise Redirected(code, newurl)


def origin(url):
    """(scheme, host, port) of a URL, the port spelled out."""
    u = urlparse(url)
    return u.scheme.lower(), u.hostname, u.port or {"https": 443, "http": 80}.get(u.scheme.lower())


def warn_insecure(ctx, host):
    """Say on stderr, once per run per host, that ctx's override is on."""
    if getattr(ctx, "hl_insecure", False) and host not in _INSECURE_WARNED:
        _INSECURE_WARNED.add(host)
        print(f"{gateway.PROG}: WARNING: {ctx.hl_override}=1 in secrets.env: {host}'s certificate is NOT verified "
              f"(encrypted only). Once it's fixed: {gateway.hint('admin_ssh')} delkey {ctx.hl_override}",
              file=sys.stderr)


class Connection(http.client.HTTPSConnection):
    """An HTTPS connection for hl_req (a urllib Request): while it's opened, the TLS handshake included, each wait is
    at most the request's connect_timeout if it has one; and once it's open, before a byte of the request goes, the
    request's reached is True."""
    hl_req = None

    def connect(self):
        usual = self.timeout
        self.timeout = getattr(self.hl_req, "connect_timeout", None) or usual
        try:
            super().connect()
        finally:
            self.timeout = usual
        self.sock.settimeout(usual)
        self.hl_req.reached = True


class ConnectionHandler(urllib.request.HTTPSHandler):
    """urllib's https handler, with Connection."""

    def __init__(self, ctx):
        super().__init__(context=ctx)
        self.hl_ctx = ctx

    def https_open(self, req):
        def connection(host, **kwargs):
            c = Connection(host, **kwargs)
            c.hl_req = req
            return c
        return self.do_open(connection, req, context=self.hl_ctx)


def open_url(req, ctx, timeout):
    """urlopen with ctx, warning once per run per host when the override is on; a redirect raises Redirected, or is
    followed as Redirects says. req's connect_timeout and reached: Connection's; its redirects: Redirects'."""
    warn_insecure(ctx, req.host)
    opener = urllib.request.build_opener(ConnectionHandler(ctx), Redirects)
    return opener.open(req, timeout=timeout)


def not_verified(url, ctx, e):
    """The CertNotVerified to raise when e is a certificate that didn't verify (TlsTooOld: a device without the target's
    min_tls), else None."""
    r = e.reason if isinstance(e, urllib.error.URLError) else e
    u = urlparse(url)
    where = f"{u.hostname}:{u.port or 443}"
    least = getattr(ctx, "hl_min_tls", None)
    if least == "1.3" and isinstance(r, ssl.SSLError):
        asks = f"TLS {least}, which its min_tls: in labgate.yaml asks for"
        # the device's alert, or OpenSSL's own words for an answer in an older version
        if re.search("PROTOCOL_VERSION|UNSUPPORTED_PROTOCOL", r.reason or ""):
            return TlsTooOld(f"{where}: the device didn't agree to {asks}. The call wasn't sent. If it only has "
                             "TLS 1.2, update it, or take that line out")
        # what a TLS stack from before 1.3 answers (it knows none of the ciphers offered), but other causes give it too
        if "HANDSHAKE_FAILURE" in (r.reason or ""):
            return TlsTooOld(f"{where}: the TLS handshake failed ({r.reason}). The device probably doesn't have "
                             f"{asks}. The call wasn't sent. If it only has TLS 1.2, update it, or take that line out")
    if not isinstance(r, ssl.SSLCertVerificationError):
        return None
    text = f"{where}: certificate doesn't verify ({r.verify_message or r.reason})"
    o = getattr(ctx, "hl_override", None)
    return CertNotVerified(
        text + (f"; emergency override: {o}=1 in secrets.env ({gateway.hint('admin_ssh')} setkey {o})" if o else ""))


class ResponseTooLarge(Exception):
    """A device's answer is over gateway.max_response_mib: refused, not read whole."""


def read_capped(r, cap=None):
    """At most cap bytes of a response (gateway.MAX_RESPONSE), else ResponseTooLarge: reads cap + 1 and stops, so a
    huge or endless answer never sits in the gateway's memory whole. The call was sent; only its answer is refused."""
    cap = gateway.MAX_RESPONSE if cap is None else cap
    data = r.read(cap + 1)
    if len(data) > cap:
        raise ResponseTooLarge(f"the answer is over {cap // (1024 * 1024)} MiB (gateway.max_response_mib); refused "
                               "unread: the call was sent, narrow it (a filter or page in the path; a file: --binary)")
    return data


class NotText(ValueError):
    """An answer that isn't text (UTF-8), to a call without --binary. A ValueError, as UnicodeDecodeError is."""


class PlainText(str):
    """An answer's text that isn't JSON, so --jq can't filter it (cli.emit). A JSON string is a plain str."""


class WriteUnsure(OSError):
    """A call that isn't a GET or HEAD went out and no whole answer came: the device may have acted on it. why: what
    failed."""

    def __init__(self, e):
        r = e.reason if isinstance(e, urllib.error.URLError) and isinstance(e.reason, Exception) else e
        self.why = f"{type(r).__name__}: {r}"
        super().__init__(f"{self.why}. The call was sent, and a change may have been made all the same: read the "
                         "current state before you repeat it")


class DownloadStopped(Exception):
    """A download that ended before the whole file was passed on. size: the bytes passed on; ctype: its content type."""

    def __init__(self, text, size, ctype):
        super().__init__(text)
        self.size, self.ctype = size, ctype


def content_type(r):
    """A response's content type as one clean word (image/jpeg), its parameters dropped; "none" without one."""
    return common.clean((r.headers.get("Content-Type") or "none").split(";")[0].strip().lower(), 80)


def _text(r):
    data = read_capped(r)
    try:
        return data.decode()
    except UnicodeDecodeError:
        raise NotText(f"HTTP {r.status}: the answer isn't text ({content_type(r)}, {len(data)} bytes): use --binary to "
                      "get the file (labgate.yaml's downloads: decides which). The call was sent, so don't repeat a "
                      "write without checking") from None


NODE_TIMEOUT = 8   # s, to open a connection when another node can answer; a GET's or HEAD's wait for the answer too
TIMEOUT = 30       # s, each wait on the device, unless the call has its own


def _send(base, headers, ctx, method, path, body, read, timeout=None, redirects=False):
    """One request to base (a URL, or a list of URLs to try in order when one can't be reached: PVE nodes):
    (status, read(response), True), or (status, the error answer's text, False) for one urllib calls an error.
    body: None, a JSON value, or an uploads.Stream (its caller words an error that came once it had begun).
    timeout: for each wait on the device, in place of TIMEOUT (a GET or HEAD: NODE_TIMEOUT when another node can
    answer). Only a GET or HEAD is ever sent to a second node: any other call goes to the next one only if the
    connection couldn't be opened, so nothing was sent; after that no answer is WriteUnsure.
    redirects: the target's (Target.redirects): what Redirects follows; any other redirect raises Redirected."""
    write = method.upper() not in ("GET", "HEAD")
    data = None
    stream = body if isinstance(body, uploads.Stream) else None
    if stream is not None:   # its length known, so http.client sends it as it comes, not chunked
        data = stream
        headers = dict(headers, **{"Content-Type": stream.ctype, "Content-Length": str(stream.length)})
    elif body is not None:
        data = json.dumps(body).encode()
        headers = dict(headers, **{"Content-Type": "application/json"})
    bases = base if isinstance(base, list) else [base]
    for i, b in enumerate(bases):
        last = i == len(bases) - 1
        # Target URLs are https:// only (config.URL)
        req = urllib.request.Request(b + path, data=data, headers=headers, method=method.upper())  # noqa: S310
        req.redirects = redirects
        req.reached, req.connect_timeout = False, None if last else NODE_TIMEOUT
        try:
            with open_url(req, ctx, timeout or (TIMEOUT if last or write else NODE_TIMEOUT)) as r:
                return r.status, read(r), True
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:   # one urllib can't follow (no Location): no answer to the call either
                raise Redirected(e.code, e.headers.get("Location")) from None
            try:
                return e.code, read_capped(e).decode(errors="replace"), False
            except (OSError, http.client.HTTPException) as lost:   # the status came, the rest of the answer didn't
                if write and stream is None:
                    raise WriteUnsure(lost) from None
                raise
        except (OSError, http.client.HTTPException) as e:   # URLError is an OSError
            sent = write and req.reached
            if sent and stream is None:
                raise WriteUnsure(e) from None
            if not isinstance(e, OSError):
                raise
            bad = not_verified(b, ctx, e)
            if last or sent:
                if bad:
                    raise bad from None
                raise
            why = bad or f"{urlparse(b).hostname} unreachable ({getattr(e, 'reason', e)})"
            print(f"{gateway.PROG}: {why}, trying next", file=sys.stderr)


def rest(base, headers, unwrap, ctx, method, path, body, timeout=None, redirects=False):
    """base is a URL, or a list of URLs to try in order when one can't be reached (PVE nodes).
    timeout overrides the usual wait (_send) for one slow call. A call that isn't a GET or HEAD, sent but not
    answered, raises WriteUnsure. An answer over gateway.max_response_mib raises ResponseTooLarge (read_capped), an
    error answer's body too; one that isn't text raises NotText."""
    status, raw, _ = _send(base, dict(headers, Accept="application/json"), ctx, method, path, body, _text, timeout,
                           redirects)
    return status, _answer(status, raw, unwrap)


def _answer(status, raw, unwrap):
    """An answer's text as rest() gives it: JSON where it is (unwrap: its data), else the text (PlainText)."""
    try:
        out = common.load_json(raw) if raw else None
        if unwrap and isinstance(out, dict) and "data" in out and status < 400:
            out = out["data"]
    except json.JSONDecodeError:
        out = PlainText(raw)
    return out


UPLOAD_TIMEOUT = 300   # s, each wait on the device, not the whole file: it may check or copy a big one before it answers


def upload(base, headers, unwrap, ctx, method, path, stream):
    """rest()'s call with stream (an uploads.Stream) as its body: (status, answer). uploads.UploadStopped when the file
    didn't come whole from the client, or the device's connection failed once the body had begun: the device may have
    it, or part of it."""
    try:
        status, raw, _ = _send(base, dict(headers, Accept="application/json"), ctx, method, path, stream, _text,
                               UPLOAD_TIMEOUT)
    except (OSError, http.client.HTTPException) as e:
        if not stream.begun:
            raise
        size, why = stream.upload.size, getattr(e, "reason", None) or type(e).__name__
        raise uploads.UploadStopped(
            f"the device's connection failed ({why}) after {stream.sent} of {size} bytes: it may have received "
            f"{'the file' if stream.sent == size else 'part of the file'}, so check before you send it again. A device "
            "that refuses a call early (its path, its key's permissions, the size) can look like this too",
            stream.sent) from None
    return status, _answer(status, raw, unwrap)


DOWNLOAD_TIMEOUT = 120   # s, each wait on the device, not the whole file: Proxmox VE can take a while to open a backup
DOWNLOAD_TOTAL = 3600    # s, the whole file, so one that never ends can't hold the call open (a client that stops
                         # reading isn't counted: that's its own connection)
DOWNLOAD_CHUNK = 64 * 1024


def download(base, headers, ctx, method, path, body, sink, redirects=False):
    """rest()'s call with the answer passed to sink(bytes) as it comes, never held whole: (status, size, content type,
    sized, None), or (status, 0, "", True, the device's error text). sized: the device marked where the file ends (a
    Content-Length or chunks), so one cut short is
    noticed; False: its connection closing was the only end. DownloadStopped when it ends early: over
    gateway.max_download_mib (before the first byte when the device says the size), past DOWNLOAD_TOTAL, the device's
    connection lost or ended short of its Content-Length, or sink failing (the client went away)."""
    end = time.monotonic() + DOWNLOAD_TOTAL

    def copy(r):
        size, ctype, cap, length = 0, content_type(r), gateway.MAX_DOWNLOAD, r.length
        over = f"over {cap // (1024 * 1024)} MiB (gateway.max_download_mib)"
        if cap and length is not None and length > cap:
            raise DownloadStopped(f"the file is {over}: the call was sent, but none of the file is passed on", 0, ctype)
        while length is None or size < length:
            if time.monotonic() > end:
                raise DownloadStopped(f"the file took over {DOWNLOAD_TOTAL // 60} minutes: stopped, incomplete after "
                                      f"{size} bytes", size, ctype)
            try:   # read1: what has come, not a full chunk, so a slow trickle gets back to the check above
                data = r.read1(DOWNLOAD_CHUNK)
            except (OSError, http.client.HTTPException) as e:
                raise DownloadStopped(f"the device's answer broke off ({type(e).__name__}): incomplete, only the first "
                                      f"{size} bytes were passed on", size, ctype) from None
            if not data:
                break
            if cap and size + len(data) > cap:
                raise DownloadStopped(f"the file is {over}: stopped, incomplete after {size} bytes", size, ctype)
            try:
                sink(data)
            except OSError as e:
                raise DownloadStopped(f"the client stopped reading ({type(e).__name__})", size, ctype) from None
            size += len(data)
        if length is not None and size != length:
            raise DownloadStopped(f"the device's answer broke off: incomplete, {size} of {length} bytes", size, ctype)
        return size, ctype, length is not None or bool(r.chunked)

    status, got, ok = _send(base, dict(headers, Accept="*/*"), ctx, method, path, body, copy, DOWNLOAD_TIMEOUT,
                            redirects)
    return (status, *got, None) if ok else (status, 0, "", True, got)
