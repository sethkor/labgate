"""labgate.http: TLS contexts (verified, pinned, the emergency override), redirects that keep credentials home, and
rest(), the one REST call every target makes.

A name's patch point (tests) is this module's attribute, read at each
call. Every import at the top: install.sh swaps lib/ under running calls.
"""
import hashlib, hmac, ipaddress, json, ssl, sys, urllib.error, urllib.request
from urllib.parse import urlparse

from labgate import gateway

# Every device's certificate is verified, chain and name, but Access's port
# 12445, whose own certificate is pinned instead (labgate.yaml's targets.<name>.cert_sha256; no pin, no connection).
# The emergency override is per device (UDM, UNVR, PVE, PBS; not HA, and never Access's pin): <DEV>_TLS_INSECURE=1
# in secrets.env, set with the admin key's setkey (which posts), makes that device's calls encrypted only, and every
# run that uses it warns on stderr. A plugin role that reads no secrets.env always verifies (the daily certificate
# check says first when a certificate stops verifying).
VERIFIED = ssl.create_default_context()
_INSECURE_WARNED = set()


class CertNotVerified(Exception):
    """A device's certificate didn't verify; the text names the host, OpenSSL's reason and the override."""


def tls(env, dev):
    """dev's context: verified, knowing its override's name for the error; with <DEV>_TLS_INSECURE=1, a context
    with no chain or name check (encrypted only)."""
    ctx = ssl.create_default_context()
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


def pinned_tls(pin, name=None, port=None):
    """The context for a target whose certificate is pinned (Access, labgate.yaml's targets.<name>.cert_sha256):
    encrypted, no chain or name check, the pin checked instead (PinnedContext). No pin: every connection refused.
    name and port (the target's, as its URL has them) are for the messages only. No <DEV>_TLS_INSECURE override
    applies (hl_insecure stays False)."""
    ctx = PinnedContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.hl_pin, ctx.hl_name, ctx.hl_port, ctx.hl_insecure = pin or "", name, port, False
    return ctx


AUTH_HEADERS = ("authorization", "x-api-key")   # every target's credential header (Target.auth), lower case


class KeepCredentialsHome(urllib.request.HTTPRedirectHandler):
    """A redirect to another host goes without the credential headers, and none to plain http: urllib would send
    the Authorization header along (GitHub sends a job's log, an archive or an artifact to a storage host with a
    signed URL). The same host over https keeps them, as before."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            old_u, new_u = urlparse(req.full_url), urlparse(new.full_url)
            if (new_u.scheme, new_u.hostname, new_u.port) != (old_u.scheme, old_u.hostname, old_u.port):
                for h in [k for k in new.headers if k.lower() in AUTH_HEADERS]:
                    del new.headers[h]
                for h in [k for k in new.unredirected_hdrs if k.lower() in AUTH_HEADERS]:
                    del new.unredirected_hdrs[h]
        return new


def open_url(req, ctx, timeout):
    """urlopen with ctx, warning once per run per host when the override is on; a redirect to another host goes
    without the credentials (KeepCredentialsHome)."""
    if getattr(ctx, "hl_insecure", False) and req.host not in _INSECURE_WARNED:
        _INSECURE_WARNED.add(req.host)
        print(f"{gateway.PROG}: WARNING: {ctx.hl_override}=1 in secrets.env: {req.host}'s certificate is NOT verified "
              f"(encrypted only). Once it's fixed: {gateway.hint('admin_ssh')} delkey {ctx.hl_override}",
              file=sys.stderr)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), KeepCredentialsHome)
    return opener.open(req, timeout=timeout)


def not_verified(url, ctx, e):
    """The error text when e is a certificate that didn't verify, else None."""
    r = e.reason if isinstance(e, urllib.error.URLError) else e
    if not isinstance(r, ssl.SSLCertVerificationError):
        return None
    u = urlparse(url)
    text = f"{u.hostname}:{u.port or 443}: certificate doesn't verify ({r.verify_message or r.reason})"
    o = getattr(ctx, "hl_override", None)
    return text + (f"; emergency override: {o}=1 in secrets.env ({gateway.hint('admin_ssh')} setkey {o})" if o else "")


class ResponseTooLarge(Exception):
    """A device's answer is over gateway.max_response_mib: refused, not read whole."""


def read_capped(r, cap=None):
    """At most cap bytes of a response (gateway.MAX_RESPONSE), else ResponseTooLarge: reads cap + 1 and stops, so a
    huge or endless answer never sits in the gateway's memory whole. The call was sent; only its answer is refused."""
    cap = gateway.MAX_RESPONSE if cap is None else cap
    data = r.read(cap + 1)
    if len(data) > cap:
        raise ResponseTooLarge(f"the answer is over {cap // (1024 * 1024)} MiB (gateway.max_response_mib); refused "
                               "unread: the call was sent, narrow it (a filter or page in the path)")
    return data


def rest(base, headers, unwrap, ctx, method, path, body, timeout=None):
    """base is a URL, or a list of URLs to try in order when one can't be reached (PVE nodes).
    timeout overrides the usual 30 s (8 s when another node can answer) for one slow call. An answer over
    gateway.max_response_mib raises ResponseTooLarge (read_capped), an error answer's body too."""
    data = None
    hdrs = dict(headers, Accept="application/json")
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    bases = base if isinstance(base, list) else [base]
    for i, b in enumerate(bases):
        # Target URLs are https:// only (config.URL)
        req = urllib.request.Request(b + path, data=data, headers=hdrs, method=method.upper())  # noqa: S310
        try:
            # Short timeout when there's another node to fall back to.
            t = timeout or (30 if i == len(bases) - 1 else 8)
            with open_url(req, ctx, t) as r:
                raw = read_capped(r).decode()
                status = r.status
            break
        except urllib.error.HTTPError as e:
            raw, status = read_capped(e).decode(errors="replace"), e.code
            break
        except (urllib.error.URLError, OSError) as e:
            bad = not_verified(b, ctx, e)
            if i == len(bases) - 1:
                if bad:
                    raise CertNotVerified(bad) from None
                raise
            why = bad or f"{urlparse(b).hostname} unreachable ({getattr(e, 'reason', e)})"
            print(f"{gateway.PROG}: {why}, trying next", file=sys.stderr)
    try:
        out = json.loads(raw) if raw else None
        if unwrap and isinstance(out, dict) and "data" in out and status < 400:
            out = out["data"]
    except json.JSONDecodeError:
        out = raw
    return status, out
