"""A stub HTTPS device and an hl install of its own, for end-to-end runs of hl's targets (
part 2: one run per target type, and two targets of one type under different names).

Stub(): a threaded HTTPS server on 127.0.0.1 (a random port) whose certificate a throwaway CA signs (made with openssl
in a temp dir; SAN IP:127.0.0.1 and DNS:localhost). hl verifies it for real: Gateway.run(stub=…) sets SSL_CERT_FILE
to the CA, which ssl.create_default_context() reads (-I ignores only PYTHON* variables). Attributes:
- url: "https://127.0.0.1:<port>"; ca_file: the CA's PEM; cert_sha256: its own certificate's SHA-256 (lower-case
  hex), what a unifi-access target's cert_sha256 pins.
- requests: one dict per request, in order: method, path (with its query), headers (lower-case names), body (bytes).
- answer(method, path_regex, status=200, body=None, headers=None): a route, the regex fullmatched on the path without
  its query; a body that isn't bytes is sent as JSON. A function is called for each request, before any of the answer
  goes (so it can keep the caller waiting), and gives the body; a generator's pieces are sent one by one, as they come.
  Later routes win. HEAD answers the headers only. A request no route matches answers 404 {"error": "stub: no route"}.
- ws(reply): GET /api/websocket upgrades and speaks Home Assistant's protocol once: auth_required, the client's auth
  frame (its access_token kept in ws_auth), auth_ok, one client frame (its JSON kept in ws_messages), then
  reply(msg) sent as one text frame. reply should answer {"id": msg["id"], "type": "result", "success": True,
  "result": …}, which is what hl's hass_ws waits for. A list (or a
  generator, which may never end) is sent as one text frame each. With ws_hold True the connection then stays open,
  silent, until the client closes it. ws_left is set once a held connection's client has gone.
- feed(path, frames): GET path upgrades and sends frames (a list, or a function that makes an iterable), each a text
  frame, bytes as they are, None a ping; then as ws: held with ws_hold, else closed.

Gateway(tmpdir, yaml_text, secrets, plugins=False): hl installed under tmpdir/gw as install.sh lays it out (hl, lib/,
labgate.yaml 0644 beside it; dirs 0755, files 0644), HOME tmpdir/home, and secrets (a dict) written to the
secrets_file labgate.yaml names (default ~/.config/labgate/secrets.env) mode 0600 in 0700 directories. lib/plugins
holds tests/fixtures/plugins/ with plugins=True (roles vm, probe, scoped), else nothing (a readable directory with
none in it, so no plugin is "left out" and every unknown name stays unknown). run(*args, role="agent", env=None, stub=None) -> (rc, stdout, stderr, audit): hl as
labgate-ssh runs it (HL_RESTRICTED=1, HL_ROLE, SSH_CONNECTION), its audit lines sent to a fresh HL_AUDIT_FILE (the
tests' sink) and returned as text.

with_urls(urls, yaml_text=None): labgate.yaml's text (the tests' by default) with targets' urls replaced; install(dst, urls,
yaml_text=None): hl, lib/ and that labgate.yaml under dst (also from a shell: stubhttp.py install). A device's URL is
labgate.yaml's only, so this is how a suite points a target at its stub.

No Slack: with labgate.yaml's notify: none (or no notify: line, the public default) nothing is posted, spooled or
logged unreported: a write's start line carries reason=unnotified and the write still goes. The paths hl
reads under <install dir> (instance, targets, secret-refs, setkey-keys) and /run/labgate aren't on a test slot,
so: no instance (id -), every listed target with a url enabled, no boot fetch.
"""
import base64
import contextlib
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import types

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HL = os.path.join(REPO, "labgate-api")
LIB = os.path.join(REPO, "lib")
OURS = os.path.join(REPO, "tests", "fixtures", "labgate.yaml")   # the tests' labgate.yaml
PLUGINS = os.path.join(REPO, "tests", "fixtures", "plugins")


def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=60)


def _make_certs(d):
    """ca.pem, and server.pem/server.key signed by it, in d."""
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=stubhttp test CA",
             "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash", cwd=d)
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "server.key",
             "-out", "server.csr", cwd=d)
    with open(os.path.join(d, "ext.cnf"), "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n"
                "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    _openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
             "-days", "2", "-out", "server.pem", "-extfile", "ext.cnf", cwd=d)


def _ws_frame(obj, op=0x1):
    """One unmasked frame: obj as JSON, or bytes as they are (a control frame's)."""
    p = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    n = len(p)
    hdr = bytes([0x80 | op]) + (bytes([n]) if n < 126 else bytes([126]) + n.to_bytes(2, "big") if n < 65536
                           else bytes([127]) + n.to_bytes(8, "big"))
    return hdr + p


def _ws_read(f):
    """One client frame (masked), as JSON."""
    b1, b2 = f.read(2)
    n = b2 & 0x7F
    if n == 126:
        n = int.from_bytes(f.read(2), "big")
    elif n == 127:
        n = int.from_bytes(f.read(8), "big")
    mask = f.read(4) if b2 & 0x80 else b"\0\0\0\0"
    data = f.read(n)
    return json.loads(bytes(c ^ mask[i % 4] for i, c in enumerate(data)))


class Stub:
    def __init__(self):
        self.requests, self.routes, self.ws_auth, self.ws_messages = [], [], [], []
        self.ws_control, self.ws_pongs = None, []   # what to send before the reply ("masked": as it); each pong's payload
        self.ws_hold, self.ws_left, self.feeds = False, threading.Event(), {}
        # a wrong Sec-WebSocket-Accept to answer the upgrade with; what the client's token is answered with
        self.ws_accept, self.ws_auth_reply = None, {"type": "auth_ok"}
        self._ws_reply = None
        self._dir = None
        self._server = None

    def answer(self, method, path_regex, status=200, body=None, headers=None):
        """headers: sent as well; a Content-Length of None sends none, and the connection closing ends the body."""
        self.routes.append((method.upper(), re.compile(path_regex), status, body, dict(headers or {})))

    def ws(self, reply):
        self._ws_reply = reply

    def feed(self, path, frames):
        self.feeds[path] = frames

    def _route(self, method, path):
        for m, rx, status, body, headers in reversed(self.routes):
            if m == method and rx.fullmatch(path):
                return status, body, headers
        return 404, {"error": "stub: no route"}, {}

    def start(self):
        self._dir = tempfile.mkdtemp(prefix="stubhttp-")
        _make_certs(self._dir)
        self.ca_file = os.path.join(self._dir, "ca.pem")
        with open(os.path.join(self._dir, "server.pem")) as f:
            self.cert_sha256 = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                stub.requests.append({"method": self.command, "path": self.path,
                                      "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                path = self.path.split("?", 1)[0]
                if (self.command == "GET" and path == "/api/websocket" and stub._ws_reply
                        and self.headers.get("Upgrade", "").lower() == "websocket"):
                    return self._websocket()
                if (self.command == "GET" and path in stub.feeds
                        and self.headers.get("Upgrade", "").lower() == "websocket"):
                    self._upgraded()
                    return self._frames(stub.feeds[path])
                status, out, headers = stub._route(self.command, path)
                out = out() if callable(out) else out
                pieces = out if isinstance(out, types.GeneratorType) else ()
                data = b"" if pieces or out is None else out if isinstance(out, bytes) else json.dumps(out).encode()
                self.send_response(status)
                if not isinstance(out, bytes) and out is not None:
                    self.send_header("Content-Type", "application/json")
                for k, v in headers.items():
                    if v is not None:
                        self.send_header(k, v)
                if headers.get("Content-Length", "") is None:
                    self.send_header("Connection", "close")
                if "Content-Length" not in headers:
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
                    with contextlib.suppress(OSError):   # the client may leave before the last one
                        for piece in pieces:
                            self.wfile.write(piece); self.wfile.flush()

            def _upgraded(self):
                self.send_response(101)
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                key = self.headers.get("Sec-WebSocket-Key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                self.send_header("Sec-WebSocket-Accept", stub.ws_accept or
                                 base64.b64encode(hashlib.sha1(key.encode(), usedforsecurity=False).digest()).decode())
                self.end_headers()

            def _frames(self, frames):
                with contextlib.suppress(OSError):   # the client may leave before the last one
                    for r in frames() if callable(frames) else frames:
                        self.wfile.write(_ws_frame(b"hi", 0x9) if r is None else _ws_frame(r)); self.wfile.flush()
                    if stub.ws_hold:
                        while self.rfile.read(1):   # a pong is read past
                            pass
                stub.ws_left.set()
                self.close_connection = True

            def _websocket(self):
                self._upgraded()
                if stub.ws_accept:   # the client is to hang up here
                    self.close_connection = True
                    return
                self.wfile.write(_ws_frame({"type": "auth_required"})); self.wfile.flush()
                auth = _ws_read(self.rfile)
                stub.ws_auth.append(auth.get("access_token"))
                self.wfile.write(_ws_frame(stub.ws_auth_reply)); self.wfile.flush()
                if stub.ws_auth_reply["type"] != "auth_ok":
                    self.close_connection = True
                    return
                msg = _ws_read(self.rfile)
                stub.ws_messages.append(msg)
                if stub.ws_control == "close":
                    self.wfile.write(_ws_frame((1001).to_bytes(2, "big") + b"going away", 0x8)); self.wfile.flush()
                    self.close_connection = True
                    return
                if stub.ws_control == "masked":   # as only a client may: the mask bit, then a mask of zeros
                    p = json.dumps(stub._ws_reply(msg)).encode()
                    self.wfile.write(bytes([0x81, 0x80 | len(p)]) + bytes(4) + p); self.wfile.flush()
                    self.close_connection = True
                    return
                if stub.ws_control == "ping":
                    self.wfile.write(_ws_frame(b"{hi", 0x9)); self.wfile.flush()
                    b1, b2 = self.rfile.read(2)   # masked, under 126 bytes
                    mask, p = self.rfile.read(4), self.rfile.read(b2 & 0x7F)
                    stub.ws_pongs.append((b1 & 0x0F, bytes(c ^ mask[i % 4] for i, c in enumerate(p))))
                reply = stub._ws_reply(msg)
                self._frames([reply] if isinstance(reply, dict) else reply)

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _handle

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.num_tickets = 0   # unread, they'd make a client that hangs up part-way reset the connection, its body lost here
        ctx.load_cert_chain(os.path.join(self._dir, "server.pem"), os.path.join(self._dir, "server.key"))
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._server.socket = ctx.wrap_socket(self._server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._dir:
            shutil.rmtree(self._dir, ignore_errors=True)
            self._dir = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()


def _secrets_path(yaml_text, home):
    """The secrets_file labgate.yaml names (gateway.secrets_file), else the public default; ~ is home."""
    m = re.search(r"^\s+secrets_file:\s*['\"]?([^'\"#\s]+)", yaml_text, re.M)
    p = m.group(1) if m else "~/.config/labgate/secrets.env"
    return os.path.join(home, p[2:]) if p.startswith("~/") else p


def with_urls(urls, yaml_text=None):
    """labgate.yaml's text (the tests' by default) with targets.<name>.url replaced for each {name: url} (a URL with spaces
    is a list: pve's nodes). A device's URL is labgate.yaml's only, so a suite points a
    target at its stub here, never with a <NAME>_URL in secrets.env. A name with no url line raises."""
    lines = (open(OURS).read() if yaml_text is None else yaml_text).split("\n")
    left, section, name = dict(urls), None, None
    for i, line in enumerate(lines):
        m = re.match(r"^(\S[^:]*):", line)
        if m:
            section, name = m.group(1), None
            continue
        m = re.match(r"^  ([a-z][a-z0-9-]*):", line)
        if section == "targets" and m:
            name = m.group(1)
            continue
        m = re.match(r"^(    url:)", line)
        if section == "targets" and m and name in left:
            u = left.pop(name).split()
            lines[i] = f"    url: {u[0] if len(u) == 1 else '[' + ', '.join(u) + ']'}"
    if left:
        raise ValueError(f"with_urls: no url line for {', '.join(left)}")
    return "\n".join(lines)


def install(dst, urls, yaml_text=None):
    """hl, lib/ and labgate.yaml (with_urls) under dst as install.sh lays them out (dirs 0755, files 0644, hl 0755), for
    a suite that runs dst/hl with its own HOME and secrets.env; again for the same dst, a fresh copy. Returns dst/hl.
    From a shell: python3 -I tests/stubhttp.py install <dst> <name>=<url>… (a URL with spaces is a list), or
    stubhttp.py yaml <name>=<url>… for with_urls' text alone (on stdout)."""
    os.makedirs(dst, exist_ok=True)
    shutil.copy(HL, os.path.join(dst, "labgate-api"))
    lib = os.path.join(dst, "lib")
    if os.path.exists(lib):
        shutil.rmtree(lib)
    shutil.copytree(LIB, lib, ignore=shutil.ignore_patterns("__pycache__"))
    with open(os.path.join(dst, "labgate.yaml"), "w") as f:
        f.write(with_urls(urls, yaml_text))
    for root, _dirs, files in os.walk(dst):
        os.chmod(root, 0o755)
        for f in files:
            os.chmod(os.path.join(root, f), 0o644)
    os.chmod(os.path.join(dst, "labgate-api"), 0o755)
    return os.path.join(dst, "labgate-api")


class Gateway:
    def __init__(self, tmpdir, yaml_text, secrets, plugins=False):
        self.dir = os.path.join(tmpdir, "gw")
        self.home = os.path.join(tmpdir, "home")
        self.audit_file = os.path.join(tmpdir, "audit.log")
        os.makedirs(self.home, exist_ok=True)
        install(self.dir, {}, yaml_text)
        pdir = os.path.join(self.dir, "lib", "plugins")
        shutil.rmtree(pdir, ignore_errors=True)
        os.mkdir(pdir)
        os.chmod(pdir, 0o755)
        if plugins:   # the tests' demonstration plugin (its roles vm, probe and scoped)
            for f in sorted(os.listdir(PLUGINS)):
                if f.endswith(".py"):
                    shutil.copy(os.path.join(PLUGINS, f), os.path.join(pdir, f))
                    os.chmod(os.path.join(pdir, f), 0o644)
        self.config = os.path.join(self.dir, "labgate.yaml")
        self.secrets_file = _secrets_path(yaml_text, self.home)
        d = os.path.dirname(self.secrets_file)
        os.makedirs(d, mode=0o700, exist_ok=True)
        while d.startswith(self.home) and d != self.home:   # every directory under HOME 0700, as setkey makes them
            os.chmod(d, 0o700)
            d = os.path.dirname(d)
        with open(self.secrets_file, "w") as f:
            f.writelines(f"{k}={v}\n" for k, v in secrets.items())
        os.chmod(self.secrets_file, 0o600)

    def run(self, *args, role="agent", env=None, stub=None, binary=False, stdin=None, stdout=subprocess.PIPE):
        """(exit code, stdout, stderr, the audit lines) of hl run with args. binary: stdout as bytes (a --binary call's).
        stdin: text for @-, or bytes (with binary). stdout: where it goes instead of coming back (None then)."""
        if os.path.exists(self.audit_file):
            os.unlink(self.audit_file)
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.home, "HL_RESTRICTED": "1",
             "HL_ROLE": role, "HL_AUDIT_FILE": self.audit_file, "SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22",
             "LANG": "C.UTF-8"}
        if stub is not None:
            e["SSL_CERT_FILE"] = stub.ca_file
        e.update(env or {})
        e = {k: v for k, v in e.items() if v is not None}   # env's None: left out (HL_ROLE=None, no role at all)
        p = subprocess.run([sys.executable, "-I", os.path.join(self.dir, "labgate-api"), *args], env=e,
                           stdout=stdout, stderr=subprocess.PIPE, text=not binary, timeout=60,
                           input=stdin.encode() if binary and isinstance(stdin, str) else stdin)
        err = p.stderr.decode() if binary else p.stderr
        audit = open(self.audit_file).read() if os.path.exists(self.audit_file) else ""
        return p.returncode, p.stdout, err, audit


if __name__ == "__main__":   # install <dst> <name>=<url>…: install(); yaml <name>=<url>…: with_urls() on stdout
    if sys.argv[1:2] == ["install"] and len(sys.argv) > 2:
        print(install(sys.argv[2], dict(a.split("=", 1) for a in sys.argv[3:])))
    elif sys.argv[1:2] == ["yaml"]:
        sys.stdout.write(with_urls(dict(a.split("=", 1) for a in sys.argv[2:])))
    else:
        sys.exit("usage: stubhttp.py install <dst> <name>=<url>… | yaml <name>=<url>…")
