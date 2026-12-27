"""labgate.websocket: a small WebSocket client (stdlib only): one connection to a device, its messages read one at a
time, each read bounded by a deadline.

No extension is asked for, so nothing comes compressed. A message over gateway.max_response_mib is refused unread. A
name's patch point (tests) is this module's attribute, read at each call. Every import at the top: install.sh swaps
lib/ under running calls.
"""
import base64, hashlib, json, os, re, select, socket, ssl, time
from urllib.parse import urlparse

from labgate import gateway, http

HEAD_MAX = 64 * 1024   # bytes of the device's answer to the upgrade
CONNECT_WAIT = 30      # s, for each step of opening the connection
ACCEPT_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"   # RFC 6455's


class NotUpgraded(Exception):
    """The device answered the upgrade with something else. status: its HTTP status (0: not an HTTP answer)."""

    def __init__(self, status, head):
        super().__init__(f"websocket upgrade failed: {head[:200]!r}")
        self.status = status


class ReaderGone(Exception):
    """Whoever this run answers has gone, so there is nobody to listen for."""


class Socket:
    """A connection to url (https://…, its path the feed's), upgraded. ctx: the target's TLS context (a pinned one
    checks its pin before anything is sent); headers: the credential's. deadline (time.monotonic()'s) bounds every read
    from then on, whatever keeps arriving: TimeoutError past it (connecting: CONNECT_WAIT at most). None: 30 s for
    each wait on the device. reader: a file descriptor this run writes to, watched during every read once it's set
    (ReaderGone)."""

    def __init__(self, url, ctx, headers=None, deadline=None):
        self.deadline, self.buf, self.reader = deadline, b"", None
        u = urlparse(url)
        raw = socket.create_connection((u.hostname, u.port or 443), timeout=(
            CONNECT_WAIT if deadline is None else min(CONNECT_WAIT, self._left())))
        try:
            # a device that vanishes without closing is noticed in about a minute, not taken for a quiet one
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for name, value in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
                if hasattr(socket, name):
                    raw.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)
            self.sock = ctx.wrap_socket(raw, server_hostname=u.hostname)
            self._upgrade(u, headers or {})
        except BaseException:
            getattr(self, "sock", raw).close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.sock.close()

    def _left(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        return left

    def _arm(self):
        """Before each read: only what's left until the deadline. Past it none, even of what has already come: frames
        that never stop would keep the call going for ever."""
        if self.deadline is not None:
            self.sock.settimeout(self._left())

    def _upgrade(self, u, headers):
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [f"GET {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1", f"Host: {u.netloc}",
                 "Upgrade: websocket", "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
        lines += [f"{k}: {v}" for k, v in headers.items()]
        if any(c in line for line in lines for c in "\r\n"):
            raise ValueError("a line break in a header")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.buf:
            self._arm()
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("websocket closed during the handshake")
            self.buf += chunk
            if len(self.buf) > HEAD_MAX:
                raise ConnectionError("the device's answer to the websocket upgrade has no end")
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        m = re.match(rb"HTTP/1\.[01] ([0-9]{3})(?: |\r|$)", head)
        if m is None or m.group(1) != b"101":
            raise NotUpgraded(int(m.group(1)) if m else 0, head)
        want = base64.b64encode(hashlib.sha1((key + ACCEPT_GUID).encode(), usedforsecurity=False).digest())
        if want not in re.findall(rb"(?mi)^sec-websocket-accept:[ \t]*(\S+)[ \t]*\r?$", head):
            raise ConnectionError("the device's answer to the websocket upgrade doesn't match the request (its "
                                  "Sec-WebSocket-Accept)")

    def _exact(self, n):
        self._arm()
        while len(self.buf) < n:
            if self.reader is not None:
                self._wait()
            try:
                chunk = self.sock.recv(65536)
            except ssl.SSLWantReadError:   # after _wait: what came held no data (a TLS session ticket)
                continue
            if not chunk:
                raise ConnectionError("websocket closed")
            self.buf += chunk
            self._arm()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _wait(self):
        """Until something has come, the socket then left not to block; TimeoutError at the deadline. ReaderGone as soon
        as reader's other end is closed: an ssh client that went away leaves no other sign."""
        p = select.poll()
        p.register(self.sock, select.POLLIN)
        p.register(self.reader, 0)   # no event asked for: a closed other end is always told
        while True:
            left = 30.0 if self.deadline is None else self._left()
            ready = self.sock.pending() > 0
            got = dict(p.poll(0 if ready else left * 1000))
            if self.reader in got:
                raise ReaderGone("the client went away")
            if ready or got:
                self.sock.settimeout(0)   # _exact arms it again
                return

    def recv(self):
        """The next message's bytes (its frames joined). ConnectionError once the device has closed."""
        payload = b""
        while True:
            b1, b2 = self._exact(2)
            if b2 & 0x80:   # RFC 6455: a server never masks; its key would be read as the start of the message
                raise ConnectionError("the device sent a masked websocket frame, which no server may")
            n = b2 & 0x7F
            if n == 126:
                n = int.from_bytes(self._exact(2), "big")
            elif n == 127:
                n = int.from_bytes(self._exact(8), "big")
            if len(payload) + n > gateway.MAX_RESPONSE:   # gateway.max_response_mib, as http.rest
                raise http.ResponseTooLarge(f"the answer is over {gateway.MAX_RESPONSE // (1024 * 1024)} MiB "
                                            "(gateway.max_response_mib); refused unread: narrow the call")
            data, op = self._exact(n), b1 & 0x0F
            if op == 0x8:   # close: a 2-byte code, then a reason
                code = int.from_bytes(data[:2], "big") if len(data) >= 2 else "not given"
                raise ConnectionError(f"websocket closed by the server (code {code})")
            if op & 0x8:   # a ping is answered, a pong ignored; either may come between a message's frames
                if op == 0x9:
                    self._frame(0xA, data)
                continue
            payload += data
            if b1 & 0x80:
                return payload

    def _frame(self, op, p):
        self._arm()
        mask = os.urandom(4)
        n = len(p)
        hdr = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else
                                    bytes([0x80 | 126]) + n.to_bytes(2, "big") if n < 65536 else
                                    bytes([0x80 | 127]) + n.to_bytes(8, "big"))
        self.sock.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(p)))

    def send(self, obj):
        self._frame(0x1, json.dumps(obj).encode())
