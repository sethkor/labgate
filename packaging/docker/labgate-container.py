#!/usr/bin/python3 -I
"""The labgate container's main process: what systemd and the journal do on a machine, and nothing more.

The entrypoint starts it as root once install.sh has run. It
- listens on /dev/log and prints each line to the container's log, so labgate's audit lines and sshd's reach
  `docker logs` (without a listener there they would be lost). Each line names the user that sent it, as the kernel
  gives it, so a line can't claim to be another user's;
- runs sshd in the foreground, and ends when sshd does, so the container's restart policy starts it again;
- runs the scheduled jobs as the gateway user: --slack-flush every minute, --actions every 15 minutes (as
  packaging/systemd and packaging/aws do), each with a time limit, never two runs of one job at once;
  What a job prints goes to the log under its own name;
- reaps what sshd's sessions leave behind, as process 1 must.
"""
import array
import contextlib
import fcntl
import functools
import ipaddress
import os
import pwd
import re
import selectors
import signal
import socket
import struct
import subprocess
import sys
import time

USER = "labgate"
API = "/usr/local/bin/labgate-api"
DEV_LOG = "/dev/log"
SSHD = ["/usr/sbin/sshd", "-D"]
# name: (argument, first run after, then every, time limit), in seconds
JOBS = {"slack-flush": ("--slack-flush", 60, 60, 120), "actions": ("--actions", 60, 900, 300)}
MAX_LINE = 8192
STOP_WAIT = 8   # docker stop waits 10 seconds before it kills


def clean(data):
    """A log message as one printable line: no control or format character, so it can't start a line of its own or
    drive a terminal."""
    text = data[:MAX_LINE].decode("utf-8", "replace").rstrip("\n\0")
    return "".join(c if c.isprintable() else "\ufffd" for c in text)


def parse(data):
    """A syslog datagram, "<priority>Mon dd hh:mm:ss name[pid]: text", without its priority and time (the
    container's log has its own)."""
    return re.sub(r"^<\d{1,3}>(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?", "", clean(data))


def say(text):
    with contextlib.suppress(OSError):   # a log that can't be written mustn't stop the gateway
        print(text, flush=True)


@functools.lru_cache(maxsize=64)
def user_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def open_log(path=DEV_LOG):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)   # an earlier run's, when the container is restarted
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    s.bind(path)
    os.chmod(path, 0o666)   # noqa: S103 - as systemd's /dev/log: every user may log
    s.setblocking(False)
    return s


def drain(s, limit=1000):
    """Print what's waiting on the log socket, at most limit lines, so a flood can't keep the jobs from running."""
    for _ in range(limit):
        try:
            data, anc, _flags, _addr = s.recvmsg(65536, socket.CMSG_SPACE(12))
        except BlockingIOError:
            return
        uid = next((struct.unpack("3i", d[:12])[1] for level, kind, d in anc
                    if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS), None)
        say(f"{'?' if uid is None else user_name(uid)}: {parse(data)}")


class Job:
    """One scheduled job: due() starts it when its time has come and it isn't still running."""

    def __init__(self, name, arg, first, every, limit, now, command=None):
        self.name, self.every, self.limit = name, every, limit
        # A session and an environment of its own, no new privileges, as the units give it
        self.command = command or ["/usr/bin/setpriv", f"--reuid={USER}", f"--regid={USER}", "--init-groups",
                                   "--no-new-privs", "--", API, arg]
        self.next, self.pid, self.deadline, self.proc = now + first, 0, 0, None
        self.out, self.text = None, b""

    def due(self, now):
        if self.pid:
            if self.deadline and now >= self.deadline:
                say(f"labgate-container: {self.name} took over {self.limit} s: stopped")
                self.kill()
                self.deadline = 0
            return
        if now < self.next:
            return
        self.next = now + self.every
        home = os.path.expanduser(f"~{USER}")
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": home, "USER": USER, "LOGNAME": USER, "LANG": "C.UTF-8"}
        try:
            # Kept until ended(): one dropped while it runs has its exit code collected by the next Popen, not by reap()
            self.proc = subprocess.Popen(self.command, env=env,   # noqa: S603 - a fixed command (JOBS), no shell
                                         cwd="/", stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0,
                                         start_new_session=True)
            self.out = self.proc.stdout
            os.set_blocking(self.out.fileno(), False)
            self.pid, self.deadline = self.proc.pid, now + self.limit
        except OSError as e:
            say(f"labgate-container: {self.name} didn't start ({type(e).__name__})")

    def kill(self):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.pid, signal.SIGKILL)

    def read(self, last=False):
        """Print the whole lines a job has written, at most 64 KiB at a time; the rest too, once it has ended (last).
        Through a pipe of its own, never this process's output, so what a plugin prints is under the job's name and
        can't pass for another user's line."""
        if self.out is None:
            return
        # Once it has ended, all that's left: until nothing comes (None: nothing there now; b"": the end), or 1 MiB, as
        # a process it left behind could write on for ever
        for _ in range(16 if last else 1):
            chunk = self.out.read(65536)
            if not chunk:
                break
            self.text += chunk
        *lines, self.text = self.text.split(b"\n")
        if last or len(self.text) > MAX_LINE:
            lines, self.text = [*lines, self.text], b""
        for line in lines:
            if line.strip():
                # "job", so no identifier: docs/docker.md's filter for the gateway's own lines can't take one of these
                say(f"{USER}: job {self.name}: {clean(line)}")
        if last:
            self.out.close()
            self.out = None

    def ended(self, code):
        self.read(last=True)
        self.proc.returncode, self.pid = code, 0
        if code:
            say(f"labgate-container: {self.name} failed (exit {code})")


def reap(jobs, sshd_pid):
    """Collect every child that has ended. sshd's exit code once sshd has, else None."""
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return None
        if not pid:
            return None
        code = os.waitstatus_to_exitcode(status)
        if pid == sshd_pid:
            return code
        for job in jobs:
            if pid == job.pid:
                job.ended(code)


def driver(interface):
    """The kernel's name for the kind of network interface, as `ethtool -i` gives it: any user may ask."""
    info = array.array("B", struct.pack("=I", 3) + bytes(192))   # struct ethtool_drvinfo, asked for by ETHTOOL_GDRVINFO
    request = struct.pack("16sP16x", interface.encode(), info.buffer_info()[0])   # struct ifreq
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8946, request)   # SIOCETHTOOL
    return info.tobytes()[4:36].split(b"\0")[0].decode(errors="replace")


def on_bridge(interface):
    """Whether interface is one end of a pair (veth), as a container's on a Docker bridge is. A real card, a VLAN's, a
    macvlan's or an ipvlan's isn't. Not known: True, so a refusal isn't lost."""
    try:
        return driver(interface) == "veth"
    except OSError:
        return True


def gateways(routes="/proc/net/route", routes6="/proc/net/ipv6_route"):
    """The default gateways on a Docker bridge, IPv4's and IPv6's: the address a client seems to have when Docker passes
    its connection on itself, instead of leaving it to the kernel. With network_mode: host there are none: the default
    gateway is then the network's own router, and clients are seen at their own address."""
    found = []
    with open(routes) as f:
        for line in f.read().splitlines()[1:]:
            w = line.split()
            if len(w) > 7 and w[1] == w[7] == "00000000" and w[2] != "00000000" and on_bridge(w[0]):
                found.append(ipaddress.IPv4Address(struct.pack("=I", int(w[2], 16))))
    with contextlib.suppress(FileNotFoundError), open(routes6) as f:   # not there: a kernel without IPv6
        for line in f:
            w = line.split()   # destination, its length, source, its length, next hop, ... the interface
            if len(w) > 9 and int(w[0], 16) == int(w[1], 16) == 0 != int(w[4], 16) and on_bridge(w[9]):
                found.append(ipaddress.IPv6Address(int(w[4], 16)))
    return found


def wide_keys(text, addresses):
    """The line numbers of the keys whose from= lets in one of addresses. install.sh has checked every line, so each
    entry is an address or a network."""
    lines = []
    for n, line in enumerate(text.splitlines(), 1):
        m = None if line.lstrip().startswith("#") else re.search(r'from="([^"]*)"', line, re.IGNORECASE)
        entries = [e.strip() for e in m[1].split(",") if e.strip()] if m else []
        for a in addresses:
            def holds(e, a=a):
                return a in ipaddress.ip_network(e, strict=False)
            if any(holds(e) for e in entries if e[0] != "!") and not any(holds(e[1:]) for e in entries if e[0] == "!"):
                lines.append(n)
                break
    return lines


def check_from(keys_file):
    """Refuse (1) a key whose from= holds the bridge's own address: every client whose address Docker hides has that
    one, so the key would work from any of them."""
    found, refused = gateways(), 0
    with open(keys_file, encoding="utf-8", errors="replace") as f:   # a key's comment can be in any encoding
        text = f.read()
        for n in wide_keys(text, found):
            held = [g for g in found if n in wide_keys(text, [g])]
            names, leave_out = ", ".join(map(str, held)), "".join(f",!{g}" for g in held)
            say(f"labgate: {keys_file}:{n}: its from= includes {names}, this container's default gateway. On a Docker "
                "bridge, clients whose real address Docker hides all seem to come from there, so this key would work "
                f"from any of them. Take it out, or if from= needs the network around it, add {leave_out} "
                "inside the quotes (docs/docker.md)")
            refused = 1
    return refused


def main():
    log = open_log()
    wake_r, wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    stopping = []
    signal.set_wakeup_fd(wake_w)
    signal.signal(signal.SIGCHLD, lambda *_: None)   # only to wake the loop
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopping.append(1))
    sel = selectors.DefaultSelector()
    sel.register(log, selectors.EVENT_READ)
    sel.register(wake_r, selectors.EVENT_READ)

    # Popen's object is kept, or its finalizer could collect sshd's exit code before reap() does
    sshd = subprocess.Popen(SSHD, stdin=subprocess.DEVNULL)   # noqa: S603 - a fixed command, no shell
    jobs = [Job(name, *spec, time.monotonic()) for name, spec in JOBS.items()]
    say("labgate-container: ready")
    stop_at = None
    while True:
        for key, _ in sel.select(timeout=1):
            if key.fileobj is log:
                drain(log)
            else:
                os.read(wake_r, 4096)
        code = reap(jobs, sshd.pid)
        now = time.monotonic()
        if code is not None:
            drain(log)
            if stop_at is None:
                say(f"labgate-container: sshd ended (exit {code}): stopping")
            for job in jobs:
                if job.pid:
                    job.kill()
            return 0 if stop_at is not None else 1
        if stopping and stop_at is None:
            stop_at = now + STOP_WAIT
            os.kill(sshd.pid, signal.SIGTERM)
        elif stop_at is not None and now >= stop_at:
            os.kill(sshd.pid, signal.SIGKILL)
        for job in jobs:
            job.read()
            if stop_at is None:
                job.due(now)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check-from"]:
        sys.exit(check_from(sys.argv[2]))
    sys.exit(main())
