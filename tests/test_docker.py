"""packaging/docker/labgate-container.py, the Docker image's main process, piece by piece: the log socket, the scheduled
jobs and the from= warning. CI's docker-image job runs the whole image (tests/docker-image.sh)."""
import contextlib
import importlib.util
import io
import ipaddress
import os
import signal
import socket
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "labgate_container", os.path.join(ROOT, "packaging", "docker", "labgate-container.py"))
box = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(box)


def printed(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fn(*args)
    return out.getvalue()


class Log(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "log")
        self.log = box.open_log(self.path)
        self.addCleanup(self.log.close)
        self.client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(self.client.close)

    def test_a_line_loses_its_priority_and_time_and_gains_its_sender(self):
        self.client.sendto(b"<37>Dec  8 13:00:00 labgate[9]: event=call id=1\0", self.path)
        me = box.user_name(os.getuid())
        self.assertEqual(printed(box.drain, self.log), f"{me}: labgate[9]: event=call id=1\n")

    def test_a_line_stays_one_line_without_control_characters(self):
        self.client.sendto(b"<37>x\nroot: y\x1b[2J\xff\xe2\x80\xae", self.path)
        out = printed(box.drain, self.log)
        self.assertEqual(out.count("\n"), 1)
        self.assertTrue(out[:-1].isprintable(), out)

    def test_a_long_line_is_cut(self):
        self.client.sendto(b"a" * 20000, self.path)
        self.assertLess(len(printed(box.drain, self.log)), box.MAX_LINE + 100)

    def test_a_flood_is_printed_in_turns(self):
        for i in range(3):
            self.client.sendto(b"%d" % i, self.path)
        self.assertEqual(printed(box.drain, self.log, 2).count("\n"), 2)
        self.assertEqual(printed(box.drain, self.log).count("\n"), 1)

    def test_a_restart_replaces_the_socket(self):
        again = box.open_log(self.path)
        self.addCleanup(again.close)
        self.client.sendto(b"x", self.path)
        self.assertIn("x", printed(box.drain, again))


class Jobs(unittest.TestCase):
    def job(self, *command, limit=10):
        j = box.Job("j", "--x", 60, 60, limit, 0, list(command))
        self.addCleanup(lambda: j.pid and (j.kill(), j.proc.wait()))
        return j

    def reaped(self, job):
        """Everything printed until the job has ended (10 seconds at most)."""
        out, end = "", time.monotonic() + 10
        while job.pid and time.monotonic() < end:
            out += printed(box.reap, [job], -1)
            time.sleep(0.01)
        self.assertEqual(job.pid, 0, "it never ended")
        return out

    def setUp(self):
        # The jobs' environment names the gateway's user, who isn't on a test machine
        self.addCleanup(setattr, box, "USER", box.USER)
        box.USER = box.user_name(os.getuid())

    def test_the_command_is_the_gateway_users_with_no_new_privileges(self):
        box.USER = "labgate"
        self.assertEqual(box.Job("j", "--slack-flush", 60, 60, 120, 0).command,
                         ["/usr/bin/setpriv", "--reuid=labgate", "--regid=labgate", "--init-groups", "--no-new-privs",
                          "--", "/usr/local/bin/labgate-api", "--slack-flush"])

    def test_it_runs_when_due_and_again_after_its_interval(self):
        j = self.job("/bin/true")
        j.due(59)
        self.assertEqual(j.pid, 0)
        for now in (60, 120):   # twice: an exit code collected elsewhere would keep the second from starting
            j.due(now)
            self.assertNotEqual(j.pid, 0)
            self.assertEqual(self.reaped(j), "")
            j.due(now + 59)
            self.assertEqual(j.pid, 0)

    def test_one_run_at_a_time(self):
        j = self.job("/bin/sleep", "30", limit=100)
        j.due(60)
        first = j.pid
        j.due(130)
        self.assertEqual(j.pid, first)

    def test_a_run_over_its_limit_is_stopped_and_the_next_one_starts(self):
        j = self.job("/bin/sleep", "30")
        j.due(60)
        self.assertIn("took over 10 s", printed(j.due, 70))
        self.assertIn(f"exit -{int(signal.SIGKILL)}", self.reaped(j))
        j.due(120)
        self.assertNotEqual(j.pid, 0)

    def test_a_failed_run_is_told(self):
        j = self.job("/bin/false")
        j.due(60)
        self.assertIn("j failed (exit 1)", self.reaped(j))

    def test_what_a_run_prints_is_under_the_jobs_name(self):
        # Never on this process's own output, where a plugin's line could pass for root's or sshd's
        j = self.job("/bin/sh", "-c", "echo one; echo 'root: two' >&2; printf 'three\\033[2J'")
        j.due(60)
        self.assertEqual(self.reaped(j).splitlines(),
                         [f"{box.USER}: job j: one", f"{box.USER}: job j: root: two",
                          f"{box.USER}: job j: three\ufffd[2J"])
        self.assertIsNone(j.out)

    def test_output_is_printed_while_it_runs_and_a_line_has_a_limit(self):
        j = self.job("/bin/sh", "-c", "echo first; head -c 20000 /dev/zero | tr '\\0' a; exec sleep 30")
        j.due(60)
        out, end = "", time.monotonic() + 10
        while len(out) < box.MAX_LINE and time.monotonic() < end:
            out += printed(j.read)
            time.sleep(0.01)
        self.assertTrue(out.startswith(f"{box.USER}: job j: first\n"), out[:80])
        self.assertLess(max(map(len, out.splitlines())), box.MAX_LINE + 100)

    def test_all_it_printed_is_there_once_it_has_ended(self):
        # Several reads' worth, waiting when it ends: a file stands in for a pipe, which holds 64 KiB
        j = self.job("/bin/true")
        with tempfile.TemporaryFile(buffering=0) as f:
            f.write(b"a line\n" * 30000 + b"the last")
            f.seek(0)
            j.out = f
            out = printed(j.read, True).splitlines()
        self.assertEqual((len(out), out[-1]), (30001, f"{box.USER}: job j: the last"))

    def test_a_command_that_cant_start_is_told_and_tried_again(self):
        j = self.job("/nonexistent/x")
        self.assertIn("didn't start", printed(j.due, 60))
        self.assertIn("didn't start", printed(j.due, 120))

    def test_the_jobs_are_the_units(self):
        # The same interval and time limit as the systemd units a machine gets
        for name, unit in (("slack-flush", "systemd/labgate-slack"), ("actions", "aws/labgate-actions")):
            arg, _first, every, limit = box.JOBS[name]
            path = os.path.join(ROOT, "packaging", unit)
            with open(path + ".service", encoding="utf-8") as f:
                service = f.read()
            with open(path + ".timer", encoding="utf-8") as f:
                timer = f.read()
            self.assertIn(f"ExecStart=/usr/local/bin/labgate-api {arg}\n", service)
            self.assertIn(f"TimeoutStartSec={limit}\n", service)
            self.assertIn(f"OnUnitActiveSec={every // 60}min\n", timer)


class From(unittest.TestCase):
    def test_the_default_gateway_is_read(self):
        with tempfile.NamedTemporaryFile("w", suffix=".route") as f:
            f.write("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n")
            word = f"{int.from_bytes(socket.inet_aton('192.0.2.1'), sys.byteorder):08X}"
            f.write(f"eth0\t00000000\t{word}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
            f.write("eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
            f.flush()
            # Docker's bridge gives a veth. Any other kind has the network's own router (network_mode: host, macvlan)
            self.addCleanup(setattr, box, "driver", box.driver)
            for kind, found in (("veth", ["192.0.2.1"]), ("virtio_net", []), ("macvlan", []),
                                ("802.1Q VLAN Support", [])):
                with self.subTest(kind):
                    box.driver = lambda _name, kind=kind: kind
                    self.assertEqual(box.gateways(f.name, "/nonexistent"), [ipaddress.ip_address(a) for a in found])

    def test_the_ipv6_gateway_is_read_too(self):
        self.addCleanup(setattr, box, "driver", box.driver)
        box.driver = {"eth0": "veth", "eth1": "virtio_net", "lo": "loopback"}.get
        none, one = "0" * 32, "20010db8" + "0" * 23 + "1"
        with tempfile.NamedTemporaryFile("w") as empty, tempfile.NamedTemporaryFile("w") as f:
            for to, bits, hop, name in ((none, "00", one, "eth0"), (none, "00", one, "eth1"), (none, "00", none, "lo"),
                                        ("20010db8" + "0" * 24, "40", none, "eth0")):
                f.write(f"{to} {bits} {none} 00 {hop} 00000400 00000001 00000000 00000003 {name:>8}\n")
            f.flush()
            self.assertEqual(box.gateways(empty.name, f.name), [ipaddress.ip_address("2001:db8::1")])

    def test_an_interface_it_cant_ask_about_counts_as_a_bridges(self):
        self.assertTrue(box.on_bridge("no-such-if"))

    def test_a_key_that_lets_it_in_is_named(self):
        router = [ipaddress.ip_address("192.0.2.1")]
        for source, found in (("192.0.2.1", True), ("192.0.2.0/24", True), ("198.51.100.7,192.0.2.1", True),
                              ("192.0.2.10", False), ("192.0.2.0/24,!192.0.2.1", False), ("2001:db8::/32", False)):
            with self.subTest(source):
                line = f'restrict,from="{source}",command="/usr/local/bin/labgate-ssh agent" ssh-ed25519 AAAA'
                self.assertEqual(box.wide_keys(f"# {line}\n\n{line}\n", router), [3] if found else [])
        self.assertEqual(box.wide_keys('restrict,FROM="192.0.2.1" k\nrestrict k\n', router), [1])

    def test_a_key_file_in_any_encoding_is_read(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(b'restrict,from="192.0.2.1" ssh-ed25519 AAAA Ren\xe9\n')
            f.flush()
            self.addCleanup(setattr, box, "gateways", box.gateways)
            box.gateways = lambda: [ipaddress.ip_address("192.0.2.1")]
            self.assertIn(f"{f.name}:1: its from= includes 192.0.2.1", printed(box.check_from, f.name))

    def test_the_key_is_refused(self):
        self.addCleanup(setattr, box, "gateways", box.gateways)
        box.gateways = lambda: [ipaddress.ip_address("192.0.2.1")]
        for source, code in (("192.0.2.0/24", 1), ("192.0.2.0/24,!192.0.2.1", 0), ("192.0.2.10", 0)):
            with self.subTest(source), tempfile.NamedTemporaryFile("w") as f:
                f.write(f'restrict,from="{source}" ssh-ed25519 AAAA\n')
                f.flush()
                got = []
                self.assertEqual(",!192.0.2.1 " in printed(lambda name=f.name, got=got: got.append(box.check_from(name))),
                                 bool(code))
                self.assertEqual(got, [code])


if __name__ == "__main__":
    unittest.main()
