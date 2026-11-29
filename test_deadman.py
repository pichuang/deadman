import asyncio
from contextlib import suppress
import fcntl
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from unittest import mock


loader = importlib.machinery.SourceFileLoader(
    "deadman", str(Path(__file__).with_name("deadman")))
deadman = importlib.util.module_from_spec(importlib.util.spec_from_loader(
    loader.name, loader))
with mock.patch("socket.gethostbyname", side_effect=socket.gaierror):
    loader.exec_module(deadman)

HOST = "127.0.0.1"


def parse_config(line):
    with io.StringIO(line) as config:
        return deadman.Deadman.gettargetlist(config)


def config_target(line):
    [(name, addr, relay, source, tcp, check, expect, cert, sni)] = parse_config(line)
    return deadman.PingTarget(name, addr, relay.get("os", deadman.OSNAME),
                              relay=relay, source=source, tcp=tcp, check=check, expect=expect,
                              cert=cert, sni=sni)


def probe(port, via="tcp", address=HOST, options=""):
    return config_target(f"target {address} via={via} port={port} {options}").ping


def dns_reply(query, addresses):
    header = query[:2] + struct.pack("!5H", 0x8180, 1, len(addresses), 0, 0)
    answers = b"".join(
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
        for ip in addresses
    )
    return header + query[12:] + answers


class DatagramResponder(asyncio.DatagramProtocol):
    def __init__(self, addresses):
        self.addresses = addresses
        self.closed = asyncio.get_running_loop().create_future()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if self.addresses is not None:
            self.transport.sendto(dns_reply(data, self.addresses), peer)

    def connection_lost(self, exc):
        self.closed.set_result(None)


class ConfigTests(unittest.TestCase):
    def test_native_targets_normalize(self):
        for line, addr, port, check, cert, sni in (
            (f"{HOST} via=tcp port=1", HOST, 1, None, None, None),
            ("web.example.invalid port=65535 via=https", "web.example.invalid", 65535,
             "https", "skip", None),
            (f"{HOST} via=https port=00443 cert=verify web.example.invalid", HOST, 443,
             "https", "verify", "web.example.invalid"),
            (f"{HOST}/health/live,204 via=http port=80", HOST, 80, "http,/health/live,204", None, None),
            ("[2001:db8::1]/,599 via=http port=8080", "2001:db8::1", 8080, "http,/,599", None, None),
            ("[2001:db8::1]/health?a=b,a=b,ready via=https port=443 web.example.invalid",
             "2001:db8::1", 443, "https,/health?a=b,a=b,ready", "skip", "web.example.invalid"),
            (f"{HOST}/health,ready via=https port=443 cert=verify", HOST, 443,
             "https,/health,ready", "verify", None),
            (f"{HOST} port=53 example.invalid,127.0. via=dns", HOST, 53,
             "dns,example.invalid,127.0.", None, None),
        ):
            with self.subTest(line=line):
                self.assertEqual(parse_config(f"target {line}"),
                                 [["target", addr, {}, None, f"dstport:{port}", check, "ok", cert, sni]])

    def test_explicit_cert_skip_normalizes_to_default(self):
        for address in (HOST, f"{HOST}/health,ready"):
            target = f"web {address} via=https port=443 localhost"
            with self.subTest(address=address):
                self.assertEqual(parse_config(target), parse_config(f"{target} cert=skip"))

    def test_icmp_and_relay_options_are_preserved(self):
        for options, relay in (
            ("", {}),
            ("relay=192.0.2.1 user=probe", {"relay": "192.0.2.1", "user": "probe"}),
            ("via=snmp relay=192.0.2.1 community=a=b",
             {"via": "snmp", "relay": "192.0.2.1", "community": "a=b"}),
            ("via=netns relay=example", {"via": "netns", "relay": "example"}),
            ("via=vrf relay=example", {"via": "vrf", "relay": "example"}),
            ("via=routeros_api relay=192.0.2.1", {"via": "routeros_api", "relay": "192.0.2.1"}),
        ):
            with self.subTest(options=options):
                self.assertEqual(parse_config(f"target {HOST} {options} source={HOST} expect=fail"),
                                 [["target", HOST, relay, HOST, None, None, "fail", None, None]])

    def test_expect_options(self):
        for option, expected in (("", "ok"), ("expect=ok", "ok"), ("expect=fail", "fail")):
            with self.subTest(option=option):
                [target] = parse_config(f"web {HOST} {option}")
                self.assertEqual(target[6], expected)

        for value in ("", "FAIL", "maybe"):
            with self.subTest(value=value), self.assertRaisesRegex(
                    RuntimeError, r"^line 2 \(web\): invalid expect value"):
                parse_config(f"# comment\nweb {HOST} expect={value}")

    def test_invalid_options(self):
        for target, message in (
            (f"{HOST} tcp=dstport:443", r"use via=.*port="),
            (f"{HOST} via=https port=443 check=tls", r"use via=.*port="),
            (f"{HOST} via=tcp", r"via=tcp requires port="),
            (f"{HOST} via=https", r"via=https requires port="),
            (f"{HOST} via=tcp port=", r"port=.*1 to 65535"),
            (f"{HOST} via=tcp port=0", r"port=.*1 to 65535"),
            (f"{HOST} via=tcp port=65536", r"port=.*1 to 65535"),
            (f"{HOST} via=tcp port=1.5", r"port=.*1 to 65535"),
            (f"{HOST} port=443", r"port=.*requires.*via="),
            (f"{HOST} via=snmp relay=192.0.2.1 port=53", r"port=.*requires.*via="),
            (f"{HOST} via=unknown", r"unknown via=.*unknown"),
            (f"{HOST} via=unknown relay=192.0.2.1", r"unknown via=.*unknown"),
            (f"{HOST} via=tls port=443", r"use via=https.*cert=verify"),
            (f"{HOST} via=tls-insecure port=443", r"use via=https"),
            (f"{HOST} via=https port=443 one two", "at most one parameter"),
            (f"{HOST}/,ready via=https port=443 one,two", "via=https expects"),
            (f"{HOST} via=https port=443 cert=", "invalid cert value"),
            (f"{HOST} via=https port=443 cert=maybe", "invalid cert value"),
            (f"{HOST} via=tcp port=443 cert=verify", "cert= requires via=https"),
            (f"{HOST}/,200 via=http port=80 cert=skip", "cert= requires via=https"),
            (f"{HOST} via=dns port=53 example.invalid,* cert=verify", "cert= requires via=https"),
            (f"{HOST} cert=skip", "cert= requires via=https"),
            (f"{HOST} via=snmp relay=192.0.2.1 cert=verify", "cert= requires via=https"),
            (f"{HOST} via=dns port=53", "via=dns expects"),
            (f"{HOST} via=dns port=53 example.invalid,", "via=dns expects"),
            (f"{HOST} via=dns port=53 example..invalid,*", "via=dns requires a valid query name"),
            (f"{HOST} via=tcp port=80 extra", "does not accept a parameter"),
            (f"{HOST}/,200 via=http port=80 extra", "does not accept a parameter"),
            (f"{HOST} extra", "does not accept a parameter"),
            (f"{HOST} via=snmp relay=192.0.2.1 extra", "does not accept a parameter"),
            (f"{HOST}/ via=tcp port=80", "paths are only allowed with via=http or via=https"),
            (f"{HOST}/health", "paths are only allowed with via=http or via=https"),
            (f"{HOST} via=http port=80", "HOST/PATH,CODE"),
            (f"{HOST}/health via=http port=80", "HOST/PATH,CODE"),
            (f"{HOST}/health via=https port=443", "HOST/PATH,TEXT"),
            (f"{HOST}/health, via=https port=443", "HOST/PATH,TEXT"),
            (f"{HOST}/,OK via=http port=80", "valid HTTP status code"),
            (f"{HOST}/,99 via=http port=80", "valid HTTP status code"),
            (f"{HOST}/,600 via=http port=80", "valid HTTP status code"),
            (f"{HOST}/,200,ok via=http port=80", "valid HTTP status code"),
        ):
            with self.subTest(target=target), self.assertRaisesRegex(
                    RuntimeError, r"^line 2 \(web\): .*" + message):
                parse_config(f"# comment\nweb {target}")

    def test_native_probe_cannot_use_a_relay(self):
        for via in ("tcp", "http", "https", "dns"):
            with self.subTest(via=via), self.assertRaisesRegex(
                    RuntimeError, rf"^line 1 \(web\): via={via} cannot be used with relay="):
                parse_config(f"web {HOST} relay=192.0.2.1 port=443 via={via}")

    def test_target_identity_includes_https_options(self):
        line = f"web {HOST} via=https port=443"
        original = config_target(line)
        verified = config_target(f"{line} cert=verify localhost")
        self.assertEqual(original, config_target(f"web {HOST} port=00443 cert=skip via=https"))
        self.assertNotEqual(original, config_target(f"web {HOST} via=https port=8443"))
        self.assertNotEqual(original, config_target(f"web {HOST}/,ready via=https port=443"))
        self.assertNotEqual(original, config_target(f"{line} cert=verify"))
        self.assertNotEqual(original, config_target(f"{line} localhost"))
        self.assertIn("tcp=dstport:443", str(original))
        self.assertIn("check=https", str(original))
        self.assertIn("cert=skip", str(original))
        self.assertIn("cert=verify", str(verified))
        self.assertIn("sni=localhost", str(verified))

    def test_reload_preserves_history_for_equivalent_targets(self):
        blocked = f"blocked {HOST} via=tcp port=443"
        allowed = f"allowed {HOST}/health,ready via=https port=443"
        config = io.StringIO(f"{blocked} expect=fail\n{allowed}\n")
        config.name = "targets"
        with mock.patch.object(deadman, "CursesCtrl"), mock.patch.multiple(
                deadman.signal, signal=mock.DEFAULT, siginterrupt=mock.DEFAULT):
            monitor = deadman.Deadman(None, config)

        negative, positive = monitor.targets
        negative.snt = 1
        negative.consume_ping_result(deadman.PingResult())
        positive.snt = 1
        positive.consume_ping_result(deadman.PingResult(success=True, errcode=deadman.PING_SUCCESS))

        monitor.addtargets(io.StringIO(f"blocked {HOST} expect=fail port=00443 via=tcp\n"
                                       f"{allowed} expect=ok cert=skip\n"))
        self.assertIs(monitor.targets[0], negative)
        self.assertEqual(monitor.targets[0].result, ["-"])
        self.assertIs(monitor.targets[1], positive)

        monitor.addtargets(io.StringIO(f"{blocked}\n{allowed} expect=ok cert=verify\n"))
        self.assertIsNot(monitor.targets[0], negative)
        self.assertEqual(monitor.targets[0].result, [])
        self.assertIsNot(monitor.targets[1], positive)
        self.assertEqual(monitor.targets[1].result, [])


class DisplayTests(unittest.TestCase):
    def test_address_format(self):
        for addr, port, expected in (
            (HOST, 443, "127.0.0.1:443"),
            ("2001:db8::1", 53, "[2001:db8::1]:53"),
            ("host.example.invalid", 8080, "host.example.invalid:8080"),
            ("2001:db8::1", None, "2001:db8::1"),
        ):
            with self.subTest(addr=addr, port=port):
                self.assertEqual(deadman.display_address(addr, port), expected)

        for addr, suffix in (("subdomain." * 6 + "example.invalid", ":65535"),
                             ("fe80::" + "abcd:" * 9 + "1", "]:65535")):
            short = deadman.display_address(addr, 65535)
            self.assertEqual(len(short), deadman.MAX_ADDRESS_LENGTH)
            self.assertIn("..", short)
            self.assertTrue(short.endswith(suffix))

    def test_negative_address_format(self):
        self.assertEqual(deadman.display_address(HOST, expect_fail=True), "!127.0.0.1")
        self.assertEqual(deadman.display_address(HOST, 8866, expect_fail=True),
                         "!127.0.0.1:8866")
        short = deadman.display_address("2001:db8:abcd:1234::1", 443, 20, expect_fail=True)
        self.assertEqual(len(short), 20)
        self.assertTrue(short.startswith("!["))
        self.assertTrue(short.endswith("]:443"))

    def test_http_target_address_excludes_path_and_result(self):
        target = config_target("web [2001:db8::1]/health,200 via=http port=80")
        self.assertEqual(deadman.display_address(target.addr, target.ping.tcp_port),
                         "[2001:db8::1]:80")

    def test_negative_address_does_not_shrink_hostname_column(self):
        window = mock.Mock()
        window.getmaxyx.return_value = (10, 72)
        screen = deadman.CursesCtrl(window)
        name = "twenty-character-tag"
        with mock.patch.object(deadman, "RESULT_STR_LENGTH"):
            for expect in ("ok", "fail"):
                with self.subTest(expect=expect):
                    target = config_target(f"{name} 10.0.16.4 via=tcp port=8866 expect={expect}")
                    screen.update_info([target])
                    self.assertEqual(screen.length_hostname, len(name))

    def test_scroll_clamps_to_viewport(self):
        self.assertEqual(deadman.clamp_scroll(-1, 40, 10), 0)
        self.assertEqual(deadman.clamp_scroll(5, 40, 10), 5)
        self.assertEqual(deadman.clamp_scroll(40, 40, 10), 30)
        self.assertEqual(deadman.clamp_scroll(30, 40, 13), 27)
        self.assertEqual(deadman.clamp_scroll(30, 3, 10), 0)
        self.assertEqual(deadman.clamp_scroll(30, 40, 0), 0)

    def test_cli_mode(self):
        for flags, as_async in (([], True), (["-a"], True), (["--async-mode"], True),
                                (["--sync"], False), (["--sync", "-a"], False)):
            with self.subTest(flags=flags):
                self.assertEqual(deadman.parse_args([*flags, "-"]).async_mode, as_async)


class PtyTests(unittest.TestCase):
    def test_scroll_while_probing_and_clamp_after_resize_and_reload(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen(64)
            listener.settimeout(1)
            port = listener.getsockname()[1]
            config = Path(directory, "targets")
            logdir = Path(directory, "logs")
            names = {1: "FIRST-ROW", 10: "LAST-INITIAL", 11: "SCROLL-IN",
                     28: "RESIZE-ROW", 40: "END-ROW"}
            config.write_text("".join(
                f"{names.get(i, f'target-{i:02}')} {HOST}/,200 via=http port={port}\n"
                for i in range(1, 41)))

            def window_size(rows):
                return struct.pack("HHHH", rows, 80, 0, 0)

            pid, fd = pty.fork()
            if pid == 0:
                try:
                    fcntl.ioctl(0, termios.TIOCSWINSZ, window_size(15))
                    env = dict(os.environ, TERM="xterm", PYTHONDONTWRITEBYTECODE="1")
                    launcher = ("import runpy, socket, sys; "
                                "socket.gethostbyname = lambda host: '127.0.0.1'; "
                                "sys.argv = sys.argv[1:]; "
                                "runpy.run_path(sys.argv[0], run_name='__main__')")
                    os.execve(sys.executable, [sys.executable, "-c", launcher,
                                              loader.path, "--logging", str(logdir),
                                              str(config)], env)
                finally:
                    os._exit(127)

            def read_until(marker, timeout=1):
                end = time.monotonic() + timeout
                output = b""
                while marker not in output:
                    remaining = max(0, end - time.monotonic())
                    ready, _, _ = select.select([fd], [], [], remaining)
                    if not ready:
                        self.fail(f"{marker!r} missing from terminal output {output!r}")
                    data = os.read(fd, 65536)
                    if not data:
                        self.fail(f"deadman exited before displaying {marker!r}: {output!r}")
                    output += data
                return output

            try:
                initial = read_until(b"LAST-INITIAL")
                self.assertIn(b"[1-10/40]", initial)
                self.assertNotIn(b"SCROLL-IN", initial)
                self.assertNotIn(b"END-ROW", initial)
                self.assertTrue(logdir.is_dir())
                with listener.accept()[0]:
                    start = time.monotonic()
                    os.write(fd, b"\x1bOB")  # Down in xterm application keypad mode.
                    read_until(b"SCROLL-IN")
                    self.assertLess(time.monotonic() - start, 0.2)
                    os.write(fd, b"\x1bOF")  # End
                    read_until(b"END-ROW")
                    os.write(fd, b"\x1bOH")  # Home
                    read_until(b"FIRST-ROW")
                    os.write(fd, b"\x1bOF")
                    read_until(b"END-ROW")

                    fcntl.ioctl(fd, termios.TIOCSWINSZ, window_size(18))
                    os.kill(pid, signal.SIGWINCH)
                    read_until(b"RESIZE-ROW")

                    config.write_text(f"NEW-ROW {HOST} via=tcp port={port}\n---\n")
                    os.kill(pid, signal.SIGHUP)
                    read_until(b"NEW-ROW")

                    hidden_log = logdir / "target-20"
                    end = time.monotonic() + 4
                    while time.monotonic() < end:
                        if hidden_log.exists() and hidden_log.read_text().endswith(" 0 0 1\n"):
                            break
                        time.sleep(0.025)
                    else:
                        self.fail("off-screen target was not probed and logged")

                    exited, status = os.waitpid(pid, os.WNOHANG)
                    if exited:
                        pid = None
                        self.fail(f"deadman exited with wait status {status}")
            finally:
                # Close the master first so the child cannot hang draining terminal output.
                os.close(fd)
                if pid is not None and os.waitpid(pid, os.WNOHANG)[0] == 0:
                    with suppress(ProcessLookupError):
                        os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)


class IcmpTests(unittest.IsolatedAsyncioTestCase):
    async def test_timeout_keeps_reply_and_reaps_process_that_ignores_term(self):
        target = deadman.Ping(HOST, deadman.OSNAME, timeout=0.6)
        target.pingcmd = [sys.executable, "-c",
                          "import signal, sys, time; "
                          "sys.stdout.buffer.write(b'x' * 262144 + b'\\nttl=64 time=1.5 ms\\n'); "
                          "sys.stdout.flush(); "
                          "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                          "time.sleep(30)"]
        create = asyncio.create_subprocess_exec
        processes = []

        async def spawn(*args, **kwargs):
            process = await create(*args, **kwargs)
            processes.append(process)

            async def cleanup():
                if process.returncode is None:
                    with suppress(ProcessLookupError):
                        process.kill()
                    await asyncio.wait_for(process.communicate(), 1)

            self.addAsyncCleanup(cleanup)
            return process

        start = time.monotonic()
        with mock.patch.object(asyncio, "create_subprocess_exec", side_effect=spawn):
            result = await asyncio.wait_for(target.async_send(), target.timeout + 1)
        self.assertLess(time.monotonic() - start, target.timeout + 1)
        # A reply printed before the deadline still counts, even if the command hangs afterwards.
        self.assertTrue(result.success)
        self.assertEqual(result.rtt, 1.5)
        [process] = processes
        self.assertEqual(process.returncode, -signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)

    async def test_post_kill_cleanup_has_a_deadline(self):
        async def stall():
            await asyncio.Future()

        target = deadman.Ping(HOST, deadman.OSNAME, timeout=0.05)
        process = mock.Mock(pid=123, communicate=mock.AsyncMock(side_effect=stall))
        start = time.monotonic()
        with mock.patch.object(asyncio, "create_subprocess_exec", return_value=process), \
                mock.patch.object(os, "killpg") as kill, self.assertLogs(level="DEBUG"):
            result = await asyncio.wait_for(target.async_send(), target.timeout + 1)
        self.assertLess(time.monotonic() - start, target.timeout + 1)
        self.assertFalse(result.success)
        self.assertEqual(kill.call_args_list, [mock.call(process.pid, signal.SIGTERM),
                                               mock.call(process.pid, signal.SIGKILL)])

    async def test_expect_fail_counts_resolution_failure_but_not_icmp_reply(self):
        process = mock.Mock()
        process.communicate = mock.AsyncMock(return_value=(b"ttl=64 time=1.5 ms", b""))
        with mock.patch.object(socket, "getaddrinfo", side_effect=[
                socket.gaierror(socket.EAI_NONAME, "test DNS failure"),
                [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", (HOST, 0))],
        ]) as resolver, mock.patch.object(asyncio, "create_subprocess_exec",
                                           return_value=process) as spawn:
            target = config_target("icmp no-such-host.invalid expect=fail")
            resolver.assert_not_called()
            self.assertEqual(await target.async_send(), (0, 0, 1))
            self.assertTrue(target.state)
            self.assertEqual(target.lossrate, 0)
            spawn.assert_not_awaited()

            await target.async_send()
            self.assertFalse(target.state)
            self.assertEqual(target.lossrate, 50)
            self.assertEqual(target.result, ["X", "-"])
            spawn.assert_awaited_once()


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def test_snmp_relay_has_a_deadline(self):
        target = config_target(f"relay {HOST} via=snmp relay={HOST} community=test").ping
        target.timeout = 0.1
        create = asyncio.create_subprocess_exec

        async def stall(*args, **kwargs):
            return await create(sys.executable, "-c", "import time; time.sleep(30)", **kwargs)

        start = time.monotonic()
        with mock.patch.object(asyncio, "create_subprocess_exec", side_effect=stall) as spawn:
            result = await asyncio.wait_for(target.async_send(), target.timeout + 1)
        self.assertLess(time.monotonic() - start, target.timeout + 1)
        self.assertFalse(result.success)
        self.assertEqual(result.errcode, deadman.PING_FAILED)
        self.assertEqual(spawn.call_args.args,
                         ("snmpping", "-Cc1", "-v", "2c", "-c", "test", HOST, HOST))

    def routeros_probe(self):
        target = config_target(
            f"relay {HOST} via=routeros_api relay={HOST} username=test password=test").ping
        target.timeout = 0.1
        return target

    async def test_routeros_relay_has_request_and_probe_deadlines(self):
        target = self.routeros_probe()
        released = threading.Event()
        response = mock.Mock()
        response.json.return_value = [{"packet-loss": "0", "min-rtt": "1ms500us", "ttl": "64"}]

        def stall(*args, **kwargs):
            released.wait(2)
            return response

        requests = mock.Mock()
        requests.post.side_effect = stall
        with mock.patch.dict(sys.modules, requests=requests, urllib3=mock.Mock()):
            start = time.monotonic()
            try:
                result = await target.async_send()
            finally:
                released.set()
            self.assertLess(time.monotonic() - start, target.timeout + 1)
            self.assertFalse(result.success)
            self.assertEqual(result.errcode, deadman.PING_FAILED)
            requests.post.assert_called_once()
            self.assertEqual(requests.post.call_args.kwargs["timeout"],
                             (target.timeout, target.timeout))

    async def test_routeros_invalid_response_counts_as_failure(self):
        requests = mock.Mock()
        requests.post.return_value.json.side_effect = ValueError("invalid JSON")
        with mock.patch.dict(sys.modules, requests=requests, urllib3=mock.Mock()), \
                self.assertLogs(level="WARNING"):
            result = await self.routeros_probe().async_send()
        self.assertFalse(result.success)
        self.assertEqual(result.errcode, deadman.PING_FAILED)

    async def test_routeros_without_requests_counts_as_failure(self):
        with mock.patch.dict(sys.modules, requests=None):
            result = await self.routeros_probe().async_send()
        self.assertFalse(result.success)
        self.assertEqual(result.errcode, deadman.PING_FAILED)


class ProbeRoundTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_target_exception_does_not_interrupt_the_round(self):
        failing = config_target(f"failing {HOST} via=tcp port=443")
        passing = config_target(f"passing {HOST} via=tcp port=443")
        success = deadman.PingResult(success=True, errcode=deadman.PING_SUCCESS, rtt=10)
        monitor = deadman.Deadman.__new__(deadman.Deadman)
        monitor.targets = [failing, deadman.SEPARATOR, passing]
        monitor.screen_lock = threading.RLock()
        with mock.patch.object(failing, "async_send", side_effect=RuntimeError), \
                mock.patch.object(passing.ping, "async_send", return_value=success), \
                mock.patch.object(deadman, "log_pingtarget") as log, \
                self.assertLogs(level="WARNING") as messages:
            await monitor.async_ping_targets()
        self.assertIn("failing", messages.output[0])
        self.assertEqual(failing.result, ["X"])
        self.assertEqual(failing.loss, 1)
        self.assertTrue(passing.state)
        self.assertEqual(log.call_args_list, [mock.call("failing", (0, 0, 1)),
                                              mock.call("passing", (10, 10, 1))])

    async def test_average_uses_only_successful_samples(self):
        target = config_target(f"target {HOST} via=tcp port=443")
        results = [deadman.PingResult(),
                   deadman.PingResult(success=True, errcode=deadman.PING_SUCCESS, rtt=10),
                   deadman.PingResult(success=True, errcode=deadman.PING_SUCCESS, rtt=30)]
        with mock.patch.object(target.ping, "async_send", side_effect=results):
            self.assertEqual(await target.async_send(), (0, 0, 1))
            self.assertEqual(await target.async_send(), (10, 10, 2))
            self.assertEqual(await target.async_send(), (30, 20, 3))


class TcpServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.clients = set()

    async def start_server(self, handler, context=None, address=HOST):
        async def serve(reader, writer):
            task = asyncio.current_task()
            self.clients.add(task)
            try:
                await handler(reader, writer)
            except (ConnectionResetError, ssl.SSLError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.transport.abort()
                try:
                    with suppress(OSError):
                        await writer.wait_closed()
                finally:
                    self.clients.remove(task)

        server = await asyncio.start_server(serve, address, 0, ssl=context)

        async def cleanup():
            server.close()
            tasks = tuple(self.clients)
            for task in tasks:
                task.cancel()
            for task in tasks:
                try:
                    await task
                except asyncio.CancelledError:
                    pass
            await server.wait_closed()

        self.addAsyncCleanup(cleanup)
        return server.sockets[0].getsockname()[1]

    async def start_http(self, code=200, body=b"", delay=0, context=None):
        async def respond(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            await asyncio.sleep(delay)
            writer.write(
                f"HTTP/1.1 {code} Test\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                + body)
            await writer.drain()
            await reader.read()

        return await self.start_server(respond, context)

    async def start_dns(self, udp_addresses, tcp_addresses):
        async def respond(reader, writer):
            size, = struct.unpack("!H", await reader.readexactly(2))
            query = await reader.readexactly(size)
            if tcp_addresses is not None:
                reply = dns_reply(query, tcp_addresses)
                writer.write(struct.pack("!H", len(reply)) + reply)
                await writer.drain()
            await reader.read()

        port = await self.start_server(respond)
        transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: DatagramResponder(udp_addresses), local_addr=(HOST, port))

        async def cleanup():
            transport.close()
            await protocol.closed

        self.addAsyncCleanup(cleanup)
        return port

    def assert_success(self, result):
        self.assertTrue(result.success)
        self.assertEqual(result.errcode, deadman.PING_SUCCESS)
        self.assertEqual(result.ttl, -1)
        self.assertIsInstance(result.rtt, float)
        self.assertGreaterEqual(result.rtt, 0)

    def assert_failure(self, result):
        self.assertFalse(result.success)
        self.assertEqual(result.errcode, deadman.PING_FAILED)


class TcpTests(TcpServerTests):
    async def test_connect(self):
        port = await self.start_http()
        self.assert_success(await probe(port).async_send())

    async def test_closed_port(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            self.assert_failure(await probe(sock.getsockname()[1]).async_send())

    async def test_expect_fail_passes_on_closed_port(self):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        target = config_target(f"blocked {HOST} via=tcp port={port} expect=fail")
        self.assertEqual(await target.async_send(), (0, 0, 1))
        self.assertTrue(target.state)
        self.assertEqual(target.lossrate, 0)
        self.assertEqual(target.result, ["-"])

    async def test_expect_fail_reports_listener_as_loss(self):
        port = await self.start_http()
        target = config_target(f"blocked {HOST} via=tcp port={port} expect=fail")
        await target.async_send()
        self.assertFalse(target.state)
        self.assertEqual(target.lossrate, 100)
        self.assertEqual(target.result, ["X"])

    async def test_expect_fail_uses_check_result(self):
        port = await self.start_http(204)
        target = config_target(f"blocked {HOST}/health,200 via=http port={port} expect=fail")
        self.assertEqual(await target.async_send(), (0, 0, 1))
        self.assertTrue(target.state)
        self.assertEqual(target.lossrate, 0)

    async def test_check_timeout_closes_client(self):
        disconnected = asyncio.Event()

        async def silent(reader, writer):
            await reader.read()
            disconnected.set()

        port = await self.start_server(silent)
        loop = asyncio.get_running_loop()
        start = loop.time()
        self.assert_failure(await probe(port, "http", f"{HOST}/,200").async_send())
        self.assertAlmostEqual(loop.time() - start, 3, delta=0.5)
        await asyncio.wait_for(disconnected.wait(), 1)

    async def test_connect_has_its_own_timeout(self):
        async def stall(*args):
            await asyncio.sleep(10)

        loop = asyncio.get_running_loop()
        start = loop.time()
        with mock.patch.object(loop, "sock_connect", side_effect=stall) as connect:
            self.assert_failure(await probe(443).async_send())
            connect.assert_awaited_once()
        self.assertAlmostEqual(loop.time() - start, 2, delta=0.5)

    async def test_tls_handshake_timeout_closes_client(self):
        disconnected = asyncio.Event()

        async def silent(reader, writer):
            await reader.read()
            disconnected.set()

        port = await self.start_server(silent)
        self.assert_failure(await probe(port, "https").async_send())
        await asyncio.wait_for(disconnected.wait(), 1)

    async def test_http_status(self):
        port = await self.start_http(204)
        self.assert_success(await probe(port, "http", f"{HOST}/health,204").async_send())
        self.assert_failure(await probe(port, "http", f"{HOST}/health,200").async_send())

    async def test_dns_prefix(self):
        port = await self.start_dns(["127.0.0.2"], ["127.0.0.3", "127.0.1.4"])
        self.assert_success(await probe(port, "dns", options="example.invalid,127.0.").async_send())
        self.assert_success(await probe(port, "dns", options="example.invalid,*").async_send())
        self.assert_failure(await probe(port, "dns", options="example.invalid,127.0.0.").async_send())
        empty_port = await self.start_dns([], ["127.0.0.3"])
        self.assert_failure(await probe(empty_port, "dns", options="example.invalid,*").async_send())

    async def test_dns_needs_both_protocols(self):
        address = ["127.0.0.2"]
        udp_only = await self.start_dns(address, None)
        tcp_only = await self.start_dns(None, address)
        results = await asyncio.gather(*(
            probe(port, "dns", options="example.invalid,*").async_send()
            for port in (udp_only, tcp_only)))
        for result in results:
            self.assert_failure(result)

    async def test_literal_ips_skip_name_resolution(self):
        loop = asyncio.get_running_loop()
        for address, config_address in ((HOST, HOST), ("::1", "[::1]")):
            with self.subTest(address=address):
                if address == "::1" and not socket.has_ipv6:
                    self.skipTest("IPv6 is unavailable")
                port = await self.start_server(lambda reader, writer: reader.read(), address=address)
                with mock.patch.object(loop, "getaddrinfo", wraps=loop.getaddrinfo) as resolver:
                    self.assert_success(await probe(port, address=config_address).async_send())
                    resolver.assert_not_awaited()

    async def test_localhost_is_resolved_for_each_probe(self):
        port = await self.start_http()
        loop = asyncio.get_running_loop()
        original = loop.getaddrinfo

        async def resolve(host, *args, **kwargs):
            self.assertEqual(host, "localhost")
            return await original(HOST, *args, **kwargs)

        with mock.patch.object(loop, "getaddrinfo", side_effect=resolve) as resolver:
            target = probe(port, address="localhost")
            resolver.assert_not_called()
            self.assert_success(await target.async_send())
            self.assert_success(await target.async_send())
            self.assertEqual(resolver.call_count, 2)

    async def test_unresolvable_host(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror(
                socket.EAI_NONAME, "test DNS failure")) as resolver:
            target = probe(443, address="no-such-host.invalid")
            resolver.assert_not_called()
            self.assert_failure(await target.async_send())
            self.assertEqual(resolver.call_args.args[0], "no-such-host.invalid")

    async def test_probes_run_in_parallel(self):
        port = await self.start_http(delay=0.5)
        loop = asyncio.get_running_loop()
        start = loop.time()
        results = await asyncio.gather(*(
            probe(port, "http", f"{HOST}/,200").async_send() for _ in range(20)))
        self.assertLess(loop.time() - start, 1.5)
        for result in results:
            self.assert_success(result)
            self.assertLess(result.rtt, 500)

    async def test_probes_do_not_leak_fds(self):
        fd_dir = next((path for path in ("/proc/self/fd", "/dev/fd")
                       if os.path.isdir(path)), None)
        if fd_dir is None:
            self.skipTest("no file descriptor directory")
        http_port = await self.start_http()
        dns_port = await self.start_dns(["127.0.0.2"], ["127.0.0.3"])
        targets = (probe(http_port, "http", f"{HOST}/,200"),
                   probe(dns_port, "dns", options="example.invalid,*"))

        async def round_trip():
            for result in await asyncio.gather(*(target.async_send() for target in targets)):
                self.assert_success(result)

        await round_trip()
        await asyncio.wait_for(asyncio.gather(*self.clients), 1)
        before = len(os.listdir(fd_dir))
        for _ in range(50):
            await round_trip()
        await asyncio.wait_for(asyncio.gather(*self.clients), 1)
        self.assertLessEqual(len(os.listdir(fd_dir)), before)


@unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")
class TlsTests(TcpServerTests):
    @classmethod
    def setUpClass(cls):
        cert_dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cert_dir.cleanup)
        key = os.path.join(cert_dir.name, "key.pem")
        cls.cert = os.path.join(cert_dir.name, "cert.pem")
        config = Path(cert_dir.name) / "openssl.cnf"
        config.write_text("[req]\ndistinguished_name = dn\nx509_extensions = extensions\n"
                          "[dn]\n[extensions]\nsubjectAltName = DNS:localhost\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cls.cert, "-days", "1",
                        "-subj", "/CN=localhost", "-config", str(config)],
                       capture_output=True, check=True)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cls.cert, key)

    async def test_https_self_signed(self):
        loop = asyncio.get_running_loop()
        loop.set_debug(False)  # The server expects the untrusted-client alert.
        port = await self.start_http(body=b"ready", context=self.context)
        for address in (HOST, f"{HOST}/health,ready"):
            with self.subTest(address=address):
                self.assert_success(await probe(port, "https", address).async_send())
                self.assert_failure(await probe(port, "https", address,
                                                "cert=verify localhost").async_send())

    async def test_https_sends_sni_with_cert_skip(self):
        names = []
        self.context.sni_callback = lambda sock, name, ctx: names.append(name)
        self.addCleanup(setattr, self.context, "sni_callback", None)
        port = await self.start_http(body=b"ready", context=self.context)
        for address in (HOST, f"{HOST}/health,ready"):
            self.assert_success(await probe(port, "https", address, "localhost").async_send())
        self.assertEqual(names, ["localhost", "localhost"])

    async def test_https_verified_get_checks_name(self):
        asyncio.get_running_loop().set_debug(False)
        port = await self.start_http(body=b"ready", context=self.context)
        trusted = ssl.create_default_context(cafile=self.cert)
        deadman.tcp_tls_context.cache_clear()
        self.addCleanup(deadman.tcp_tls_context.cache_clear)
        with mock.patch.object(ssl, "create_default_context", return_value=trusted):
            address = f"{HOST}/health,ready"
            self.assert_success(await probe(port, "https", address,
                                            "cert=verify localhost").async_send())
            self.assert_failure(await probe(port, "https", address, "cert=verify").async_send())

    async def test_https_body(self):
        port = await self.start_http(body=b"status: a=b,ready", context=self.context)
        self.assert_success(await probe(port, "https", f"{HOST}/?a=b,a=b,ready").async_send())
        self.assert_failure(await probe(port, "https", f"{HOST}/,missing").async_send())
        error_port = await self.start_http(503, body=b"a=b", context=self.context)
        self.assert_failure(await probe(error_port, "https", f"{HOST}/,a=b").async_send())
