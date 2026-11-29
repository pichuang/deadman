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


def probe(port, check=None, host=HOST):
    return deadman.Ping(host, deadman.OSNAME, tcp=f"dstport:{port}", check=check)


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
    def test_equals_in_value(self):
        [target] = parse_config("web 127.0.0.1 tcp=dstport:443 check=https,/?a=b,a=b")
        self.assertEqual(target[-2], "https,/?a=b,a=b")

    def test_expect_options(self):
        for option, expected in (("", "ok"), ("expect=ok", "ok"), ("expect=fail", "fail")):
            with self.subTest(option=option):
                [target] = parse_config(f"web {HOST} {option}")
                self.assertEqual(target[-1], expected)

        for value in ("", "FAIL", "maybe"):
            with self.subTest(value=value), self.assertRaisesRegex(
                    RuntimeError, r"^line 2 \(web\): invalid expect value"):
                parse_config(f"# comment\nweb {HOST} expect={value}")

    def test_invalid_options(self):
        for options, message in (
            ("tcp=dstport:443 check=unknown", "unknown check"),
            ("tcp=dstport:443 check=https,/", "expects"),
            ("tcp=dstport:443 check=tls,one,two", "expects"),
            ("tcp=dstport:443 check=http,/,OK", "HTTP status"),
            ("check=tls", "requires tcp"),
            ("tcp=", "dstport"),
            ("tcp=port:443", "dstport"),
            ("tcp=dstport:65536", "dstport"),
        ):
            with self.subTest(options=options), self.assertRaisesRegex(RuntimeError, message):
                parse_config(f"web {HOST} {options}")

    def test_target_identity_includes_tcp_and_check(self):
        def target(tcp, check):
            return deadman.PingTarget("web", HOST, deadman.OSNAME, tcp=tcp, check=check)

        original = target("dstport:443", "tls")
        self.assertEqual(original, target("dstport:443", "tls"))
        self.assertNotEqual(original, target("dstport:8443", "tls"))
        self.assertNotEqual(original, target("dstport:443", "tls-insecure"))
        self.assertIn("tcp=dstport:443", str(original))
        self.assertIn("check=tls", str(original))

    def test_reload_preserves_history_only_for_unchanged_expectation(self):
        blocked = f"blocked {HOST} tcp=dstport:443"
        allowed = f"allowed {HOST} tcp=dstport:443"
        config = io.StringIO(f"{blocked} expect=fail\n{allowed}\n")
        config.name = "targets"
        with mock.patch.object(deadman, "CursesCtrl"), mock.patch.multiple(
                deadman.signal, signal=mock.DEFAULT, siginterrupt=mock.DEFAULT):
            monitor = deadman.Deadman(None, config)

        negative, positive = monitor.targets
        negative.snt = 1
        negative.consume_ping_result(deadman.PingResult())

        monitor.addtargets(io.StringIO(f"{blocked} expect=fail\n{allowed} expect=ok\n"))
        self.assertIs(monitor.targets[0], negative)
        self.assertEqual(monitor.targets[0].result, ["-"])
        self.assertIs(monitor.targets[1], positive)

        monitor.addtargets(io.StringIO(f"{blocked}\n{allowed} expect=ok\n"))
        self.assertIsNot(monitor.targets[0], negative)
        self.assertEqual(monitor.targets[0].result, [])
        self.assertIs(monitor.targets[1], positive)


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

    def test_negative_address_does_not_shrink_hostname_column(self):
        window = mock.Mock()
        window.getmaxyx.return_value = (10, 72)
        screen = deadman.CursesCtrl(window)
        name = "twenty-character-tag"
        with mock.patch.object(deadman, "RESULT_STR_LENGTH"):
            for expect in ("ok", "fail"):
                with self.subTest(expect=expect):
                    target = deadman.PingTarget(
                        name, "10.0.16.4", deadman.OSNAME, tcp="dstport:8866", expect=expect)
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
                f"{names.get(i, f'target-{i:02}')} {HOST} tcp=dstport:{port} check=http,/,200\n"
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

                    config.write_text(f"NEW-ROW {HOST} tcp=dstport:{port}\n---\n")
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
    async def test_expect_fail_counts_resolution_failure_but_not_icmp_reply(self):
        process = mock.Mock()
        process.wait = mock.AsyncMock()
        process.communicate = mock.AsyncMock(return_value=(b"ttl=64 time=1.5 ms", b""))
        with mock.patch.object(socket, "getaddrinfo", side_effect=[
                socket.gaierror(socket.EAI_NONAME, "test DNS failure"),
                [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", (HOST, 0))],
        ]) as resolver, mock.patch.object(asyncio, "create_subprocess_exec",
                                           return_value=process) as spawn:
            target = deadman.PingTarget("icmp", "no-such-host.invalid", deadman.OSNAME,
                                        expect="fail")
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


class TcpServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.clients = set()

    async def start_server(self, handler, context=None):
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

        server = await asyncio.start_server(serve, HOST, 0, ssl=context)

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
        target = deadman.PingTarget("blocked", HOST, deadman.OSNAME,
                                    tcp=f"dstport:{port}", expect="fail")
        self.assertEqual(await target.async_send(), (0, 0, 1))
        self.assertTrue(target.state)
        self.assertEqual(target.lossrate, 0)
        self.assertEqual(target.result, ["-"])

    async def test_expect_fail_reports_listener_as_loss(self):
        port = await self.start_http()
        target = deadman.PingTarget("blocked", HOST, deadman.OSNAME,
                                    tcp=f"dstport:{port}", expect="fail")
        await target.async_send()
        self.assertFalse(target.state)
        self.assertEqual(target.lossrate, 100)
        self.assertEqual(target.result, ["X"])

    async def test_expect_fail_uses_check_result(self):
        port = await self.start_http(204)
        target = deadman.PingTarget("blocked", HOST, deadman.OSNAME,
                                    tcp=f"dstport:{port}", check="http,/health,200",
                                    expect="fail")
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
        self.assert_failure(await probe(port, "http,/,200").async_send())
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
        self.assert_failure(await probe(port, "tls-insecure").async_send())
        await asyncio.wait_for(disconnected.wait(), 1)

    async def test_http_status(self):
        port = await self.start_http(204)
        self.assert_success(await probe(port, "http,/health,204").async_send())
        self.assert_failure(await probe(port, "http,/health,200").async_send())

    async def test_dns_prefix(self):
        port = await self.start_dns(["127.0.0.2"], ["127.0.0.3", "127.0.1.4"])
        self.assert_success(await probe(port, "dns,example.invalid,127.0.").async_send())
        self.assert_success(await probe(port, "dns,example.invalid,*").async_send())
        self.assert_failure(await probe(port, "dns,example.invalid,127.0.0.").async_send())
        empty_port = await self.start_dns([], ["127.0.0.3"])
        self.assert_failure(await probe(empty_port, "dns,example.invalid,*").async_send())

    async def test_dns_needs_both_protocols(self):
        address = ["127.0.0.2"]
        udp_only = await self.start_dns(address, None)
        tcp_only = await self.start_dns(None, address)
        results = await asyncio.gather(*(
            probe(port, "dns,example.invalid,*").async_send()
            for port in (udp_only, tcp_only)))
        for result in results:
            self.assert_failure(result)

    async def test_localhost_is_resolved_for_each_probe(self):
        port = await self.start_http()
        original = socket.getaddrinfo

        def resolve(host, *args, **kwargs):
            self.assertEqual(host, "localhost")
            return original(HOST, *args, **kwargs)

        with mock.patch("socket.getaddrinfo", side_effect=resolve) as resolver:
            target = probe(port, host="localhost")
            resolver.assert_not_called()
            self.assert_success(await target.async_send())
            self.assert_success(await target.async_send())
            self.assertEqual(resolver.call_count, 2)

    async def test_unresolvable_host(self):
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror(
                socket.EAI_NONAME, "test DNS failure")) as resolver:
            target = probe(443, host="no-such-host.invalid")
            resolver.assert_not_called()
            self.assert_failure(await target.async_send())
            self.assertEqual(resolver.call_args.args[0], "no-such-host.invalid")

    async def test_probes_run_in_parallel(self):
        port = await self.start_http(delay=0.5)
        loop = asyncio.get_running_loop()
        start = loop.time()
        results = await asyncio.gather(*(
            probe(port, "http,/,200").async_send() for _ in range(20)))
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
        targets = (probe(http_port, "http,/,200"), probe(dns_port, "dns,example.invalid,*"))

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
        cert = os.path.join(cert_dir.name, "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "1",
                        "-subj", "/CN=localhost"], capture_output=True, check=True)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cert, key)

    async def test_tls_self_signed(self):
        loop = asyncio.get_running_loop()
        loop.set_debug(False)  # The server expects the untrusted-client alert.
        port = await self.start_http(context=self.context)
        self.assert_failure(await probe(port, "tls,localhost").async_send())
        self.assert_success(await probe(port, "tls-insecure").async_send())

    async def test_https_body(self):
        port = await self.start_http(body=b"ready: a=b", context=self.context)
        self.assert_success(await probe(port, "https,/?a=b,a=b").async_send())
        self.assert_failure(await probe(port, "https,/,missing").async_send())
        error_port = await self.start_http(503, body=b"a=b", context=self.context)
        self.assert_failure(await probe(error_port, "https,/,a=b").async_send())
