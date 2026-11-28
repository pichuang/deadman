import asyncio
from contextlib import suppress
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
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
    return deadman.Deadman.gettargetlist(None, io.StringIO(line))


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
        self.assertEqual(target[-1], "https,/?a=b,a=b")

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
