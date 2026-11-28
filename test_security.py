import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import evaluator
import tester_client


class TokenFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "data" / ".tester-token"

    def tearDown(self):
        self.temp.cleanup()

    def test_token_is_written_with_private_permissions(self):
        tester_client.save_cached_token(self.path, " secret-token\n")
        self.assertEqual(tester_client.load_cached_token(self.path), "secret-token")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not supported")
    def test_existing_token_permissions_are_tightened(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("old")
        self.path.chmod(0o644)
        tester_client.save_cached_token(self.path, "new")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(self.path.read_text(), "new\n")

    @unittest.skipIf(os.name == "nt", "symlink creation may require extra privileges")
    def test_token_symlink_is_replaced_without_following_it(self):
        outside = Path(self.temp.name) / "outside"
        outside.write_text("unchanged")
        self.path.parent.mkdir(parents=True)
        self.path.symlink_to(outside)
        tester_client.save_cached_token(self.path, "new")
        self.assertFalse(self.path.is_symlink())
        self.assertEqual(outside.read_text(), "unchanged")
        self.assertEqual(self.path.read_text(), "new\n")


class FakeSocket:
    def __init__(self, chunks=(), clock=None, interval=0.0):
        self.chunks = list(chunks)
        self.clock = clock
        self.interval = interval
        self.recv_calls = 0
        self.timeouts = []
        self.sent = b""
        self.closed = False

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, address):
        self.address = address

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        self.recv_calls += 1
        if self.clock is not None:
            self.clock[0] += self.interval
        if not self.chunks:
            raise AssertionError("read beyond the response headers")
        return self.chunks.pop(0)

    def close(self):
        self.closed = True


class FakeContext:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.server_hostname = None

    def wrap_socket(self, sock, server_hostname):
        self.server_hostname = server_hostname
        return self.wrapped


class EdgeOneTests(unittest.TestCase):
    def run_check(self, sock, timeout=1.0, clock=None):
        context = FakeContext(sock)
        with patch.object(evaluator.socket, "socket", return_value=sock), patch.object(
            evaluator.ssl, "create_default_context", return_value=context
        ), patch.object(evaluator.time, "monotonic", side_effect=(clock or (lambda: 0.0))):
            result = evaluator.edgeone_https_check("192.0.2.1", "example.com", timeout)
        return result, context

    def test_reads_only_headers_and_detects_edgeone(self):
        response = (
            b"HTTP/1.1 200 OK\r\nServer: EdgeOne\r\nEO-Log-UUID: abc\r\n\r\n"
            b"unbounded body that must not be read"
        )
        sock = FakeSocket([response])
        result, context = self.run_check(sock)
        self.assertTrue(result[1])
        self.assertEqual(result[2:], ("EdgeOne", "abc"))
        self.assertEqual(sock.recv_calls, 1)
        self.assertTrue(sock.closed)
        self.assertEqual(context.server_hostname, "example.com")
        self.assertIn(b"Host: example.com", sock.sent)

    def test_header_size_is_bounded(self):
        sock = FakeSocket([b"x" * 4096] * 20)
        result, _ = self.run_check(sock)
        self.assertEqual(result, (None, False, "", ""))
        self.assertLessEqual(sock.recv_calls, 17)
        self.assertTrue(sock.closed)

    def test_total_deadline_is_enforced_while_receiving(self):
        clock = [0.0]
        sock = FakeSocket([b"x" * 4096] * 10, clock=clock, interval=0.2)
        result, _ = self.run_check(sock, timeout=0.5, clock=lambda: clock[0])
        self.assertEqual(result, (None, False, "", ""))
        self.assertEqual(sock.recv_calls, 3)
        self.assertTrue(sock.closed)

    def test_incomplete_headers_fail_without_reading_body(self):
        sock = FakeSocket([b"HTTP/1.1 200 OK\r\nServer: EdgeOne\r\n", b""])
        result, _ = self.run_check(sock)
        self.assertEqual(result, (None, False, "", ""))
        self.assertTrue(sock.closed)


class DockerfileTests(unittest.TestCase):
    def test_container_uses_non_root_user_for_data(self):
        text = (Path(__file__).resolve().parent / "Dockerfile").read_text()
        self.assertIn("adduser", text)
        self.assertIn("chown tester:tester /data", text)
        self.assertIn("USER tester:tester", text)


if __name__ == "__main__":
    unittest.main()
