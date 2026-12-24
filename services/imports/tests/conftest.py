"""Fixtures for the imports service's unit tests (run in the imports image with no network: loopback only)."""
from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


@pytest.fixture
def http_server():
    """http_server(body, content_type="text/plain", status=200) -> port of a loopback HTTP server."""
    servers = []

    def start(body: bytes | str, content_type: str = "text/plain", status: int = 200) -> int:
        payload = body.encode() if isinstance(body, str) else body

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.do_GET()

            def log_message(self, *_a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1]

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def tcp_server():
    """tcp_server(reply) -> (port, received): a loopback listener that records the bytes of one connection,
    answers `reply` once it has seen QUIT (or the end of an HTTP request), then closes."""
    socks = []

    def start(reply: bytes = b"+OK\r\n"):
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(4)
        socks.append(lsock)
        received = bytearray()
        done = threading.Event()

        def serve():
            try:
                conn, _ = lsock.accept()
            except OSError:
                return
            conn.settimeout(3)
            try:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    received.extend(chunk)
                    if b"QUIT\r\n" in received or (b"\r\n\r\n" in received and received.endswith(b"}\r\n")):
                        break
                conn.settimeout(0.2)          # read what is still on its way (gopher's trailing CRLF)
                try:
                    received.extend(conn.recv(65536))
                except OSError:
                    pass
                conn.sendall(reply)
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            finally:
                conn.close()
                done.set()

        threading.Thread(target=serve, daemon=True).start()
        return lsock.getsockname()[1], received, done

    yield start
    for s in socks:
        s.close()


@pytest.fixture
def closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def runtime_dir(tmp_path, monkeypatch):
    """Point the runtime configuration files at a temporary folder (the image's /run/nexalink is a tmpfs)."""
    for env, name in (("IMPORTER_CONFIG", "importer.env"), ("SYNC_AGENT_CONFIG", "sync-agent.env"),
                      ("SYNC_REDIS_CONFIG", "sync-redis.env")):
        monkeypatch.setenv(env, str(tmp_path / name))
    return tmp_path
