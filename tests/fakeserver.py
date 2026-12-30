"""A tiny scripted HTTP server on loopback for check tests. No external network."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

Header = tuple[str, str]


@dataclass(frozen=True)
class Reply:
    status: int = 200
    headers: tuple[Header, ...] = ()
    body: bytes = b""

    @classmethod
    def json(cls, data: Any, status: int = 200) -> Reply:
        return cls(status, (("Content-Type", "application/json"),), json.dumps(data).encode())


@dataclass
class Seen:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes


@dataclass
class FakeServer:
    port: int = 0
    routes: dict[tuple[str, str], Reply] = field(default_factory=dict)
    rpc_routes: dict[tuple[str, str], Reply] = field(default_factory=dict)
    seen: list[Seen] = field(default_factory=list)

    def url(self, path: str = "/mcp") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def on(self, method: str, path: str, reply: Reply) -> None:
        self.routes[(method, path)] = reply

    def on_rpc(self, path: str, rpc_method: str, reply: Reply) -> None:
        """Answer a POST to ``path`` by its JSON-RPC method."""
        self.rpc_routes[(path, rpc_method)] = reply

    def reply_for(self, request: Seen) -> Reply:
        if request.method == "POST" and self.rpc_routes:
            reply = self.rpc_routes.get((request.path, json.loads(request.body)["method"]))
            if reply is not None:
                return reply
        return self.routes.get((request.method, request.path), Reply(404))


def _handler(server: FakeServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            request = Seen(self.command, self.path, headers, body)
            server.seen.append(request)
            reply = server.reply_for(request)
            self.send_response(reply.status)
            for name, value in reply.headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(reply.body)))
            self.end_headers()
            self.wfile.write(reply.body)

        do_GET = _answer  # noqa: N815 - http.server naming
        do_POST = _answer  # noqa: N815

        def log_message(self, *_args: object) -> None:
            return

    return Handler


@contextmanager
def running() -> Iterator[FakeServer]:
    fake = FakeServer()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler(fake))
    fake.port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield fake
    finally:
        httpd.shutdown()
        httpd.server_close()
