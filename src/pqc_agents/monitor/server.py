"""Serves the monitor's status over HTTP: /, /metrics and /healthz."""

from __future__ import annotations

import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pqc_agents.monitor.status import Status, html, prometheus


def start_server(status: Callable[[], Status], host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # drops clients that connect and send nothing

        def do_GET(self) -> None:
            path = self.path.partition("?")[0]
            if path == "/":
                self._reply(200, "text/html; charset=utf-8", html(status()))
            elif path == "/metrics":
                self._reply(200, "text/plain; version=0.0.4; charset=utf-8", prometheus(status()))
            elif path == "/healthz":
                healthy, reason = status().health()
                self._reply(200 if healthy else 503, "text/plain; charset=utf-8", reason + "\n")
            else:
                self._reply(404, "text/plain; charset=utf-8", "not found\n")

        do_HEAD = do_GET

        def _reply(self, code: int, kind: str, text: str) -> None:
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            """Quiet: a scrape every few seconds would fill the log."""

    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, name="pqc-status", daemon=True).start()
    return server
