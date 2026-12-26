"""Tiny HTTP services on the given ports, to try the gateway and the monitor without starting the real services.

    python examples/stub_services.py 127.0.0.1 8081 8082 8083
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = f'{{"port": {self.server.server_port}, "path": "{self.path[:80]}"}}\n'.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


host, *ports = sys.argv[1:]
for port in ports:
    server = ThreadingHTTPServer((host, int(port)), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
print(f"Listening on {host}, ports {', '.join(ports)}. Ctrl+C stops.", flush=True)
threading.Event().wait()
