"""The generated files with the real gateway: a small web service, real TLS handshakes, real refusals."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from contextlib import closing
from pathlib import Path

import pytest

from pqc_agents.remediator import apply, plan

GATEWAY = Path(__file__).parents[2] / "gateway"
SERVICE = """\
import http.server, os, re, sys

text = open(sys.argv[1]).read()
port = int(re.search(r"^server.port=(\\d+)", text, re.M)[1])
address = re.search(r"^server.address=\\$\\{SERVER_ADDRESS:(.*)\\}", text, re.M)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.path + " " + self.headers.get("X-Forwarded-For", "-")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass

http.server.ThreadingHTTPServer((address[1] if address else "0.0.0.0", port), Handler).serve_forever()
"""

pytestmark = [
    pytest.mark.skipif(not shutil.which("go"), reason="needs Go to build the gateway"),
    pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl for the certificate"),
    pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="needs a client with X25519MLKEM768"),
]


def free_port() -> int:
    with closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port: int, process: subprocess.Popen) -> None:
    for _ in range(100):
        assert process.poll() is None, "the process ended early"
        with closing(socket.socket()) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise AssertionError(f"nothing listens on port {port}")


@pytest.fixture(scope="module")
def pqgate(tmp_path_factory) -> Path:
    binary = tmp_path_factory.mktemp("bin") / "pqgate"
    subprocess.run(["go", "build", "-o", binary, "."], cwd=GATEWAY, check=True)
    return binary


@pytest.fixture
def running(pqgate, project, make, tmp_path):
    """The fixed copy, with the service and the gateway started from its own files."""
    config = "api/src/main/resources/application.properties"
    service_port, gateway_port, admin_port = free_port(), free_port(), free_port()
    (project / config).write_text(f"server.port={service_port}\n")
    api = make.endpoint("api", service_port, config, routes=["GET /payments", "GET /internal/report"])
    a_plan = plan(make.report(project, [api]))
    result = apply(a_plan, {a.id for a in a_plan.actions}, tmp_path / "copy")
    copy = Path(result.workdir)
    subprocess.run([copy / "pqc/make-dev-cert.sh"], check=True, capture_output=True)

    # Only the ports differ from the generated file, so tests can run next to other programs.
    settings = json.loads((copy / "pqc/gateway.json").read_text())
    settings["admin_listen"] = f"127.0.0.1:{admin_port}"
    settings["routes"][0]["listen"] = f"127.0.0.1:{gateway_port}"
    (copy / "pqc/test.json").write_text(json.dumps(settings))
    (tmp_path / "service.py").write_text(SERVICE)

    started = []
    try:
        started.append(subprocess.Popen([sys.executable, "-I", tmp_path / "service.py", copy / config]))
        wait_for(service_port, started[-1])
        started.append(
            subprocess.Popen([pqgate, "-config", copy / "pqc/test.json"], stderr=subprocess.DEVNULL)
        )
        wait_for(gateway_port, started[-1])
        yield copy, service_port, gateway_port, admin_port
    finally:
        for process in started:
            process.terminate()
            process.wait(10)


def get(copy: Path, port: int, path: str = "/payments", curve: str | None = None, tls12: bool = False):
    context = ssl.create_default_context(cafile=copy / "pqc/dev-cert.pem")
    if curve:
        context.set_ecdh_curve(curve)
    if tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
    with closing(connection):
        connection.request("GET", path, headers={"X-Forwarded-For": "6.6.6.6"})
        response = connection.getresponse()
        return response.status, response.read().decode()


def test_hybrid_client_gets_through_and_classical_clients_are_refused(running):
    copy, service_port, gateway_port, admin_port = running

    assert get(copy, gateway_port) == (200, "/payments 127.0.0.1")
    for refused in ({"curve": "X25519"}, {"curve": "prime256v1"}, {"tls12": True}):
        with pytest.raises(ssl.SSLError):
            get(copy, gateway_port, **refused)
    for internal in ("/internal/report", "//internal/report", "/x/..;/internal/report"):
        assert get(copy, gateway_port, internal)[0] == 404

    metrics = urllib.request.urlopen(f"http://127.0.0.1:{admin_port}/metrics").read().decode()
    counted = dict(
        re.findall(r'pqgate_handshakes_total\{endpoint="[^"]*",group="([^"]*)",result="\w+"\} (\d+)', metrics)
    )
    assert counted["X25519MLKEM768"] == "4"
    assert int(counted["X25519"]) + int(counted["P-256"]) >= 3

    # The service itself only listens on 127.0.0.1 now. 127.0.0.2 stands in for "any other address".
    if sys.platform == "linux":
        with closing(socket.socket()) as s:
            assert s.connect_ex(("127.0.0.2", service_port)) != 0


def test_development_key_is_private_and_not_overwritten(running):
    copy, *_ = running
    assert (copy / "pqc/dev-key.pem").stat().st_mode & 0o777 == 0o600
    again = subprocess.run([copy / "pqc/make-dev-cert.sh"], check=False, capture_output=True, text=True)
    assert again.returncode == 1 and "already exists" in again.stderr


def test_generated_configuration_is_accepted_as_written(pqgate, running):
    copy, *_ = running
    subprocess.run([pqgate, "-config", copy / "pqc/gateway.json", "-check"], check=True, capture_output=True)
