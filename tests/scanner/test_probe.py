"""Probes real TLS servers (Node.js) and a few small fakes."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator

import pytest

from pqc_agents.models import TlsState
from pqc_agents.scanner import scan
from pqc_agents.scanner.probe import probe
from pqc_agents.scanner.tls_wire import Kind, read_reply

SERVER = """
const tls = require('tls'), fs = require('fs');
const [cert, key, options] = process.argv.slice(1);
const server = tls.createServer({cert: fs.readFileSync(cert), key: fs.readFileSync(key), ...JSON.parse(options)},
                                socket => socket.end());
server.on('tlsClientError', () => {});
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
"""


def _has_hybrid_node() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    check = "require('tls').createSecureContext({ecdhCurve: 'X25519MLKEM768'})"
    return subprocess.run([node, "-e", check], capture_output=True, check=False).returncode == 0


needs_node = pytest.mark.skipif(
    not _has_hybrid_node(), reason="needs Node.js built with OpenSSL 3.5 or newer"
)


@pytest.fixture
def node_server(make_cert) -> Iterator[Callable[..., int]]:
    running = []

    def start(cert: str = "ec", **options: str) -> int:
        files = map(str, make_cert(cert))
        process = subprocess.Popen(
            ["node", "-e", SERVER, *files, json.dumps(options)], stdout=subprocess.PIPE, text=True
        )
        running.append(process)
        assert process.stdout
        return int(process.stdout.readline())

    yield start
    for process in running:
        process.kill()
        process.wait()


@pytest.fixture
def fake_server() -> Iterator[Callable[[Callable[[socket.socket], None]], int]]:
    """Runs `answer(connection)` for each connection."""
    listeners = []

    def start(answer: Callable[[socket.socket], None]) -> int:
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def one(connection: socket.socket) -> None:
            with connection:
                try:
                    answer(connection)
                except OSError:
                    pass

        def loop() -> None:
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(connection,), daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return listener.getsockname()[1]

    yield start
    for listener in listeners:
        listener.close()


@needs_node
@pytest.mark.parametrize(
    ("options", "state", "version", "group", "classical"),
    [
        ({"ecdhCurve": "X25519MLKEM768", "minVersion": "TLSv1.3"}, "protected", "TLSv1.3", "X25519MLKEM768", None),
        ({"ecdhCurve": "X25519MLKEM768:X25519", "minVersion": "TLSv1.3"}, "fallback", "TLSv1.3", "X25519MLKEM768", "X25519"),
        ({"ecdhCurve": "X25519", "minVersion": "TLSv1.3"}, "classical", "TLSv1.3", "X25519", "X25519"),
        ({"ecdhCurve": "X25519", "maxVersion": "TLSv1.2"}, "classical", "TLSv1.2", "X25519", "X25519"),
    ],
)  # fmt: skip
def test_real_servers(node_server, options, state, version, group, classical):
    result = probe("x:1", "127.0.0.1", node_server(**options))
    assert (result.state, result.tls_version, result.group, result.classical_group) == (
        state,
        version,
        group,
        classical,
    )
    if group != "X25519MLKEM768":
        assert result.certificate_algorithm == "ECDSA-P256"


@needs_node
def test_hybrid_group_with_tls12_left_on_is_only_a_fallback(node_server):
    """With an RSA certificate, a TLS 1.2 client needs no group at all: it sends the secret under the RSA key."""
    port = node_server("rsa", ecdhCurve="X25519MLKEM768", minVersion="TLSv1.2")
    result = probe("x:1", "127.0.0.1", port)
    assert result.state is TlsState.FALLBACK
    assert result.classical_group == "RSA key transport"


@needs_node
def test_scan_with_probe_uses_the_given_host(node_server, project):
    port = node_server(ecdhCurve="X25519", minVersion="TLSv1.3")
    root = project(
        {"src/main/resources/application.properties": f"server.port={port}\nspring.application.name=a"}
    )
    report = scan(root, probe=True, hosts={f"a:{port}": "localhost", "gone:1": "x"})
    assert [(p.host, p.state) for p in report.probes] == [("localhost", TlsState.CLASSICAL)]
    assert any("gone:1" in note for note in report.notes)


def test_closed_port():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    assert probe("x:1", "127.0.0.1", port).state is TlsState.DOWN


def test_plain_http(fake_server):
    def answer(connection):
        if connection.recv(4096).startswith(b"GET "):
            connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")

    result = probe("x:1", "127.0.0.1", fake_server(answer))
    assert (result.state, result.detail) == (TlsState.PLAINTEXT, "the server answers plain HTTP")


def test_postgres_without_tls(fake_server):
    def answer(connection):
        if connection.recv(4096) == bytes.fromhex("00000008 04d2162f"):
            connection.sendall(b"N")

    result = probe("x:1", "127.0.0.1", fake_server(answer))
    assert (result.state, result.detail) == (TlsState.PLAINTEXT, "PostgreSQL without TLS")


def test_kafka_without_tls(fake_server):
    def answer(connection):
        request = connection.recv(4096)
        if request[4:6] == b"\x00\x12":
            connection.sendall(b"\x00\x00\x00\x06" + request[8:12] + b"\x00\x00")

    result = probe("x:1", "127.0.0.1", fake_server(answer))
    assert (result.state, result.detail) == (TlsState.PLAINTEXT, "Kafka without TLS")


def test_silent_server_ends_in_time(fake_server):
    started = time.monotonic()
    result = probe("x:1", "127.0.0.1", fake_server(lambda connection: time.sleep(3)), timeout=0.1)
    assert result.state is TlsState.DOWN
    assert time.monotonic() - started < 1


def test_server_that_never_stops_sending(fake_server):
    def answer(connection):
        connection.sendall(b"\x16\x03\x03\xff\xff")
        while True:
            connection.sendall(b"\x01" * 4096)

    assert probe("x:1", "127.0.0.1", fake_server(answer), timeout=0.5).state is TlsState.DOWN


def test_going_silent_is_not_reported_as_refusal(fake_server):
    """The first hello gets a hybrid HelloRetryRequest, later ones get nothing."""
    calls = []

    def answer(connection):
        connection.recv(4096)
        calls.append(1)
        if len(calls) > 1:
            time.sleep(1)
            return
        random = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
        body = (
            b"\x03\x03" + random + b"\x00" + b"\x13\x01\x00" + bytes.fromhex("000c 002b00020304 0033000211ec")
        )
        message = b"\x02" + len(body).to_bytes(3) + body
        connection.sendall(b"\x16\x03\x03" + len(message).to_bytes(2) + message)

    result = probe("x:1", "127.0.0.1", fake_server(answer), timeout=0.2)
    assert result.state is TlsState.DOWN
    assert "stopped answering" in result.detail


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"\x15\x03\x03\x00\x02\x02\x28", Kind.ALERT),
        (b"hello", Kind.NOT_TLS),
        (b"", Kind.CLOSED),
        (b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x03", Kind.ALERT),  # ServerHello cut short
        (b"\x16\x03\x03\x00", Kind.CLOSED),
    ],
)
def test_reading_odd_answers(data, kind):
    parts = [data[i : i + 1] for i in range(len(data))]  # one byte at a time
    assert read_reply(lambda size: parts.pop(0) if parts else b"").kind is kind
