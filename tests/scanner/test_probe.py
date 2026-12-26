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
from pqc_agents.scanner.tls_wire import OLD_SUITES, Kind, read_reply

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


MANY_SERVERS = """
const tls = require('tls'), fs = require('fs');
const [specs, ...files] = process.argv.slice(1);
const [ec, ecKey, rsa, rsaKey] = files.map(name => fs.readFileSync(name));
const ports = [];
const listen = specs => {
  if (!specs.length) return console.log(JSON.stringify(ports));
  const {cert, ...options} = specs[0];
  const pair = cert === 'rsa' ? {cert: rsa, key: rsaKey} : {cert: ec, key: ecKey};
  const next = port => { ports.push(port); listen(specs.slice(1)); };
  let server;
  try { server = tls.createServer({...pair, ...options}, socket => socket.end()); }
  catch (error) { return next(null); }  // this build of OpenSSL doesn't have it
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1', () => next(server.address().port));
};
listen(JSON.parse(specs));
"""


@needs_node
def test_every_classical_way_in_is_noticed(make_cert):
    """Each server takes hybrid clients plus one classical kind. Missing that kind would mean a false "protected"."""
    groups = [
        "x25519", "secp256r1", "secp384r1", "secp521r1", "x448", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144",
        "ffdhe8192", "brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13",
    ]  # fmt: skip
    old_curves = ["secp224r1", "secp256k1", "brainpoolP256r1", "secp192r1", "sect571r1"]
    suites = [
        "AES128-SHA", "AES256-SHA", "AES128-SHA256", "AES256-SHA256", "AES128-GCM-SHA256", "AES256-GCM-SHA384",
        "AES128-CCM", "AES256-CCM8", "CAMELLIA128-SHA", "CAMELLIA256-SHA256", "ARIA128-GCM-SHA256",
        "DHE-RSA-AES256-SHA256", "DHE-RSA-AES128-SHA", "DHE-RSA-CAMELLIA256-SHA", "DHE-RSA-ARIA256-GCM-SHA384",
        "DHE-RSA-AES256-CCM", "DHE-RSA-CHACHA20-POLY1305", "ADH-AES128-SHA256", "NULL-SHA256",
    ]  # fmt: skip
    hybrid = "X25519MLKEM768"
    specs = {f"TLS 1.3 {g}": {"ecdhCurve": f"{hybrid}:{g}", "minVersion": "TLSv1.3"} for g in groups}
    specs |= {
        f"TLS 1.2 {c}": {
            "ecdhCurve": f"{hybrid}:{c}",
            # Level 0, because newer Node versions refuse the smallest curves otherwise.
            "ciphers": "ECDHE-RSA-AES128-SHA256:TLS_AES_128_GCM_SHA256:@SECLEVEL=0",
        }
        for c in old_curves
    }
    weak = "TLS_AES_128_GCM_SHA256:@SECLEVEL=0"
    specs |= {
        f"suite {s}": {"ecdhCurve": hybrid, "dhparam": "auto", "ciphers": f"{s}:{weak}"} for s in suites
    }
    specs |= {
        f"{version} only": {"ecdhCurve": f"{hybrid}:x25519", "ciphers": f"ALL:{weak}", "maxVersion": version}
        for version in ("TLSv1", "TLSv1.1")
    }
    for name, options in specs.items():
        options["cert"] = "ec" if name.startswith("TLS 1.3") else "rsa"
        if "minVersion" not in options:
            options["minVersion"] = "TLSv1" if name.endswith("only") else "TLSv1.2"

    files = [str(path) for kind in ("ec", "rsa") for path in make_cert(kind)]
    command = ["node", "-e", MANY_SERVERS, json.dumps(list(specs.values())), *files]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        assert process.stdout
        ports = dict(zip(specs, json.loads(process.stdout.readline()), strict=True))
        results = {name: probe("x:1", "127.0.0.1", port) for name, port in ports.items() if port}
    finally:
        process.kill()
        process.wait()
    wrong = {
        name: (result.state.value, result.group, result.detail)
        for name, result in results.items()
        if result.state is not (TlsState.CLASSICAL if name.endswith("only") else TlsState.FALLBACK)
    }
    assert not wrong
    assert len(results) > 25  # most of them must really have been tested


def test_offers_cover_every_suite_openssl_knows():
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    listed = subprocess.run(
        ["openssl", "ciphers", "-V", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    missing = []
    for line in listed.splitlines():
        code, _, name, *_ = line.split()
        number = int(code.replace(",0x", ""), 16)
        # A pure shared password has no public-key exchange, so it isn't a classical one.
        if number not in OLD_SUITES and not name.startswith(("TLS_", "PSK-")):
            missing.append(name)
    assert missing == []


GO_SERVER = """
package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	if os.Args[3] == "1.3" {
		config.MinVersion = tls.VersionTLS13
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			tls.Server(connection, config).Handshake()
		}()
	}
}
"""


def test_go_server_that_refuses_classical_clients(make_cert, tmp_path):
    if not shutil.which("go"):
        pytest.skip("Go is not installed")
    source = tmp_path / "main.go"
    source.write_text(GO_SERVER)
    program = tmp_path / "server"
    built = subprocess.run(
        ["go", "build", "-o", program, source], capture_output=True, text=True, check=False
    )
    if "undefined: tls.X25519MLKEM768" in built.stderr:
        pytest.skip("this Go version has no X25519MLKEM768")
    assert built.returncode == 0, built.stderr
    for minimum in ("1.2", "1.3"):
        process = subprocess.Popen([program, *make_cert("ec"), minimum], stdout=subprocess.PIPE, text=True)
        try:
            assert process.stdout
            result = probe("x:1", "127.0.0.1", int(process.stdout.readline()))
        finally:
            process.kill()
            process.wait()
        assert (result.state, result.group) == (TlsState.PROTECTED, "X25519MLKEM768"), result.detail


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
    assert result.state is TlsState.UNKNOWN
    assert time.monotonic() - started < 1


def test_server_that_never_stops_sending(fake_server):
    def answer(connection):
        connection.sendall(b"\x16\x03\x03\xff\xff")
        while True:
            connection.sendall(b"\x01" * 4096)

    assert probe("x:1", "127.0.0.1", fake_server(answer), timeout=0.5).state is TlsState.UNKNOWN


REFUSED, INTERNAL_ERROR = b"\x15\x03\x03\x00\x02\x02\x28", b"\x15\x03\x03\x00\x02\x02\x50"


def _hybrid_retry() -> bytes:
    """A HelloRetryRequest that names X25519MLKEM768."""
    random = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x01\x00" + bytes.fromhex("000c 002b00020304 0033000211ec")
    message = b"\x02" + len(body).to_bytes(3) + body
    return b"\x16\x03\x03" + len(message).to_bytes(2) + message


@pytest.fixture
def hybrid_server(fake_server):
    """Accepts hybrid clients and gives each classical one the next of `answers`; the last answer repeats.

    None means: close without a word. `hybrid_limit` is how many hybrid clients it serves before it breaks down.
    """

    def start(answers: list[bytes | None], hybrid_limit: int = 99) -> int:
        served = {"hybrid": 0, "classical": 0}

        def answer(connection: socket.socket) -> None:
            hello = connection.recv(4096)
            if b"\x11\xec" in hello:
                served["hybrid"] += 1
                connection.sendall(_hybrid_retry() if served["hybrid"] <= hybrid_limit else REFUSED)
                return
            data = answers[min(served["classical"], len(answers) - 1)]
            served["classical"] += 1
            if data:
                connection.sendall(data)

        return fake_server(answer)

    return start


def test_clear_refusals_are_protection(hybrid_server):
    assert probe("x:1", "127.0.0.1", hybrid_server([REFUSED]), timeout=0.5).state is TlsState.PROTECTED


def test_one_lost_answer_is_asked_again(hybrid_server):
    port = hybrid_server([None, REFUSED])
    assert probe("x:1", "127.0.0.1", port, timeout=0.5).state is TlsState.PROTECTED


@pytest.mark.parametrize(
    "answers",
    [
        pytest.param([None], id="closed"),
        pytest.param([INTERNAL_ERROR], id="internal error"),
        pytest.param([b"HTTP/1.1 503 Busy\r\n\r\n"], id="not TLS"),
        pytest.param([REFUSED, REFUSED, None], id="only one offer unclear"),
    ],
)
def test_unclear_answers_are_not_protection(hybrid_server, answers):
    result = probe("x:1", "127.0.0.1", hybrid_server(answers), timeout=0.5)
    assert result.state is TlsState.UNKNOWN
    assert "no clear refusal" in result.detail


def test_silence_is_not_protection(fake_server):
    def answer(connection):
        if b"\x11\xec" in connection.recv(4096):
            connection.sendall(_hybrid_retry())
        else:
            time.sleep(1)

    assert probe("x:1", "127.0.0.1", fake_server(answer), timeout=0.2).state is TlsState.UNKNOWN


def test_server_that_breaks_down_halfway_is_not_protected(hybrid_server):
    # The first answer and the certificate check are served, then it refuses everybody.
    result = probe("x:1", "127.0.0.1", hybrid_server([REFUSED], hybrid_limit=2), timeout=0.5)
    assert result.state is TlsState.UNKNOWN
    assert "only once" in result.detail


def test_server_that_goes_away_halfway_is_down():
    listener = socket.create_server(("127.0.0.1", 0))

    def once() -> None:
        connection, _ = listener.accept()
        listener.close()
        with connection:
            connection.recv(4096)
            connection.sendall(_hybrid_retry())

    port = listener.getsockname()[1]
    threading.Thread(target=once, daemon=True).start()
    result = probe("x:1", "127.0.0.1", port, timeout=0.5)
    assert result.state is TlsState.DOWN
    assert "during the check" in result.detail


def test_redis_is_unknown_not_down(fake_server):
    def answer(connection):
        if connection.recv(4096):
            connection.sendall(b"-ERR unknown command\r\n")

    result = probe("x:1", "127.0.0.1", fake_server(answer))
    assert result.state is TlsState.UNKNOWN
    assert "port is open" in result.detail


def test_port_that_closes_at_once_is_unknown(fake_server):
    assert probe("x:1", "127.0.0.1", fake_server(lambda connection: None)).state is TlsState.UNKNOWN


def test_https_port_that_explains_itself_in_http_is_not_plaintext(fake_server):
    def answer(connection):
        if connection.recv(4096).startswith(b"GET "):
            connection.sendall(
                b"HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port"
            )

    assert probe("x:1", "127.0.0.1", fake_server(answer)).state is TlsState.UNKNOWN


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"\x15\x03\x03\x00\x02\x02\x28", Kind.REFUSED),
        (b"\x15\x03\x03\x00\x02\x02\x46", Kind.REFUSED),
        (b"\x15\x03\x03\x00\x02\x02\x47", Kind.REFUSED),
        (b"\x15\x03\x03\x00\x02\x02\x50", Kind.ALERT),
        (b"hello", Kind.NOT_TLS),
        (b"", Kind.CLOSED),
        (b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x03", Kind.ALERT),  # ServerHello cut short
        (b"\x16\x03\x03\x00", Kind.CLOSED),
    ],
)
def test_reading_odd_answers(data, kind):
    parts = [data[i : i + 1] for i in range(len(data))]  # one byte at a time
    assert read_reply(lambda size: parts.pop(0) if parts else b"").kind is kind
