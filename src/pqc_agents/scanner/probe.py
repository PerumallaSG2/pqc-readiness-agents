"""Asks a running server which key exchange it picks. Standard library only.

It opens a few short connections and never sends application data over TLS. For plaintext checks it sends one tiny
request that changes nothing (HTTP GET /, PostgreSQL SSLRequest, Kafka ApiVersions).
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import struct
import time
import warnings
from collections.abc import Callable

from ..models import ProbeResult, TlsState
from . import der
from .tls_wire import CLASSICAL_GROUPS, HYBRID_GROUPS, TLS12, TLS13, Kind, Reply, client_hello, read_reply

_ALL_GROUPS = (*HYBRID_GROUPS, *CLASSICAL_GROUPS)
_HTTP_GET = b"GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
_POSTGRES_SSL_REQUEST = struct.pack(">II", 8, 80877103)
_KAFKA_API_VERSIONS = struct.pack(">IHHIh", 10, 18, 0, 0x50514321, -1)
# The whole probe may take this many times the timeout of one step.
_TOTAL_FACTOR = 4


def probe(endpoint_id: str, host: str, port: int, timeout: float = 3.0) -> ProbeResult:
    """Never raises. A server that can't be judged is reported as DOWN, with the reason in `detail`."""

    def result(state: TlsState, detail: str = "", **values: str | None) -> ProbeResult:
        return ProbeResult(
            endpoint_id=endpoint_id, host=host, port=port, state=state, detail=detail, **values
        )

    try:
        return _Prober(host, port, timeout).run(result)
    except Exception as error:  # noqa: BLE001 - a monitor must survive any answer a server can give
        return result(TlsState.DOWN, f"probe failed: {type(error).__name__}: {error}")


class _Prober:
    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.deadline = time.monotonic() + timeout * _TOTAL_FACTOR
        self.postgres = False  # PostgreSQL wants a short request before TLS starts

    def run(self, result: Callable[..., ProbeResult]) -> ProbeResult:
        first = self._offer(_ALL_GROUPS)
        if first.kind is Kind.UNREACHABLE:
            return result(TlsState.DOWN, first.detail)
        if first.kind in (Kind.NOT_TLS, Kind.CLOSED, Kind.SILENT):
            plain = self._plaintext_protocol(first)
            if plain:
                return result(TlsState.PLAINTEXT, plain)
            if not self.postgres:
                return result(
                    TlsState.DOWN, f"port is open, but nothing recognisable answered ({first.detail})"
                )
            first = self._offer(_ALL_GROUPS)

        classical13 = self._offer(tuple(CLASSICAL_GROUPS))
        classical12 = self._offer(tuple(CLASSICAL_GROUPS), TLS12)
        classical = next((r for r in (classical13, classical12) if r.kind is Kind.ACCEPTED), None)

        if first.kind is not Kind.ACCEPTED:
            if classical is None:
                return result(TlsState.DOWN, f"it speaks TLS but refused every offer ({first.detail})")
            return result(
                TlsState.CLASSICAL,
                f"no TLS 1.3 key exchange with a hybrid group on offer ({first.detail})",
                tls_version=classical.version,
                group=classical.group,
                classical_group=classical.group,
                certificate_algorithm=self._certificate()[0],
            )

        # "Refused" must be seen, not assumed: a server that stopped answering has refused nothing.
        lost = next(
            (r for r in (classical13, classical12) if r.kind in (Kind.UNREACHABLE, Kind.SILENT)), None
        )
        hybrid = first.group in HYBRID_GROUPS.values()
        if hybrid and classical is None and lost:
            return result(TlsState.DOWN, f"it stopped answering during the check ({lost.detail})")

        certificate, problem = self._certificate()
        if not hybrid:
            state, detail = (
                TlsState.CLASSICAL,
                "the server picked a classical group although a hybrid one was offered",
            )
            if self._offer(tuple(HYBRID_GROUPS)).kind is Kind.ACCEPTED:
                detail += "; it supports a hybrid group but doesn't prefer it"
        elif classical:
            state, detail = (
                TlsState.FALLBACK,
                f"classical-only clients are still accepted with {classical.version}",
            )
        else:
            state, detail = TlsState.PROTECTED, f"classical-only clients are refused ({classical13.detail})"
        return result(
            state,
            f"{detail}; {problem}" if problem else detail,
            tls_version=first.version,
            group=first.group,
            classical_group=classical.group if classical else None,
            certificate_algorithm=certificate,
        )

    # ---- Connections ----

    def _left(self) -> float:
        left = min(self.timeout, self.deadline - time.monotonic())
        if left <= 0:
            raise TimeoutError("time for the whole probe is up")
        return left

    def _connect(self) -> socket.socket:
        connection = socket.create_connection((self.host, self.port), timeout=self._left())
        if self.postgres:
            try:
                connection.sendall(_POSTGRES_SSL_REQUEST)
                if connection.recv(1) != b"S":
                    raise ConnectionError("PostgreSQL refused TLS")
            except OSError:
                connection.close()
                raise
        return connection

    def _exchange(self, message: bytes) -> Reply:
        try:
            connection = self._connect()
        except OSError as error:
            return Reply(Kind.UNREACHABLE, detail=str(error) or type(error).__name__)
        with connection:
            until = time.monotonic() + self._left()

            def receive(size: int) -> bytes:
                # One deadline for the whole answer, so a server that drips bytes can't hold the probe.
                left = until - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                connection.settimeout(left)
                return connection.recv(size)

            try:
                connection.sendall(message)
            except OSError as error:
                return Reply(Kind.CLOSED, detail=type(error).__name__)
            return read_reply(receive)

    def _offer(self, groups: tuple[int, ...], version: int = TLS13) -> Reply:
        return self._exchange(client_hello(groups, version, self._server_name()))

    def _server_name(self) -> str | None:
        """TLS sends names only, never IP addresses."""
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return self.host
        return None

    # ---- Servers that didn't answer TLS ----

    def _plaintext_protocol(self, first: Reply) -> str | None:
        """Says which plain protocol answers, or None. Sets self.postgres when PostgreSQL offers TLS."""
        if first.data.startswith(b"HTTP/"):
            return "the server answered the TLS hello with plain HTTP"
        if self._exchange(_HTTP_GET).data.startswith(b"HTTP/"):
            return "the server answers plain HTTP"
        answer = self._raw(_POSTGRES_SSL_REQUEST, 1)
        if answer == b"N":
            return "PostgreSQL without TLS"
        if answer == b"S":
            self.postgres = True
            return None
        # A Kafka answer starts with its size and then repeats the number from the request.
        answer = self._raw(_KAFKA_API_VERSIONS, 8)
        if answer[4:8] == _KAFKA_API_VERSIONS[8:12]:
            return "Kafka without TLS"
        return "the server answered the TLS hello with something that isn't TLS" if first.data else None

    def _raw(self, message: bytes, size: int) -> bytes:
        answer = b""
        try:
            with self._connect() as connection:
                until = time.monotonic() + self._left()
                connection.sendall(message)
                while len(answer) < size and (left := until - time.monotonic()) > 0:
                    connection.settimeout(left)
                    chunk = connection.recv(size - len(answer))
                    if not chunk:
                        break
                    answer += chunk
        except OSError:
            pass
        return answer

    # ---- Certificate ----

    def _certificate(self) -> tuple[str | None, str]:
        """Algorithm of the server certificate, or None and the reason.

        The certificate is not verified on purpose: this only inspects it, and no data is sent.
        """
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1  # old servers have certificates too
        context.set_ciphers("ALL:@SECLEVEL=0")
        try:
            with (
                self._connect() as connection,
                context.wrap_socket(connection, server_hostname=self._server_name()) as secure,
            ):
                data = secure.getpeercert(binary_form=True)
            return (der.certificate_key(data), "") if data else (None, "the server sent no certificate")
        except (OSError, ValueError, IndexError) as error:
            if ssl.OPENSSL_VERSION_INFO < (3, 5):
                library = re.sub(r"\s+\d.*? \d{4}.*", "", ssl.OPENSSL_VERSION.split("  ")[0])
                return (
                    None,
                    f"certificate not read: this Python uses {library}, which has no hybrid key exchange",
                )
            return None, f"certificate not read ({type(error).__name__})"
