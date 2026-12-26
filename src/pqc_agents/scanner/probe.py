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
from .tls_wire import (
    CLASSICAL_GROUPS,
    CURVES,
    POST_QUANTUM_GROUPS,
    TLS10,
    TLS11,
    TLS12,
    TLS13,
    Kind,
    Reply,
    client_hello,
    read_reply,
)

_ALL_GROUPS = (*POST_QUANTUM_GROUPS, *CLASSICAL_GROUPS)
# What clients without post-quantum support can send. Every one of these must be refused before a server counts as
# protected. TLS 1.2 is asked twice: a server with its own DH numbers may refuse a client that lists the standard
# ones (RFC 7919, section 4) and still accept one that doesn't.
_CLASSICAL_OFFERS = (
    (tuple(CLASSICAL_GROUPS), TLS13),
    (tuple(CLASSICAL_GROUPS), TLS12),
    (tuple(CURVES), TLS12),
    (tuple(CURVES), TLS11),
    (tuple(CURVES), TLS10),
)
_HTTP_GET = b"GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
_POSTGRES_SSL_REQUEST = struct.pack(">II", 8, 80877103)
_KAFKA_API_VERSIONS = struct.pack(">IHHIh", 10, 18, 0, 0x50514321, -1)
# The whole probe may take this many times the timeout of one step.
_TOTAL_FACTOR = 4


def probe(endpoint_id: str, host: str, port: int, timeout: float = 3.0) -> ProbeResult:
    """Never raises. DOWN means nothing accepts connections; UNKNOWN means the answers prove nothing."""

    def result(state: TlsState, detail: str = "", **values: str | None) -> ProbeResult:
        return ProbeResult(
            endpoint_id=endpoint_id, host=host, port=port, state=state, detail=detail, **values
        )

    try:
        return _Prober(host, port, timeout).run(result)
    except Exception as error:  # noqa: BLE001 - a monitor must survive any answer a server can give
        return result(TlsState.UNKNOWN, f"probe failed: {type(error).__name__}: {error}")


class _Prober:
    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.deadline = time.monotonic() + timeout * _TOTAL_FACTOR
        self.postgres = False  # PostgreSQL wants a short request before TLS starts

    def run(self, result: Callable[..., ProbeResult]) -> ProbeResult:
        first = self._offer(_ALL_GROUPS)
        if first.kind in (Kind.NOT_TLS, Kind.CLOSED, Kind.SILENT):
            if plain := self._plaintext_protocol(first):
                return result(TlsState.PLAINTEXT, plain)
            if self.postgres:
                first = self._offer(_ALL_GROUPS)
            elif first.kind is Kind.NOT_TLS:
                return result(
                    TlsState.UNKNOWN, "the port is open, but the answer is not TLS or a known protocol"
                )
        if first.kind is Kind.UNREACHABLE:
            return result(TlsState.DOWN, first.detail)
        if first.kind in (Kind.NOT_TLS, Kind.CLOSED, Kind.SILENT):
            return result(
                TlsState.UNKNOWN, f"the port is open, but nothing recognisable answered ({first.detail})"
            )

        accepted, unclear = self._classical_offers()
        if first.kind is Kind.ACCEPTED and first.group in POST_QUANTUM_GROUPS.values():
            return self._judge_post_quantum(result, first, accepted, unclear)
        return self._judge_classical(result, first, accepted)

    def _classical_offers(self) -> tuple[Reply | None, Reply | None]:
        """The first classical offer that was accepted, and the first one without a clear answer."""
        unclear = None
        for groups, version in _CLASSICAL_OFFERS:
            reply = self._offer(groups, version, key_shares=True)
            if reply.kind is Kind.ACCEPTED:
                return reply, None
            if reply.kind is not Kind.REFUSED:
                unclear = unclear or reply
        return None, unclear

    def _judge_post_quantum(
        self, result: Callable[..., ProbeResult], first: Reply, accepted: Reply | None, unclear: Reply | None
    ) -> ProbeResult:
        """The server picked a post-quantum group. The question left is what it does with classical clients."""
        certificate, problem = self._certificate()
        note = f"; {problem}" if problem else ""
        seen = {"tls_version": first.version, "group": first.group, "certificate_algorithm": certificate}
        if accepted:
            detail = f"classical-only clients are still accepted with {accepted.version}"
            return result(TlsState.FALLBACK, detail + note, classical_group=accepted.group, **seen)

        # Asked last: a server that broke down halfway refuses everybody, and that is not protection.
        again = self._offer(_ALL_GROUPS)
        if again.kind is Kind.UNREACHABLE:
            return result(
                TlsState.DOWN, f"it stopped accepting connections during the check ({again.detail})"
            )
        if again.kind is not Kind.ACCEPTED or again.group not in POST_QUANTUM_GROUPS.values():
            return result(
                TlsState.UNKNOWN, f"the post-quantum handshake worked only once ({again.detail})", **seen
            )
        if unclear:
            detail = f"a classical-only client got no clear refusal ({unclear.detail})"
            return result(TlsState.UNKNOWN, detail + note, **seen)
        return result(TlsState.PROTECTED, "every classical-only offer was refused" + note, **seen)

    def _judge_classical(
        self, result: Callable[..., ProbeResult], first: Reply, accepted: Reply | None
    ) -> ProbeResult:
        """The server picked a classical group, or accepted nothing in the first offer."""
        if first.kind is Kind.ACCEPTED:
            chosen = first
            detail = "the server picked a classical group although a post-quantum one was offered"
            if self._offer(tuple(POST_QUANTUM_GROUPS)).kind is Kind.ACCEPTED:
                detail += "; it supports a post-quantum group but doesn't prefer it"
        elif accepted:
            chosen = accepted
            detail = f"no TLS 1.3 key exchange with a post-quantum group on offer ({first.detail})"
        else:
            return result(TlsState.UNKNOWN, f"it speaks TLS but accepted no offer ({first.detail})")
        certificate, problem = self._certificate()
        return result(
            TlsState.CLASSICAL,
            f"{detail}; {problem}" if problem else detail,
            tls_version=chosen.version,
            group=chosen.group,
            classical_group=(accepted or chosen).group,
            certificate_algorithm=certificate,
        )

    # ---- Connections ----

    def _left(self) -> float:
        left = min(self.timeout, self.deadline - time.monotonic())
        if left <= 0:
            raise TimeoutError("time for the whole probe is up")
        return left

    def _connect(self) -> socket.socket:
        return socket.create_connection((self.host, self.port), timeout=self._left())

    def _start_postgres_tls(self, connection: socket.socket) -> None:
        if self.postgres:
            connection.sendall(_POSTGRES_SSL_REQUEST)
            if connection.recv(1) != b"S":
                raise ConnectionError("PostgreSQL did not offer TLS")

    def _exchange(self, message: bytes) -> Reply:
        if time.monotonic() >= self.deadline:
            return Reply(Kind.SILENT, detail="time for the whole probe is up")
        try:
            connection = self._connect()
        except OSError as error:
            return Reply(Kind.UNREACHABLE, detail=str(error) or type(error).__name__)
        with connection:
            until = min(time.monotonic() + self.timeout, self.deadline)

            def receive(size: int) -> bytes:
                # One deadline for the whole answer, so a server that drips bytes can't hold the probe.
                left = until - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                connection.settimeout(left)
                return connection.recv(size)

            try:
                self._start_postgres_tls(connection)
                connection.sendall(message)
            except TimeoutError:
                return Reply(Kind.SILENT, detail="no answer in time")
            except OSError as error:
                return Reply(Kind.CLOSED, detail=str(error) or type(error).__name__)
            return read_reply(receive)

    def _offer(self, groups: tuple[int, ...], version: int = TLS13, key_shares: bool = False) -> Reply:
        """Asks once more when the answer is neither yes nor a clear no, so one lost packet decides nothing."""
        reply = Reply(Kind.SILENT)
        for _ in range(2):
            reply = self._exchange(client_hello(groups, version, self._server_name(), key_shares))
            if reply.kind in (Kind.ACCEPTED, Kind.REFUSED, Kind.NOT_TLS):
                break
        return reply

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
        answer = self._exchange(_HTTP_GET).data
        # A web server's TLS port can answer plain HTTP too, with a page that says to use HTTPS.
        if answer.startswith(b"HTTP/") and b"https" not in answer.lower():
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
        return None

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

    def _wrap(self, context: ssl.SSLContext, connection: socket.socket) -> ssl.SSLSocket:
        self._start_postgres_tls(connection)
        return context.wrap_socket(connection, server_hostname=self._server_name())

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
                self._wrap(context, connection) as secure,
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
