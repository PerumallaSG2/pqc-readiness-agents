"""Builds TLS ClientHello messages by hand and reads the first answer. It never finishes a handshake.

By hand, because most TLS libraries installed today can't offer a hybrid group, and because the question is only
"which key exchange would you pick?". The TLS 1.3 hello offers groups but sends no key share, so the server has to
name the group it wants in a HelloRetryRequest (RFC 8446, section 4.1.4).
"""

from __future__ import annotations

import os
import struct
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum

TLS12, TLS13 = 0x0303, 0x0304
VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", TLS12: "TLSv1.2", TLS13: "TLSv1.3"}

HYBRID_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
CLASSICAL_GROUPS = {
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
}
GROUPS = HYBRID_GROUPS | CLASSICAL_GROUPS

_TLS13_SUITES = (0x1301, 0x1302, 0x1303)
_ECDHE_SUITES = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014)
_DHE_SUITES = (0x009E, 0x009F, 0xCCAA, 0x0033, 0x0039)
_RSA_SUITES = (0x009C, 0x009D, 0x002F, 0x0035, 0x000A)  # no key exchange group: RSA carries the secret itself
_SIGNATURES = (
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B,
    0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
    0x0904, 0x0905, 0x0906,  # ML-DSA-44, -65, -87
)  # fmt: skip

# A ServerHello with this fixed "random" value is a HelloRetryRequest (RFC 8446, section 4.1.3).
_RETRY_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

_ALERTS = {
    0: "close_notify", 10: "unexpected_message", 40: "handshake_failure", 42: "bad_certificate",
    47: "illegal_parameter", 50: "decode_error", 70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 109: "missing_extension", 112: "unrecognized_name", 116: "certificate_required",
    120: "no_application_protocol",
}  # fmt: skip

_CHANGE_CIPHER, _ALERT, _HANDSHAKE, _APPLICATION = 20, 21, 22, 23
_SERVER_HELLO, _KEY_EXCHANGE, _HELLO_DONE = 2, 12, 14
_MAX_REPLY = 64 * 1024


class Kind(StrEnum):
    ACCEPTED = "accepted"  # the server picked something from the offer
    ALERT = "alert"  # the server speaks TLS and said no
    NOT_TLS = "not_tls"  # it answered with something else
    CLOSED = "closed"  # it closed the connection without a word
    SILENT = "silent"  # no answer in time
    UNREACHABLE = "unreachable"  # no connection at all


@dataclass(frozen=True)
class Reply:
    kind: Kind
    version: str | None = None
    group: str | None = None
    detail: str = ""
    data: bytes = b""  # start of a non-TLS answer


# ---- Writing ----


def client_hello(groups: Sequence[int], version: int = TLS13, server_name: str | None = None) -> bytes:
    if version == TLS13:
        suites: tuple[int, ...] = _TLS13_SUITES
    else:
        suites = _ECDHE_SUITES + _DHE_SUITES + _RSA_SUITES
    extensions = b""
    if server_name:
        name = server_name.encode("idna")
        extensions += _extension(0, _sized16(b"\x00" + _sized16(name)))
    extensions += _extension(10, _sized16(_numbers(groups)))
    extensions += _extension(11, b"\x01\x00")  # uncompressed points
    extensions += _extension(13, _sized16(_numbers(_SIGNATURES)))
    if version == TLS13:
        extensions += _extension(43, b"\x02" + struct.pack(">H", TLS13))
        extensions += _extension(51, _sized16(b""))  # an empty key share list asks the server to choose

    body = struct.pack(">H", TLS12) + os.urandom(32)
    body += b"\x20" + os.urandom(32)  # session id, for middleboxes that expect one
    body += _sized16(_numbers(suites)) + b"\x01\x00" + _sized16(extensions)
    message = b"\x01" + len(body).to_bytes(3) + body
    return struct.pack(">BHH", _HANDSHAKE, 0x0301, len(message)) + message


def _numbers(values: Sequence[int]) -> bytes:
    return b"".join(struct.pack(">H", value) for value in values)


def _sized16(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _extension(kind: int, data: bytes) -> bytes:
    return struct.pack(">H", kind) + _sized16(data)


# ---- Reading ----


def read_reply(receive: Callable[[int], bytes]) -> Reply:
    """`receive(n)` returns up to n bytes, b"" at the end, and raises TimeoutError when the time is up."""
    buffer, handshake, hello = b"", b"", None
    try:
        while len(buffer) < _MAX_REPLY:
            chunk = receive(4096)
            if not chunk:
                break
            buffer += chunk
            if not _looks_like_tls(buffer):
                return Reply(Kind.NOT_TLS, data=buffer[:64])
            handshake, alert = _records(buffer)
            hello = _server_hello(handshake)
            if hello and hello.group is None and hello.version != "TLSv1.3":
                # In TLS 1.2 the group is in a later message.
                hello, complete = _with_tls12_group(hello, handshake)
                if not complete and alert is None:
                    continue
            if hello:
                return hello
            if alert is not None:
                return Reply(Kind.ALERT, detail=_ALERTS.get(alert, f"alert {alert}"))
    except TimeoutError:
        return hello or Reply(Kind.SILENT, detail="no answer in time")
    except OSError as error:
        return hello or Reply(Kind.CLOSED, detail=type(error).__name__)
    return hello or Reply(Kind.CLOSED, detail="connection closed without an answer")


def _looks_like_tls(data: bytes) -> bool:
    return data[0] in (_CHANGE_CIPHER, _ALERT, _HANDSHAKE, _APPLICATION) and (len(data) < 2 or data[1] == 3)


def _records(buffer: bytes) -> tuple[bytes, int | None]:
    """Joins the handshake records that are complete, and returns the first alert if there is one."""
    handshake, position = b"", 0
    while len(buffer) >= position + 5:
        kind, _, size = struct.unpack_from(">BHH", buffer, position)
        content = buffer[position + 5 : position + 5 + size]
        if len(content) < size:
            break
        if kind == _ALERT and size == 2:
            return handshake, content[1]
        if kind == _HANDSHAKE:
            handshake += content
        position += 5 + size
    return handshake, None


def _messages(handshake: bytes) -> list[tuple[int, bytes]]:
    messages, position = [], 0
    while len(handshake) >= position + 4:
        size = int.from_bytes(handshake[position + 1 : position + 4])
        body = handshake[position + 4 : position + 4 + size]
        if len(body) < size:
            break
        messages.append((handshake[position], body))
        position += 4 + size
    return messages


def _server_hello(handshake: bytes) -> Reply | None:
    messages = _messages(handshake)
    if not messages or messages[0][0] != _SERVER_HELLO:
        return None
    body = messages[0][1]
    try:
        version = struct.unpack_from(">H", body)[0]
        is_retry = body[2:34] == _RETRY_RANDOM
        position = 35 + body[34]  # after the session id
        position += 3  # cipher suite, compression
        group = None
        end = min(len(body), position + 2 + int.from_bytes(body[position : position + 2]))
        position += 2
        while position + 4 <= end:
            kind, size = struct.unpack_from(">HH", body, position)
            data = body[position + 4 : position + 4 + size]
            if kind == 43 and len(data) == 2:
                version = struct.unpack(">H", data)[0]
            elif kind == 51 and len(data) >= 2:
                group = struct.unpack_from(">H", data)[0]
            position += 4 + size
    except (IndexError, struct.error):
        return Reply(Kind.ALERT, detail="ServerHello could not be read")
    return Reply(
        Kind.ACCEPTED,
        version=VERSIONS.get(version, hex(version)),
        group=_group_name(group) if group is not None else None,
        detail="HelloRetryRequest" if is_retry else "ServerHello",
    )


def _with_tls12_group(hello: Reply, handshake: bytes) -> tuple[Reply, bool]:
    """Adds the group of a TLS 1.2 handshake. The flag says whether enough of the answer has arrived."""
    for kind, body in _messages(handshake):
        if kind == _KEY_EXCHANGE:
            # Curve type 3 means "named curve"; anything else here is finite-field DH with its own numbers.
            named = len(body) >= 3 and body[0] == 3
            group = _group_name(int.from_bytes(body[1:3])) if named else "DHE"
            return Reply(hello.kind, hello.version, group, hello.detail), True
        if kind == _HELLO_DONE:  # no key exchange message: the client would send the secret under the RSA key
            return Reply(hello.kind, hello.version, "RSA key transport", hello.detail), True
    return hello, False


def _group_name(code: int) -> str:
    return GROUPS.get(code, f"group 0x{code:04X}")
