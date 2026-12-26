"""A minimal reader for DER, just enough to tell which algorithm a certificate or key uses."""

from __future__ import annotations

from dataclasses import dataclass

_CURVES = {
    "1.2.840.10045.3.1.7": "P256",
    "1.3.132.0.34": "P384",
    "1.3.132.0.35": "P521",
    "1.3.132.0.10": "secp256k1",
}
_FIXED = {
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
_RSA = ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.7", "1.2.840.113549.1.1.10")
_DSA = "1.2.840.10040.4.1"
_DH = ("1.2.840.113549.1.3.1", "1.2.840.10046.2.1")
_EC = "1.2.840.10045.2.1"


@dataclass(frozen=True)
class Node:
    tag: int
    content: bytes

    def children(self) -> list[Node]:
        nodes, rest = [], self.content
        while rest:
            node, rest = _read(rest)
            nodes.append(node)
        return nodes


def _read(data: bytes) -> tuple[Node, bytes]:
    if len(data) < 2:
        raise ValueError("DER data ends too early")
    size, start = data[1], 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4:
            raise ValueError("DER length not supported")
        size, start = int.from_bytes(data[2 : 2 + count]), 2 + count
    if len(data) < start + size:
        raise ValueError("DER data ends too early")
    return Node(data[0], data[start : start + size]), data[start + size :]


def certificate_key(der: bytes) -> str:
    """Algorithm of a certificate's public key, such as "RSA-2048"."""
    body = _read(der)[0].children()[0].children()
    fields = body[1:] if body[0].tag == 0xA0 else body  # an optional version comes first
    # serial, signature, issuer, validity, subject, public key
    return public_key(fields[5])


def public_key(node: Node) -> str:
    algorithm, key = node.children()[:2]
    name = _algorithm(algorithm)
    if name == "RSA":
        modulus = _read(key.content[1:])[0].children()[0]  # the first byte counts unused bits
        return f"RSA-{_bits(modulus)}"
    return name


def private_key(der: bytes, label: str) -> str:
    """Algorithm of a private key. The key itself is never returned."""
    parts = _read(der)[0].children()
    if label == "RSA PRIVATE KEY":
        return f"RSA-{_bits(parts[1])}"
    if label == "EC PRIVATE KEY":
        curve = next((part for part in parts if part.tag == 0xA0), None)
        return f"ECDSA-{_CURVES.get(_oid(curve.children()[0]), 'other curve')}" if curve else "ECDSA"
    name = _algorithm(parts[1])
    if name == "RSA":
        return f"RSA-{_bits(_read(parts[2].content)[0].children()[1])}"
    return name


def _algorithm(node: Node) -> str:
    parts = node.children()
    oid = _oid(parts[0])
    if oid in _RSA:
        return "RSA"
    if oid == _EC:
        curve = _oid(parts[1]) if len(parts) > 1 and parts[1].tag == 0x06 else ""
        return f"ECDSA-{_CURVES.get(curve, 'other curve')}"
    if oid == _DSA:
        return "DSA"
    if oid in _DH:
        return "DH"
    if oid.startswith("2.16.840.1.101.3.4.3.") and 20 <= int(oid.rsplit(".", 1)[1]) <= 31:
        return "SLH-DSA"
    return _FIXED.get(oid, f"unknown ({oid})")


def _bits(integer: Node) -> int:
    return int.from_bytes(integer.content).bit_length()


def _oid(node: Node) -> str:
    numbers, value = [], 0
    for byte in node.content:
        value = value << 7 | byte & 0x7F
        if not byte & 0x80:
            numbers.append(value)
            value = 0
    first = min(numbers[0] // 40, 2)
    return ".".join(map(str, [first, numbers[0] - 40 * first, *numbers[1:]]))
