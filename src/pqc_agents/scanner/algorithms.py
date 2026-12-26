"""Turns an algorithm name found in code ("SHA256withRSA", "AES/ECB/PKCS5Padding", "RS256") into a risk."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Risk
from .tls_wire import POST_QUANTUM_GROUPS

HYBRID_GROUPS = {name.upper() for name in POST_QUANTUM_GROUPS.values()}
LEGACY_TLS = ("SSL", "SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1")


@dataclass(frozen=True)
class Algorithm:
    family: str  # used in the rule id: "java-<family>-<use>"
    name: str  # shown to people
    risk: Risk


def is_hybrid_group(name: str) -> bool:
    """Also true for the pure ML-KEM groups, which are post-quantum without a classical half."""
    return name.strip().upper() in HYBRID_GROUPS


def classify(use: str, raw: str) -> Algorithm | None:
    """`use` says which API took the name. Returns None when the name is not known."""
    value = raw.strip()
    upper = value.upper()
    handler = _HANDLERS.get(use)
    return handler(value, upper) if handler else None


def _post_quantum(value: str, upper: str) -> Algorithm | None:
    if upper.startswith(("ML-KEM", "MLKEM")):
        return Algorithm("mlkem", value, Risk.OK)
    if upper.startswith(("ML-DSA", "MLDSA")):
        return Algorithm("mldsa", value, Risk.OK)
    if upper.startswith(("SLH-DSA", "SLHDSA", "HSS/LMS", "LMS", "XMSS")):
        return Algorithm("hashsig", value, Risk.OK)
    return None


def _key(value: str, upper: str) -> Algorithm | None:
    """Key pairs and key factories. RSA and EC keys can sign or exchange keys; java_crypto.py settles which."""
    if found := _post_quantum(value, upper):
        return found
    if upper.startswith("RSA"):
        return Algorithm("rsa", value, Risk.FORGEABLE)
    if upper in ("EC", "ECDSA"):
        return Algorithm("ec", value, Risk.FORGEABLE)
    if upper in ("ECDH", "ECDHC", "ECMQV"):
        return Algorithm("ec", value, Risk.HARVEST_NOW)
    if upper == "DSA":
        return Algorithm("dsa", value, Risk.FORGEABLE)
    if upper in ("DH", "DIFFIEHELLMAN"):
        return Algorithm("dh", value, Risk.HARVEST_NOW)
    if upper in ("XDH", "X25519", "X448"):
        return Algorithm("xdh", value, Risk.HARVEST_NOW)
    if upper in ("EDDSA", "ED25519", "ED448"):
        return Algorithm("eddsa", value, Risk.FORGEABLE)
    return None


def _signature(value: str, upper: str) -> Algorithm | None:
    if found := _post_quantum(value, upper):
        return found
    # A weak hash makes the signature forgeable today, so it outranks the quantum problem.
    if upper.startswith(("MD2WITH", "MD5WITH")):
        return Algorithm("md5", value, Risk.WEAK_CLASSICAL)
    if upper.startswith(("SHA1WITH", "SHA-1WITH")):
        return Algorithm("sha1", value, Risk.WEAK_CLASSICAL)
    if upper in ("EDDSA", "ED25519", "ED448"):
        return Algorithm("eddsa", value, Risk.FORGEABLE)
    if "ECDSA" in upper:
        return Algorithm("ec", value, Risk.FORGEABLE)
    if "RSA" in upper:
        return Algorithm("rsa", value, Risk.FORGEABLE)
    if upper.endswith("DSA"):
        return Algorithm("dsa", value, Risk.FORGEABLE)
    return None


def _cipher(value: str, upper: str) -> Algorithm | None:
    base, _, rest = upper.partition("/")
    mode = rest.partition("/")[0]
    if (
        base == "RSA"
    ):  # "RSA/ECB/..." is only Java's spelling; RSA has no block mode, so it isn't an ECB problem
        return Algorithm("rsa", value, Risk.HARVEST_NOW)
    if base.startswith("ECIES"):
        return Algorithm("ec", value, Risk.HARVEST_NOW)
    if base in ("DESEDE", "TRIPLEDES", "3DES", "DESEDEWRAP"):
        return Algorithm("3des", value, Risk.WEAK_CLASSICAL)
    if base == "DES" or ("PBE" in base and "DES" in base):
        return Algorithm("des", value, Risk.WEAK_CLASSICAL)
    if base in ("RC4", "ARCFOUR", "RC2", "BLOWFISH"):
        return Algorithm("rc4" if base in ("RC4", "ARCFOUR") else base.lower(), value, Risk.WEAK_CLASSICAL)
    if base.startswith("AES"):
        # Java reads a bare "AES" as AES/ECB/PKCS5Padding.
        if mode == "ECB" or (base == "AES" and not rest):
            return Algorithm("ecb", value if rest else "AES (Java default: ECB)", Risk.WEAK_CLASSICAL)
        return Algorithm("aes", value, Risk.OK)
    if base.startswith("CHACHA20"):
        return Algorithm("chacha20", value, Risk.OK)
    return None


def _secret_key(value: str, upper: str) -> Algorithm | None:
    if upper.startswith("HMAC"):
        return _mac(value, upper)
    if upper == "AES":  # a key alone says nothing about the mode
        return Algorithm("aes", value, Risk.OK)
    return _cipher(value, upper)


def _digest(value: str, upper: str) -> Algorithm | None:
    if upper in ("MD2", "MD4", "MD5"):
        return Algorithm("md5", value, Risk.WEAK_CLASSICAL)
    if upper in ("SHA", "SHA1", "SHA-1"):
        return Algorithm("sha1", value, Risk.WEAK_CLASSICAL)
    if re.fullmatch(r"SHA-?(224|256|384|512)(/(224|256))?", upper):
        return Algorithm("sha2", value, Risk.OK)
    if upper.startswith(("SHA3-", "SHAKE")):
        return Algorithm("sha3", value, Risk.OK)
    return None


def _mac(value: str, upper: str) -> Algorithm | None:
    if upper in ("HMACMD5", "HMACSHA1"):
        return Algorithm(upper.removeprefix("HMAC").lower(), value, Risk.WEAK_CLASSICAL)
    if upper.startswith("HMAC"):
        return Algorithm("hmac", value, Risk.OK)
    return None


def _kem(value: str, upper: str) -> Algorithm | None:
    if found := _post_quantum(value, upper):
        return found
    if upper.startswith("DHKEM"):
        return Algorithm("dhkem", value, Risk.HARVEST_NOW)
    return None


def _tls(value: str, upper: str) -> Algorithm | None:
    if upper in LEGACY_TLS:
        # In Java "SSL" is only an old alias for the default context, but nobody should ask for it by that name.
        return Algorithm("legacy", value, Risk.WEAK_CLASSICAL)
    if upper == "TLSV1.2":  # hybrid groups exist only in TLS 1.3
        return Algorithm("tls12", value, Risk.HARVEST_NOW)
    if upper in ("TLS", "TLSV1.3", "DEFAULT"):
        return Algorithm("tls", value, Risk.OK)
    return None


def _jwt(value: str, upper: str) -> Algorithm | None:
    name = upper.replace("-", "_")
    if match := re.fullmatch(r"(RS|PS|RSA|ES|ECDSA|HS|HMAC)(256|384|512)K?", name):
        kind = match[1]
        if kind in ("HS", "HMAC"):
            return Algorithm("hmac", value, Risk.OK)
        return Algorithm("ec" if kind in ("ES", "ECDSA") else "rsa", value, Risk.FORGEABLE)
    if name in ("EDDSA", "ED25519", "ED448"):
        return Algorithm("eddsa", value, Risk.FORGEABLE)
    if name.startswith("RSA_OAEP") or name in ("RSA1_5", "RSA_1_5"):
        return Algorithm("rsa", value, Risk.HARVEST_NOW)
    if name.startswith("ECDH_ES"):
        return Algorithm("ec", value, Risk.HARVEST_NOW)
    if name.startswith("ML_DSA"):
        return Algorithm("mldsa", value, Risk.OK)
    return None


_HANDLERS = {
    "keygen": _key,
    "keyfactory": _key,
    "signature": _signature,
    "keyagreement": _key,
    "cipher": _cipher,
    "secretkey": _secret_key,
    "digest": _digest,
    "mac": _mac,
    "kem": _kem,
    "tls": _tls,
    "jwt": _jwt,
}
