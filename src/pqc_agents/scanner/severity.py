"""One small table decides every severity, so two findings of the same kind are never rated differently."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from ..models import Exposure, Risk, Severity

# Rows are ordered by how soon the problem hurts:
# - PLAINTEXT is worst: anyone on the network path can read it today.
# - HARVEST_NOW is next: traffic recorded today can be decrypted later, so waiting makes it worse.
# - WEAK_CLASSICAL is broken or outdated already, but needs an active attack on that one use.
# - FORGEABLE only matters once a large quantum computer exists. Old signatures can't be forged backwards in time.
_TABLE: dict[Risk, dict[Exposure, Severity]] = {
    Risk.PLAINTEXT: {
        Exposure.PUBLIC: Severity.CRITICAL,
        Exposure.INTERNAL: Severity.HIGH,
        Exposure.UNKNOWN: Severity.HIGH,
        Exposure.LOCAL: Severity.LOW,
    },
    Risk.HARVEST_NOW: {
        Exposure.PUBLIC: Severity.HIGH,
        Exposure.INTERNAL: Severity.MEDIUM,
        Exposure.UNKNOWN: Severity.MEDIUM,
        Exposure.LOCAL: Severity.LOW,
    },
    Risk.WEAK_CLASSICAL: {
        Exposure.PUBLIC: Severity.HIGH,
        Exposure.INTERNAL: Severity.MEDIUM,
        Exposure.UNKNOWN: Severity.MEDIUM,
        Exposure.LOCAL: Severity.LOW,
    },
    Risk.FORGEABLE: {
        Exposure.PUBLIC: Severity.MEDIUM,
        Exposure.INTERNAL: Severity.LOW,
        Exposure.UNKNOWN: Severity.MEDIUM,
        Exposure.LOCAL: Severity.LOW,
    },
}


def severity(risk: Risk, exposure: Exposure) -> Severity:
    if risk is Risk.OK:
        return Severity.INFO
    return _TABLE[risk][exposure]


def is_loopback(host: str) -> bool:
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def url_host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:  # for example a "[" without its "]"
        return ""


def bind_exposure(address: str | None) -> Exposure:
    """Exposure of a listener. No address means "all interfaces", which other machines can reach."""
    if address and is_loopback(address):
        return Exposure.LOCAL
    return Exposure.PUBLIC


def peer_exposure(host: str) -> Exposure:
    """Exposure of the network path to a peer, judged by its name only."""
    if is_loopback(host):
        return Exposure.LOCAL
    try:
        return Exposure.INTERNAL if ipaddress.ip_address(host.strip("[]")).is_private else Exposure.PUBLIC
    except ValueError:
        pass
    internal_suffixes = (".local", ".internal", ".svc", ".lan", ".localdomain")
    if "." not in host or host.endswith(internal_suffixes):
        return Exposure.INTERNAL
    return Exposure.PUBLIC
