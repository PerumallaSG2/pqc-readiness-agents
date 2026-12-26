"""One finding per listening endpoint, from what the files say about its TLS."""

from __future__ import annotations

from ..models import Finding, Protocol, TlsState
from . import findings as build
from .catalog import HYBRID
from .discovered import Discovered
from .routes import is_internal

_RULES = {
    (Protocol.HTTP, TlsState.PLAINTEXT): "http-plaintext",
    (Protocol.HTTP, TlsState.CLASSICAL): "http-classical-tls",
    (Protocol.HTTP, TlsState.FALLBACK): "http-classical-fallback",
    (Protocol.HTTP, TlsState.PROTECTED): "http-hybrid-tls",
    (Protocol.KAFKA, TlsState.PLAINTEXT): "kafka-plaintext",
    (Protocol.KAFKA, TlsState.CLASSICAL): "kafka-classical-tls",
    (Protocol.POSTGRES, TlsState.PLAINTEXT): "postgres-plaintext",
    (Protocol.POSTGRES, TlsState.CLASSICAL): "postgres-classical-tls",
    (Protocol.TCP, TlsState.PLAINTEXT): "tcp-plaintext",
}
_ALGORITHMS = {
    TlsState.CLASSICAL: "TLS (classical key exchange)",
    TlsState.FALLBACK: f"TLS 1.3 ({HYBRID}, classical accepted)",
    TlsState.PROTECTED: f"TLS 1.3 ({HYBRID})",
}


def find(discovered: list[Discovered]) -> list[Finding]:
    found = []
    for item in discovered:
        endpoint, tls = item.endpoint, item.tls
        rule = _RULES.get((endpoint.protocol, tls.state)) if tls.state else None
        if not rule:
            continue
        details = [tls.detail] if tls.detail else []
        if tls.state is not TlsState.PROTECTED and any(map(is_internal, endpoint.routes)):
            details.append(
                "The port also serves routes meant for other services only (/internal or /actuator)."
            )
        found.append(
            build.from_rule(
                rule,
                endpoint.exposure,
                endpoint.evidence + [e for e in tls.evidence if e not in endpoint.evidence],
                endpoint.id,
                title=endpoint.id,
                detail=" ".join(details),
                algorithm=_ALGORITHMS.get(tls.state) if tls.state else None,
                endpoint_id=endpoint.id,
            )
        )
    return found
