"""What the files say about TLS on a listener. The live probe checks what really happens."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..models import Evidence, TlsState
from .algorithms import LEGACY_TLS
from .files import Tree
from .services import Service
from .spring_config import Setting


@dataclass
class TlsConfig:
    state: TlsState | None  # None: the files don't tell
    detail: str = ""  # added to the finding's reason
    evidence: list[Evidence] = field(default_factory=list)


def of_spring(tree: Tree, service: Service, prefix: str = "server.ssl") -> TlsConfig:
    config = service.config
    switched_off = (config.value(f"{prefix}.enabled") or "").lower() == "false"
    material = [
        found
        for name in ("bundle", "key-store", "certificate")
        if (found := config.get(f"{prefix}.{name}")) and found.value
    ]
    if switched_off or not material:
        return TlsConfig(TlsState.PLAINTEXT)

    evidence = [tree.evidence(s.file, s.line) for s in material]
    if not (service.java and service.java.hybrid_tls):
        return TlsConfig(TlsState.CLASSICAL, java_reason(service), evidence)
    protocols = enabled_protocols(service, prefix)
    if protocols and "TLSV1.3" not in names(protocols):
        return TlsConfig(TlsState.CLASSICAL, "TLS 1.3 is not among the enabled protocols.", evidence)
    # A JDK with JEP 527 prefers the hybrid group, but its default list still holds the classical ones.
    return TlsConfig(TlsState.FALLBACK, f"JDK {service.java} still accepts classical groups.", evidence)


def enabled_protocols(service: Service, prefix: str = "server.ssl") -> Setting | None:
    config = service.config
    bundle = config.value(f"{prefix}.bundle")
    if bundle:
        for kind in ("jks", "pem"):
            if found := config.get(f"spring.ssl.bundle.{kind}.{bundle}.options.enabled-protocols"):
                return found
    return config.get(f"{prefix}.enabled-protocols")


def names(setting: Setting) -> list[str]:
    return [part.upper() for part in re.split(r"[\s,+]+", setting.value) if part]


def legacy(protocols: list[str]) -> list[str]:
    return [name for name in protocols if name in LEGACY_TLS]


def java_reason(service: Service) -> str:
    if service.java is None:
        return "The Java version was not found, so hybrid support can't be assumed."
    uses = f"The service uses Java {service.java} ({service.java.file})"
    if service.java.hybrid_tls is None:
        return f"{uses}, which has hybrid TLS only from update 25.0.5; the file doesn't name the update."
    return f"{uses}, which has no hybrid TLS as far as known."
