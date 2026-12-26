"""Outgoing connections of the Spring services: Kafka, PostgreSQL and http:// addresses.

These findings have no endpoint_id: the problem sits in the caller's settings, not in something that listens.
"""

from __future__ import annotations

import re

from ..models import Exposure, Finding, Risk
from . import findings as build
from . import placeholders, tls_config
from .algorithms import classify
from .files import Tree
from .services import Service
from .severity import peer_exposure, url_host
from .spring_config import Setting, normalize

_EXPOSED_FIRST = [Exposure.PUBLIC, Exposure.UNKNOWN, Exposure.INTERNAL, Exposure.LOCAL]


def find(tree: Tree, services: list[Service]) -> list[Finding]:
    found = []
    for service in services:
        found += _kafka(tree, service) + _postgres(tree, service) + _http(tree, service)
        found += _tls_versions(tree, service) + _tokens(tree, service)
    return found


def _exposure(hosts: list[str]) -> Exposure:
    """The most exposed host decides."""
    seen = [Exposure.UNKNOWN if placeholders.unresolved(h) or not h else peer_exposure(h) for h in hosts]
    return min(seen, key=_EXPOSED_FIRST.index, default=Exposure.UNKNOWN)


def _kafka(tree: Tree, service: Service) -> list[Finding]:
    found = []
    for setting in service.config.under("spring.kafka."):
        if normalize(setting.key.rsplit(".", 1)[-1]) != "bootstrapservers":
            continue
        # "spring.kafka", or "spring.kafka.consumer" when one client has its own brokers.
        scope = (
            normalize(setting.key).removesuffix("bootstrapservers").rstrip(".").removesuffix(".properties")
        )
        protocols = [
            s
            for s in service.config.under("spring.kafka.")
            if normalize(s.key).endswith("security.protocol") and normalize(s.key).startswith(scope)
        ]
        plain = [s for s in protocols if "SSL" not in s.value.upper()]
        hosts = [address.strip().rpartition(":")[0] for address in setting.value.split(",")]
        evidence = [tree.evidence(s.file, s.line) for s in [setting, *protocols]]
        if protocols and not plain:
            if service.java and service.java.hybrid_tls:
                continue
            rule, detail = "kafka-client-classical-tls", tls_config.java_reason(service)
        elif protocols:
            rule, detail = "kafka-client-plaintext", f"security.protocol is {plain[0].value}."
        else:
            rule, detail = (
                "kafka-client-plaintext",
                "security.protocol is not set, and Kafka's default is PLAINTEXT.",
            )
        found.append(
            build.from_rule(
                rule, _exposure(hosts), evidence, service.folder, setting.key,
                title=f"{service.name} to {setting.value}", detail=detail,
            )
        )  # fmt: skip
    return found


def _postgres(tree: Tree, service: Service) -> list[Finding]:
    found = []
    for setting in service.config:
        match = re.match(r"(?:jdbc|r2dbc):(?:pool:)?postgresql://([^/?]*)", setting.value)
        if not match:
            continue
        hosts = [re.sub(r":\d*$", "", part.rpartition("@")[2]) for part in match[1].split(",")]
        mode = re.search(r"[?&]sslmode=([\w-]+)", setting.value, re.IGNORECASE)
        mode_name = mode[1].lower() if mode else ""
        if not mode and re.search(r"[?&]ssl=true", setting.value, re.IGNORECASE):
            mode_name = "verify-full"  # what the JDBC driver makes of ssl=true
        detail, rule = _postgres_mode(mode_name, service)
        if rule:
            found.append(
                build.from_rule(
                    rule, _exposure(hosts), [tree.evidence(setting.file, setting.line)], service.folder, setting.key,
                    title=f"{service.name} to {', '.join(hosts)}", detail=detail,
                )
            )  # fmt: skip
    return found


def _postgres_mode(mode: str, service: Service) -> tuple[str, str | None]:
    if not mode:
        return (
            "sslmode is not set. The driver then goes on without encryption when the server offers no TLS.",
            ("postgres-client-plaintext"),
        )
    if mode in ("disable", "allow", "prefer"):
        return f"sslmode={mode} does not force encryption.", "postgres-client-plaintext"
    if service.java and service.java.hybrid_tls:
        return "", None
    detail = tls_config.java_reason(service)
    if mode == "require":
        detail += " sslmode=require also doesn't check who the server is; use verify-full."
    return detail, "postgres-client-classical-tls"


def _http(tree: Tree, service: Service) -> list[Finding]:
    found = []
    for setting in service.config:
        if not setting.value.lower().startswith("http://"):
            continue
        host = url_host(setting.value)
        found.append(
            build.from_rule(
                "http-client-plaintext", _exposure([host]), [tree.evidence(setting.file, setting.line)],
                service.folder, setting.key, title=f"{service.name} to {host or 'unknown host'} ({setting.key})",
            )
        )  # fmt: skip
    return found


def _tls_versions(tree: Tree, service: Service) -> list[Finding]:
    """Protocol lists of the server and of TLS bundles."""
    found = []
    for setting in service.config:
        if not normalize(setting.key).endswith("enabledprotocols"):
            continue
        found += protocol_findings(
            tree, tls_config.names(setting), setting, (service.folder, setting.key), Exposure.UNKNOWN
        )
    return found


def protocol_findings(
    tree: Tree, protocols: list[str], setting: Setting, id_parts: tuple[str, ...], exposure: Exposure
) -> list[Finding]:
    evidence = [tree.evidence(setting.file, setting.line)]
    found = []
    if old := tls_config.legacy(protocols):
        listed = ", ".join(old)
        found.append(
            build.from_rule(
                "tls-legacy-protocol", exposure, evidence, *id_parts, title=listed, algorithm=listed
            )
        )
    if protocols and "TLSV1.3" not in protocols:
        found.append(
            build.from_rule("tls13-disabled", exposure, evidence, *id_parts, algorithm=", ".join(protocols))
        )
    return found


def _tokens(tree: Tree, service: Service) -> list[Finding]:
    """Spring checks tokens of an issuer with RS256 unless jws-algorithms names something else."""
    base = "spring.security.oauth2.resourceserver.jwt"
    source = next(
        (
            s
            for name in ("issuer-uri", "jwk-set-uri", "public-key-location")
            if (s := service.config.get(f"{base}.{name}"))
        ),
        None,
    )
    if not source:
        return []
    algorithms = service.config.get(f"{base}.jws-algorithms")
    name = algorithms.value if algorithms else "RS256"
    if Risk.OK is _token_risk(name):
        return []
    evidence = [tree.evidence(s.file, s.line) for s in (source, algorithms) if s]
    return [
        build.from_rule(
            "jwt-config-classical",
            Exposure.UNKNOWN,
            evidence,
            service.folder,
            title=service.name,
            algorithm=name,
        )
    ]


def _token_risk(names: str) -> Risk:
    known = [classify("jwt", name) for name in names.split(",")]
    return Risk.OK if all(a and a.risk is Risk.OK for a in known) else Risk.FORGEABLE
