"""Published ports, TLS settings and http:// addresses in docker compose files."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

import yaml

from ..models import Endpoint, Finding, Protocol, TlsState
from . import findings as build
from . import placeholders
from .discovered import Discovered
from .files import Tree
from .severity import bind_exposure, is_loopback, peer_exposure, url_host
from .spring_endpoints import connect_host
from .tls_config import TlsConfig

FILES = r"(docker-)?compose([.-][\w.-]+)?\.ya?ml"
MAX_PORT_RANGE = 50

_IMAGES = [
    (re.compile(r"postgres|postgis|timescale|pgvector"), Protocol.POSTGRES),
    # Admin tools have "kafka" in their name but speak HTTP.
    (re.compile(r"kafka-ui|kafdrop|akhq|kafka-connect|schema-registry|kafka-rest|nginx|httpd|caddy|grafana"
                r"|prometheus|traefik|keycloak"), Protocol.HTTP),
    (re.compile(r"kafka|redpanda"), Protocol.KAFKA),
]  # fmt: skip
_PORTS = {5432: Protocol.POSTGRES} | dict.fromkeys((9092, 9093, 9094), Protocol.KAFKA)
_HTTP_PORTS = {80, 443, 3000, 8000, 8080, 8081, 8443, 9090}
_TLS_PORTS = {443, 8443}
_NO_TLS_BY_DEFAULT = re.compile(r"redis|valkey|memcached|mongo|rabbitmq|zookeeper")


@dataclass
class ComposeService:
    file: str
    name: str
    image: str = ""
    command: str = ""
    environment: dict[str, tuple[str, int]] = field(default_factory=dict)  # name -> value, line
    ports: list[Port] = field(default_factory=list)


@dataclass(frozen=True)
class Port:
    published: int
    target: int
    address: str | None
    line: int


def read(tree: Tree, notes: list[str]) -> list[ComposeService]:
    services = []
    for rel in tree.matching(FILES):
        try:
            root = yaml.compose(tree.read(rel), Loader=yaml.SafeLoader)
        except yaml.YAMLError:
            notes.append(f"{rel}: not valid YAML, so its ports were not checked.")
            continue
        for name, node in _items(_child(root, "services")):
            services.append(_service(rel, name, node, notes))
    return services


def endpoints(tree: Tree, services: list[ComposeService], notes: list[str]) -> list[Discovered]:
    found = []
    for service in services:
        for port in service.ports:
            protocol = _protocol(service, port)
            found.append(
                Discovered(
                    Endpoint(
                        id=f"{service.name}:{port.published}",
                        service=service.name,
                        host=connect_host(port.address),
                        port=port.published,
                        protocol=protocol,
                        exposure=bind_exposure(port.address),
                        evidence=[tree.evidence(service.file, port.line)],
                    ),
                    _tls(tree, service, port, protocol, notes),
                )
            )
    return found


def http_clients(tree: Tree, services: list[ComposeService]) -> list[Finding]:
    """http:// addresses handed to containers, such as PEER_URL: http://ledger:8083."""
    found = []
    for service in services:
        for name, (value, line) in service.environment.items():
            host = url_host(value) if value.startswith("http://") else ""
            # Inside a container, localhost is the container itself: that call never leaves it.
            if host and not is_loopback(host) and not placeholders.unresolved(host):
                found.append(
                    build.from_rule(
                        "http-client-plaintext", peer_exposure(host), [tree.evidence(service.file, line)],
                        service.file, service.name, name, title=f"{service.name} to {host} ({name})",
                    )
                )  # fmt: skip
    return found


# ---- Reading the YAML. The node tree is used instead of plain values because it knows line numbers. ----


def _items(node: yaml.Node | None) -> Iterator[tuple[str, yaml.Node]]:
    if isinstance(node, yaml.MappingNode):
        merged = []
        for key, value in node.value:
            if key.value == "<<":  # "<<: *defaults" adds the keys of another mapping
                merged += value.value if isinstance(value, yaml.SequenceNode) else [value]
            else:
                yield str(key.value), value
        # Last, because a service's own keys win and _child() takes the first match.
        for other in merged:
            yield from _items(other)


def _child(node: yaml.Node | None, name: str) -> yaml.Node | None:
    return next((value for key, value in _items(node) if key == name), None)


def _text(node: yaml.Node | None) -> str:
    if isinstance(node, yaml.ScalarNode):
        return placeholders.compose(node.value)
    if isinstance(node, yaml.SequenceNode):
        return " ".join(_text(item) for item in node.value)
    return ""


def _service(rel: str, name: str, node: yaml.Node, notes: list[str]) -> ComposeService:
    service = ComposeService(rel, name, _text(_child(node, "image")), _text(_child(node, "command")))
    environment = _child(node, "environment")
    for key, value in _items(environment):
        service.environment.setdefault(key, (_text(value), value.start_mark.line + 1))
    if isinstance(environment, yaml.SequenceNode):
        for item in environment.value:
            key, _, value = _text(item).partition("=")
            service.environment[key] = (value, item.start_mark.line + 1)
    if _text(_child(node, "network_mode")) == "host":
        notes.append(f"{rel}: {name} uses the host network, so its ports are not visible in this file.")
    ports = _child(node, "ports")
    for item in ports.value if isinstance(ports, yaml.SequenceNode) else []:
        parsed = _port(item)
        if parsed is None:
            notes.append(
                f"{rel}:{item.start_mark.line + 1}: port of {name} is random, UDP or not readable; not listed."
            )
        else:
            service.ports += parsed
    return service


def _port(node: yaml.Node) -> list[Port] | None:
    """Short form "127.0.0.1:8080:80/tcp" or long form {target, published, host_ip}."""
    if isinstance(node, yaml.MappingNode):
        target, published = _text(_child(node, "target")), _text(_child(node, "published"))
        address, protocol = _text(_child(node, "host_ip")) or None, _text(_child(node, "protocol")) or "tcp"
    else:
        # Fill in ${VAR:-default} first: the placeholder itself has colons in it.
        text, _, protocol = _text(node).partition("/")
        match = re.fullmatch(r"(?:(\[[^\]]+\]|[^:]*):)?([\d-]*):([\d-]+)", text)
        if not match:
            return None
        address, published, target = match[1] or None, match[2], match[3]
    if protocol not in ("", "tcp"):
        return None
    outside, inside = _range(published), _range(target)
    if not outside or len(outside) != len(inside):
        return None
    line = node.start_mark.line + 1
    return [Port(o, i, address, line) for o, i in zip(outside, inside, strict=True)]


def _range(text: str) -> list[int]:
    match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", text)
    if not match:
        return []
    first, last = int(match[1]), int(match[2] or match[1])
    return list(range(first, last + 1)) if 0 <= last - first < MAX_PORT_RANGE and last < 65536 else []


# ---- Meaning ----


def _protocol(service: ComposeService, port: Port) -> Protocol:
    image = service.image.lower()
    for pattern, protocol in _IMAGES:
        if pattern.search(image):
            return protocol
    if port.target in _PORTS:
        return _PORTS[port.target]
    if _NO_TLS_BY_DEFAULT.search(image):
        return Protocol.TCP
    return Protocol.HTTP if port.target in _HTTP_PORTS else Protocol.TCP


def _tls(tree: Tree, service: ComposeService, port: Port, protocol: Protocol, notes: list[str]) -> TlsConfig:
    if protocol is Protocol.KAFKA:
        return _kafka_tls(tree, service, port)
    if protocol is Protocol.POSTGRES:
        encrypted = re.search(r"\bssl\s*=\s*(on|true|1)\b", service.command)
        return TlsConfig(TlsState.CLASSICAL if encrypted else TlsState.PLAINTEXT)
    if protocol is Protocol.HTTP and port.target not in _TLS_PORTS:
        return TlsConfig(TlsState.PLAINTEXT)
    if protocol is Protocol.TCP and _NO_TLS_BY_DEFAULT.search(service.image.lower()):
        return TlsConfig(TlsState.PLAINTEXT)
    notes.append(
        f"{service.file}: the files don't show whether {service.name}:{port.published} uses TLS. Use the live probe."
    )
    return TlsConfig(None)


def _kafka_tls(tree: Tree, service: ComposeService, port: Port) -> TlsConfig:
    """Finds the listener on the container port and looks up its protocol, e.g. EXTERNAL -> PLAINTEXT."""

    def setting(name: str) -> tuple[str, int] | None:
        return service.environment.get(f"KAFKA_{name}") or service.environment.get(f"KAFKA_CFG_{name}")

    listeners, protocols = setting("LISTENERS"), setting("LISTENER_SECURITY_PROTOCOL_MAP")
    listener = re.search(rf"(\w+)://[^,]*:{port.target}\b", listeners[0]) if listeners else None
    name = listener[1] if listener else "PLAINTEXT"
    mapped = dict(re.findall(r"(\w+):(\w+)", protocols[0])) if protocols else {}
    protocol = mapped.get(name, name).upper()
    evidence = [tree.evidence(service.file, protocols[1])] if protocols else []
    if protocol in ("SSL", "SASL_SSL"):
        return TlsConfig(TlsState.CLASSICAL, evidence=evidence)
    return TlsConfig(TlsState.PLAINTEXT, f"Listener {name} uses {protocol}.", evidence)
