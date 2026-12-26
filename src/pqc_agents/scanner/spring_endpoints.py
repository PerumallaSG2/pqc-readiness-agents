"""Listening ports of the Spring Boot services."""

from __future__ import annotations

from ..models import Endpoint, Protocol
from . import placeholders, routes, tls_config
from .discovered import Discovered
from .files import Tree
from .services import Service
from .severity import bind_exposure, is_loopback
from .spring_config import Setting

DEFAULT_PORT = 8080


def find(tree: Tree, services: list[Service], notes: list[str]) -> list[Discovered]:
    found = []
    for service in services:
        paths, controllers = routes.find(tree, service.java_files, notes)
        found += _of(tree, service, paths, controllers, notes)
    return found


def _of(
    tree: Tree, service: Service, paths: list[str], controllers: list[tuple[str, int]], notes: list[str]
) -> list[Discovered]:
    config = service.config
    port_setting = config.get("server.port")
    if (config.value("spring.main.web-application-type") or "").lower() == "none":
        return []
    if not (port_setting or controllers or service.is_web):
        return []  # a worker without a web server

    prefix = (
        config.value("server.servlet.context-path") or config.value("spring.webflux.base-path") or ""
    ).rstrip("/")
    paths = [_with_prefix(route, prefix) for route in paths]
    management = config.get("management.server.port")
    separate_management = management is not None and (
        not port_setting or management.value != port_setting.value
    )
    actuator = f"GET {config.value('management.endpoints.web.base-path') or '/actuator'}"
    if service.has_actuator and not separate_management:
        paths.append(_with_prefix(actuator, prefix))

    found = []
    port = _port(port_setting, DEFAULT_PORT, service.name, notes)
    if port:
        # The address decides the exposure, not the routes. Without server.address Spring listens on all interfaces,
        # so other machines reach the port even when every route on it is meant to be internal.
        address = config.get("server.address")
        places = [(s.file, s.line) for s in (port_setting, address) if s] or controllers[:1]
        if not places and service.main:
            places = [service.main]
        found.append(_discovered(tree, service.name, service, port, address, paths, places, "server.ssl"))
    if separate_management and management:
        port = _port(management, None, service.name, notes)
        if port:
            address = config.get("management.server.address") or config.get("server.address")
            places = [(s.file, s.line) for s in (management, address) if s]
            found.append(
                _discovered(
                    tree, f"{service.name}-management", service, port, address, [actuator], places,
                    "management.server.ssl",
                )
            )  # fmt: skip
    return found


def _discovered(
    tree: Tree,
    name: str,
    service: Service,
    port: int,
    address: Setting | None,
    paths: list[str],
    places: list[tuple[str, int]],
    ssl_prefix: str,
) -> Discovered:
    bound_to = address.value if address else None
    endpoint = Endpoint(
        id=f"{name}:{port}",
        service=name,
        host=connect_host(bound_to),
        port=port,
        protocol=Protocol.HTTP,
        exposure=bind_exposure(bound_to),
        routes=paths,
        evidence=[tree.evidence(*place) for place in places],
    )
    return Discovered(endpoint, tls_config.of_spring(tree, service, ssl_prefix))


def connect_host(bound_to: str | None) -> str:
    """Where a probe on the same machine can reach the listener."""
    if not bound_to or bound_to.strip("[]") in ("0.0.0.0", "::", "*") or is_loopback(bound_to):
        return "127.0.0.1"
    return "127.0.0.1" if placeholders.unresolved(bound_to) else bound_to


def _port(setting: Setting | None, default: int | None, service: str, notes: list[str]) -> int | None:
    if setting is None:
        return default
    if setting.value.isdigit() and 0 < int(setting.value) < 65536:
        return int(setting.value)
    if setting.value != "-1":  # -1 switches the web server off
        notes.append(f"{service}: {setting.key} has no fixed value, so this endpoint is not listed.")
    return None


def _with_prefix(route: str, prefix: str) -> str:
    method, path = route.split(" ", 1)
    return f"{method} {prefix}{path}" if prefix else route
