"""Reads published ports from docker compose files and moves them to loopback."""

from __future__ import annotations

import re
from dataclasses import dataclass

import yaml

from .textedit import Edit, replace_line, replace_span, split_lines

COMPOSE_FILE = re.compile(r"(^|/)(docker-)?compose([.-][\w.-]+)?\.ya?ml$")
_VARIABLE = re.compile(r"\$\{\w+:?-([^}]*)\}")  # ${KAFKA_PORT:-9095}
_SHORT = re.compile(r"(?:(\[[^\]]+\]|[\d.]+):)?(\d+):(\d+)(/tcp)?")


@dataclass(frozen=True)
class PublishedPort:
    service: str
    image: str
    built_here: bool  # the image is built from this project
    published: int
    target: int
    node: yaml.Node


def published_ports(text: str) -> list[PublishedPort]:
    """Fixed single TCP ports. Ranges, random ports and variables without a default are left out."""
    try:
        services = _child(yaml.compose(text, Loader=yaml.SafeLoader), "services")
    except yaml.YAMLError:
        return []
    found = []
    for name, service in _items(services):
        ports = _child(service, "ports")
        for node in ports.value if isinstance(ports, yaml.SequenceNode) else []:
            if numbers := _numbers(node):
                built = _child(service, "build") is not None
                found.append(PublishedPort(name, _value(_child(service, "image")), built, *numbers, node))
    return found


def loopback(text: str, port: PublishedPort) -> Edit | None:
    """None means: not safe to do automatically."""
    if isinstance(port.node, yaml.MappingNode):
        published = next((k for k, _ in port.node.value if k.value == "published"), None)
        if port.node.flow_style or published is None or _child(port.node, "host_ip") is not None:
            return None
        number = published.start_mark.line
        line = split_lines(text)[number].rstrip("\r\n")
        edit = replace_line(text, number, f"{line}\n{' ' * published.start_mark.column}host_ip: 127.0.0.1")
    else:
        # Only this entry: a list such as ["8081:8080", "8091:8080"] has several on one line.
        start, end = port.node.start_mark.index, port.node.end_mark.index
        old = text[start:end]
        quote = port.node.style or ""
        value = re.sub(r"^(0\.0\.0\.0|\[::\]):", "", old.removeprefix(quote))
        edit = replace_span(text, start, end, f"{quote}127.0.0.1:{value}")
    return edit if edit and _is_loopback(text.replace(edit.before, edit.after), port) else None


def _is_loopback(text: str, port: PublishedPort) -> bool:
    """Reads the changed text again and looks at the same port."""
    for changed in published_ports(text):
        if (changed.service, changed.published, changed.target) == (
            port.service,
            port.published,
            port.target,
        ):
            if isinstance(changed.node, yaml.MappingNode):
                return _value(_child(changed.node, "host_ip")) == "127.0.0.1"
            return _value(changed.node).startswith("127.0.0.1:")
    return False


def _numbers(node: yaml.Node) -> tuple[int, int] | None:
    if isinstance(node, yaml.MappingNode):
        published, target = _value(_child(node, "published")), _value(_child(node, "target"))
        if _value(_child(node, "protocol")) in ("", "tcp") and published.isdigit() and target.isdigit():
            return int(published), int(target)
        return None
    match = _SHORT.fullmatch(_value(node))
    return (int(match[2]), int(match[3])) if match else None


def _value(node: yaml.Node | None) -> str:
    return _VARIABLE.sub(r"\1", node.value) if isinstance(node, yaml.ScalarNode) else ""


def _items(node: yaml.Node | None) -> list[tuple[str, yaml.Node]]:
    return [(str(k.value), v) for k, v in node.value] if isinstance(node, yaml.MappingNode) else []


def _child(node: yaml.Node | None, name: str) -> yaml.Node | None:
    return next((value for key, value in _items(node) if key == name), None)
