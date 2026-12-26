"""Makes a Spring Boot service listen on loopback only, by editing its application.properties or .yml."""

from __future__ import annotations

import re
from collections.abc import Iterator

import yaml

from .textedit import Edit, replace_line, split_lines

CONFIG_FILE = re.compile(r"(^|/)application[\w.-]*\.(properties|ya?ml)$")
NAMES = ("application.properties", "application.yml", "application.yaml")


def loopback(text: str, path: str, management: bool = False) -> Edit | None:
    """None means: not safe to do automatically."""
    prefix = "management.server" if management else "server"
    # An environment variable keeps one build usable where the service really has to listen on the network.
    value = f"${{{'MANAGEMENT_' if management else ''}SERVER_ADDRESS:127.0.0.1}}"
    if path.endswith(".properties"):
        return _properties(text, prefix, value)
    return _yaml(text, prefix, value)


def sets_address(text: str, path: str, management: bool = False) -> bool:
    """Used for profile files such as application-prod.yml, which override the main file."""
    key = "management.server.address" if management else "server.address"
    if path.endswith(".properties"):
        return re.search(rf"(?m)^\s*{re.escape(key)}\s*[=: ]", text) is not None
    try:
        return any(found == key for _, found, _, _ in _settings(text))
    except yaml.YAMLError:
        return True  # can't tell, so a person should look


def _properties(text: str, prefix: str, value: str) -> Edit | None:
    setting = f"{prefix}.address={value}"
    lines = split_lines(text)

    def find(key: str) -> list[int]:
        pattern = re.compile(rf"\s*{re.escape(key)}\s*[=: ]")
        return [i for i, line in enumerate(lines) if pattern.match(line)]

    addresses, port_lines = find(f"{prefix}.address"), find(f"{prefix}.port")
    # "#---" starts a section that can belong to one profile only. Without it, a repeated key means the last one wins.
    sections = [i for i, line in enumerate(lines) if re.match(r"[#!]---\s*$", line)]
    if (
        len(addresses) > 1
        or len(port_lines) > 1
        or (sections and (addresses or max(port_lines, default=0) > sections[0]))
    ):
        return None
    if any(lines[i].rstrip("\r\n").endswith("\\") for i in addresses + port_lines):
        return None  # the value goes on in the next line
    address, port = (found[0] if found else None for found in (addresses, port_lines))
    if address is not None:
        return replace_line(text, address, setting)
    if port is not None:
        return replace_line(text, port, lines[port].rstrip("\r\n") + "\n" + setting)
    return replace_line(text, 0, setting + "\n" + lines[0].rstrip("\r\n")) if lines else None


def _yaml(text: str, prefix: str, value: str) -> Edit | None:
    try:
        found = list(_settings(text))
    except yaml.YAMLError:
        return None
    # Later documents can belong to one profile only.
    if any(
        document > 0 and path in (f"{prefix}.address", f"{prefix}.port") for document, path, _, _ in found
    ):
        return None
    settings = {path: key for document, path, key, _ in found if document == 0}
    lines = split_lines(text)
    address, port = settings.get(f"{prefix}.address"), settings.get(f"{prefix}.port")
    if address or port:
        key = address or port
        number, column = key.start_mark.line, key.start_mark.column
        line = lines[number].rstrip("\r\n")
        name = re.sub(r"port$", "address", key.value)
        new = f"{line[:column]}{name}: {value}"
        edit = replace_line(text, number, new if address else f"{line}\n{new}")
    elif not lines or any(path == "server" or path.startswith("server.") for path in settings):
        return None
    else:
        edit = replace_line(text, 0, f"server:\n  address: {value}\n" + lines[0].rstrip("\r\n"))
    return edit if edit and _says(text.replace(edit.before, edit.after), f"{prefix}.address", value) else None


def _says(text: str, path: str, value: str) -> bool:
    """Reads the changed text again: exactly this value, exactly once, and still valid YAML."""
    try:
        return [node.value for _, p, _, node in _settings(text) if p == path] == [value]
    except yaml.YAMLError:
        return False


def _settings(text: str) -> Iterator[tuple[int, str, yaml.ScalarNode, yaml.Node]]:
    """Document number, dotted name, key and value of every setting."""
    for number, document in enumerate(yaml.compose_all(text, Loader=yaml.SafeLoader)):
        for path, key, value in _walk(document, ""):
            yield number, path, key, value


def _walk(node: yaml.Node, prefix: str) -> Iterator[tuple[str, yaml.ScalarNode, yaml.Node]]:
    if isinstance(node, yaml.MappingNode):
        for key, value in node.value:
            path = f"{prefix}{key.value}"
            yield path, key, value
            yield from _walk(value, path + ".")
