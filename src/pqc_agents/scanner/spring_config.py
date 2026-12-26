"""Reads application.properties / application.yml into one flat list of settings, with line numbers."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

import yaml

from . import placeholders
from .files import Tree, folder_of

BASE_FILE = r"application\.(properties|ya?ml)"
PROFILE_FILE = r"application-[\w.-]+\.(properties|ya?ml)"
_PROFILE_KEYS = ("spring.config.activate.on-profile", "spring.profiles")


@dataclass(frozen=True)
class Setting:
    key: str
    value: str  # placeholders replaced by their defaults
    file: str
    line: int


@dataclass
class SpringConfig:
    """Settings of one module. Keys are compared the way Spring does: "key-store" equals "keyStore"."""

    settings: dict[str, Setting] = field(default_factory=dict)

    def get(self, key: str) -> Setting | None:
        return self.settings.get(normalize(key))

    def value(self, key: str) -> str | None:
        found = self.get(key)
        return found.value if found else None

    def under(self, prefix: str) -> Iterator[Setting]:
        wanted = normalize(prefix)
        return (s for key, s in self.settings.items() if key.startswith(wanted))

    def __iter__(self) -> Iterator[Setting]:
        return iter(self.settings.values())


def normalize(key: str) -> str:
    return key.lower().replace("-", "").replace("_", "")


def load(tree: Tree, files: list[str], notes: list[str]) -> SpringConfig:
    """Later files win, as in Spring: .properties beats .yml, and config/ beats the plain resources folder."""
    raw: dict[str, tuple[str, str, str, int]] = {}
    for rel in sorted(files, key=lambda f: (folder_of(f).endswith("/config"), f.endswith(".properties"), f)):
        text = tree.read(rel)
        entries = parse_properties(text) if rel.endswith(".properties") else parse_yaml(text, rel, notes)
        for key, value, line in entries:
            raw[normalize(key)] = (key, value, rel, line)

    by_name = {key: value for key, value, _, _ in raw.values()}
    return SpringConfig(
        {
            norm: Setting(key, placeholders.spring(value, by_name), rel, line)
            for norm, (key, value, rel, line) in raw.items()
        }
    )


def parse_properties(text: str) -> list[tuple[str, str, int]]:
    entries = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        start, line = index, lines[index].strip()
        index += 1
        if not line or line[0] in "#!":
            continue
        while line.endswith("\\") and index < len(lines):  # a value can continue on the next line
            line = line[:-1] + lines[index].strip()
            index += 1
        if match := re.match(r"([^=:\s]+)\s*[=:\s]\s*(.*)", line):
            entries.append((match[1], match[2].strip(), start + 1))
    return entries


def parse_yaml(text: str, rel: str, notes: list[str]) -> list[tuple[str, str, int]]:
    try:
        documents = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        notes.append(f"{rel}: not valid YAML, so its settings were not checked.")
        return []
    entries = []
    for document in documents:
        flat = list(_flatten(document, ""))
        if any(normalize(key) in map(normalize, _PROFILE_KEYS) for key, _, _ in flat):
            notes.append(f"{rel}: a profile-only YAML document was not applied.")
            continue
        entries.extend(flat)
    return entries


def _flatten(node: yaml.Node | None, prefix: str) -> Iterator[tuple[str, str, int]]:
    if isinstance(node, yaml.MappingNode):
        for key, child in node.value:
            name = str(key.value)
            yield from _flatten(child, f"{prefix}.{name}" if prefix else name)
    elif isinstance(node, yaml.SequenceNode):
        # Spring accepts a list and "a,b" for the same setting; one form is enough here.
        if all(isinstance(item, yaml.ScalarNode) for item in node.value):
            yield prefix, ",".join(item.value for item in node.value), node.start_mark.line + 1
        else:
            for index, item in enumerate(node.value):
                yield from _flatten(item, f"{prefix}[{index}]")
    elif isinstance(node, yaml.ScalarNode):
        yield prefix, node.value, node.start_mark.line + 1
