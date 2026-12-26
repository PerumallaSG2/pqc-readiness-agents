"""Finds the configuration files of a Spring Boot service, and which of them has the last word."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Endpoint
from ..scanner import spring_config
from ..scanner.files import Tree
from . import spring_edits
from .textedit import Edit, read_text

_BASE_NAMES = ("application.yaml", "application.yml", "application.properties")


@dataclass(frozen=True)
class SpringModule:
    root: Path
    files: list[str]  # the base files that exist
    profile_files: list[str]  # application-prod.yml and similar
    config: spring_config.SpringConfig  # the values that win when no profile is active

    def loopback(self, management: bool) -> tuple[str, Edit] | None:
        """The edit that makes the service listen on loopback. None when it might have no effect."""
        prefix = "management.server" if management else "server"
        if any(
            spring_edits.sets_address(read_text(self.root, path) or "", path, management)
            for path in [*self.profile_files, *(f for f in self.files if "src/main/resources/" not in f)]
        ):
            return None  # a profile, or a file next to the jar, can override whatever is changed here
        winner = self.config.get(f"{prefix}.address") or self.config.get(f"{prefix}.port")
        path = winner.file if winner else self.files[-1]
        change = spring_edits.loopback(read_text(self.root, path) or "", path, management)
        return (path, change) if change else None

    def is_management(self, endpoint: Endpoint) -> bool:
        """The separate actuator port, set with management.server.port."""
        port = self.config.get("management.server.port")
        return port is not None and any((e.file, e.line) == (port.file, port.line) for e in endpoint.evidence)

    @property
    def actuator_paths(self) -> set[str]:
        """Where the actuator can be: with the context path on the main port, without it on a port of its own."""
        base = (self.config.value("management.endpoints.web.base-path") or "/actuator").strip("/")
        context = (
            self.config.value("server.servlet.context-path")
            or self.config.value("spring.webflux.base-path")
            or ""
        ).strip("/")
        return {f"/{base}", "/" + "/".join(part for part in (context, base) if part)}


def find(root: Path, tree: Tree, endpoint: Endpoint) -> SpringModule | None:
    for module in dict.fromkeys(_module(e.file) for e in endpoint.evidence):
        if module is None:
            continue
        # Lowest priority first, as in Spring: config/ beats its parent folder, .properties beats .yml.
        folders = [
            f"{module}{f}" for f in ("src/main/resources/", "src/main/resources/config/", "", "config/")
        ]
        files = [f + n for f in folders for n in _BASE_NAMES if read_text(root, f + n) is not None]
        if not any("src/main/resources/" in f for f in files):
            continue
        profiles = [
            path
            for folder in folders
            for path in tree.matching(spring_config.PROFILE_FILE)
            if path.rpartition("/")[0] == folder.rstrip("/")
        ]
        inside = [f for f in files if "src/main/resources/" in f]
        return SpringModule(root, files, profiles, spring_config.load(tree, inside, []))
    return None


def _module(file: str) -> str | None:
    match = re.match(r"(.*?/)?src/main/", file)
    return (match[1] or "") if match else None
