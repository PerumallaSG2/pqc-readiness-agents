"""Sorts out which routes outsiders should not reach, and whether the gateway can block them."""

from __future__ import annotations

import re
from dataclasses import dataclass

_NAMES = ("internal", "actuator")
_PLAIN = re.compile(r"(/[\w~-][\w.~-]*)+")  # what pqgate accepts in block_paths


@dataclass(frozen=True)
class InternalPaths:
    blocked: list[str]  # prefixes for block_paths
    not_blockable: list[str]  # internal routes that no prefix can describe, such as /{tenant}/internal/x
    unreadable: list[str]  # the scan could not read the path
    only_internal: bool


def sort_out(routes: list[str], actuator_paths: set[str]) -> InternalPaths:
    blocked, not_blockable, unreadable = set(), set(), set()
    internal = 0
    for route in routes:
        path = route.rpartition(" ")[2]
        prefix = _internal_prefix(path, actuator_paths)
        if prefix is None:
            if "{?}" in path:
                unreadable.add(route)
            continue
        internal += 1
        if _PLAIN.fullmatch(prefix):
            blocked.add(prefix + "/")
        else:
            not_blockable.add(route)
    return InternalPaths(
        sorted(blocked), sorted(not_blockable), sorted(unreadable), bool(routes) and internal == len(routes)
    )


def _internal_prefix(path: str, actuator_paths: set[str]) -> str | None:
    """The part up to and including the internal segment, or None for a route that is open to clients."""
    for base in actuator_paths:
        if path == base or (base != "/" and path.startswith(base + "/")):
            return base
    segments = path.split("/")
    for index, segment in enumerate(segments):
        if segment.lower() in _NAMES:
            return "/".join(segments[: index + 1])
    return None
