"""Fills in ${VAR:default} (Spring) and ${VAR:-default} (compose) with the default value.

The scanner never reads its own environment: the result must not depend on the machine that runs the scan.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping

_SPRING = re.compile(r"\$\{([^${}:]+)(?::([^${}]*))?\}")
_COMPOSE = re.compile(r"\$\{(\w+)(?:(:?[-+?])([^${}]*))?\}|\$(\w+)")
_MAX_DEPTH = 10  # nested placeholders; also stops a key that refers to itself


def spring(value: str, properties: Mapping[str, str] | None = None) -> str:
    """Unknown variables without a default stay as "${VAR}", so callers can see they are not resolved."""

    def one(match: re.Match[str]) -> str:
        name, default = match[1].strip(), match[2]
        if properties and name in properties:
            return properties[name]
        return match[0] if default is None else default

    return _repeat(_SPRING, one, value)


def compose(value: str) -> str:
    def one(match: re.Match[str]) -> str:
        operator, default = match[2], match[3]
        return default if operator in ("-", ":-") else match[0]

    return _repeat(_COMPOSE, one, value)


def unresolved(value: str) -> bool:
    return "${" in value or "$" in value


def _repeat(pattern: re.Pattern[str], one: Callable[[re.Match[str]], str], value: str) -> str:
    # The innermost placeholder is replaced first, so ${A:${B:x}} works after two rounds.
    for _ in range(_MAX_DEPTH):
        replaced = pattern.sub(one, value)
        if replaced == value:
            break
        value = replaced
    return value
