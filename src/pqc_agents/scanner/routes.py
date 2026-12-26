"""Reads HTTP routes from Spring controller annotations, as "POST /payments"."""

from __future__ import annotations

import re

from .files import Tree, line_of, strip_java_comments

_CONTROLLER = re.compile(r"@(?:Rest)?Controller\b")
_CLASS = re.compile(r"\b(?:class|record)\s+\w+")
_MAPPING = re.compile(r"@(Request|Get|Post|Put|Patch|Delete)Mapping\b")
_STRING = re.compile(r'"((?:\\.|[^"\\])*)"')
_METHOD = re.compile(r"(?:RequestMethod\.)?\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
_OTHER_ATTRIBUTE = re.compile(r"\b(?:name|params|headers|consumes|produces|version)\s*=\s*(\{[^}]*\}|[^,)]*)")
_INTERNAL = re.compile(r"^\w+ /(internal|actuator)(/|$)")


def is_internal(route: str) -> bool:
    """/internal/** and /actuator/** are meant for other services or operators, not for clients."""
    return bool(_INTERNAL.match(route))


def find(tree: Tree, java_files: list[str], notes: list[str]) -> tuple[list[str], list[tuple[str, int]]]:
    """Returns the sorted routes and the place of each controller class."""
    routes: set[str] = set()
    places: list[tuple[str, int]] = []
    for rel in java_files:
        text = strip_java_comments(tree.read(rel))
        if re.search(r"\bRouterFunction\b", text):
            notes.append(f"{rel}: functional routes (RouterFunction) are not read.")
        controller = _CONTROLLER.search(text)
        if not controller:
            continue
        places.append((rel, line_of(text, controller.start())))
        routes |= _routes_in(text, controller.start(), rel, notes)
    return sorted(routes, key=lambda r: (r.split(" ", 1)[1], r)), places


def _routes_in(text: str, controller: int, rel: str, notes: list[str]) -> set[str]:
    class_at = _CLASS.search(text, controller)
    class_start = class_at.start() if class_at else controller
    prefixes, routes = [""], set()
    for match in _MAPPING.finditer(text):
        arguments = _arguments(text, match.end())
        methods, paths = _parse(match[1], arguments)
        if paths is None:
            notes.append(
                f"{rel}:{line_of(text, match.start())}: route path is not a plain string, shown as {{?}}."
            )
            paths = ["{?}"]
        if match.start() < class_start:
            prefixes = paths
            continue
        routes |= {f"{m} {_join(prefix, path)}" for m in methods for prefix in prefixes for path in paths}
    return routes


def _arguments(text: str, start: int) -> str:
    """Text between the brackets right after the annotation, or "" when it has none."""
    match = re.compile(r"\s*\(").match(text, start)
    if not match:
        return ""
    depth, in_string, index = 1, False, match.end()
    while index < len(text) and depth:
        char = text[index]
        if in_string and char == "\\":
            index += 1
        elif char == '"':
            in_string = not in_string
        elif not in_string:
            depth += (char == "(") - (char == ")")
        index += 1
    return text[match.end() : index - 1]


def _parse(kind: str, arguments: str) -> tuple[list[str], list[str] | None]:
    paths_part = _OTHER_ATTRIBUTE.sub("", arguments)
    paths = _STRING.findall(paths_part)
    without_strings = _STRING.sub("", paths_part)
    if kind == "Request":
        methods = _METHOD.findall(without_strings) or ["ANY"]
    else:
        methods = [kind.upper()]
    if not paths:
        # Something is left that is not a method list: a constant such as Paths.PAYMENTS.
        rest = re.sub(r"\bmethod\s*=\s*(\{[^}]*\}|[\w.]+)", "", without_strings)
        if re.search(r"\w", re.sub(r"\b(value|path)\s*=", "", rest)):
            return methods, None
        paths = [""]
    return methods, paths


def _join(prefix: str, path: str) -> str:
    joined = "/".join(part.strip("/") for part in (prefix, path) if part.strip("/"))
    return f"/{joined}"
