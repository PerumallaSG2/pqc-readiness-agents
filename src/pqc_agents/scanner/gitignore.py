"""Tells whether a .gitignore file inside the target covers a file.

It knows names, globs, folders, "/" anchors, "**" and "!". Git itself is not asked, so a file that was committed before
the rule was written can't be recognised here.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection


def is_ignored(rel: str, files: Collection[str], read: Callable[[str], str]) -> bool:
    """`rel` and `files` are relative to the target root; `read` returns the text of one of the files."""
    parts = rel.split("/")
    # Git can't re-include a file when one of its folders is ignored, so the folders are checked first.
    for depth in range(1, len(parts) + 1):
        if _matches("/".join(parts[:depth]), depth < len(parts), files, read):
            return True
    return False


def _matches(path: str, is_folder: bool, files: Collection[str], read: Callable[[str], str]) -> bool:
    ignored = False
    folders = path.split("/")[:-1]
    # From the root down: a rule closer to the file, or further down in one file, wins.
    for depth in range(len(folders) + 1):
        base = "".join(f"{folder}/" for folder in folders[:depth])
        if f"{base}.gitignore" not in files:
            continue
        for line in read(f"{base}.gitignore").splitlines():
            rule = line.rstrip()
            if not rule or rule.startswith("#"):
                continue
            negated = rule.startswith("!")
            rule = rule.removeprefix("!").removeprefix("\\")
            if rule.endswith("/") and not is_folder:
                continue
            if _regex(rule.rstrip("/")).fullmatch(path[len(base) :]):
                ignored = not negated
    return ignored


def _regex(rule: str) -> re.Pattern[str]:
    # A rule with a "/" in it counts from its own folder; a bare name matches at any depth.
    prefix = "" if "/" in rule else "(?:.*/)?"
    pieces = re.split(r"(\*\*/|/\*\*$|\*|\?|\[[^\]/]+\])", rule.removeprefix("/"))
    known = {"**/": "(?:.*/)?", "/**": "/.*", "*": "[^/]*", "?": "[^/]"}
    try:
        return re.compile(prefix + "".join(known.get(p) or _literal_or_set(p) for p in pieces))
    except re.error:  # a broken set such as [z-a]; git doesn't match anything with it either
        return re.compile(r"(?!)")


def _literal_or_set(piece: str) -> str:
    if not re.fullmatch(r"\[[^\]/]+\]", piece):
        return re.escape(piece)
    inside = piece[1:-1].replace("\\", "\\\\").replace("[", "\\[").replace("^", "\\^")
    return f"[^{inside[1:]}]" if inside.startswith("!") else f"[{inside}]"
