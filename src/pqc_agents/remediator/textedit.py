"""Small text edits that can be found again: the replaced text must appear exactly once in the file."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Edit:
    before: str
    after: str


def read_text(root: Path, relative: str) -> str | None:
    """The file as it is, with its own line endings. None when it is outside the project, missing or not UTF-8."""
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        return None
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return None


def split_lines(text: str) -> list[str]:
    """Lines with their endings. str.splitlines would also split on characters that editors don't treat as one."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def replace_line(text: str, number: int, new: str) -> Edit | None:
    """Replaces one line (counted from 0) with `new`, which may hold several lines joined by "\\n"."""
    lines = split_lines(text)
    if not 0 <= number < len(lines):
        return None
    body = lines[number].rstrip("\r\n")
    ending = "\r\n" if lines[number].endswith("\r\n") else "\n"
    return _with_context(lines, number, body, new.replace("\n", ending))


def replace_span(text: str, start: int, end: int, new: str) -> Edit | None:
    """Replaces text[start:end], with as little around it as needed to be unique."""
    line_starts = [0, *(m.end() for m in re.finditer("\n", text))]
    line_ends = [*(m.start() for m in re.finditer("\n", text)), len(text)]
    lefts = [start, *(i for i in reversed(line_starts) if i < start)]
    rights = [end, *(i for i in line_ends if i > end)]
    for left, right in [*((left, end) for left in lefts), *((0, right) for right in rights)]:
        before = text[left:right]
        if before and text.count(before) == 1:
            return Edit(before, text[left:start] + new + text[end:right])
    return None


def _with_context(lines: list[str], number: int, body: str, new: str) -> Edit | None:
    """Adds lines above, then below, until the text is unique in the file."""
    text = "".join(lines)
    rest = lines[number][len(body) :]
    for extra in range(len(lines)):
        above = "".join(lines[max(0, number - extra) : number])
        below = "".join(lines[number + 1 : number + 1 + max(0, extra - number)])
        tail = rest + below if below else ""
        before = above + body + tail
        if before and text.count(before) == 1:
            return Edit(before, above + new + tail)
    return None
