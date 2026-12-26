"""Adds the hybrid group to an existing nginx ssl_ecdh_curve line."""

from __future__ import annotations

import re

from .textedit import Edit, replace_line, split_lines

HYBRID = "X25519MLKEM768"
_DIRECTIVE = re.compile(r"^(\s*ssl_ecdh_curve\s+)([\w:.-]+)(\s*;.*)$")


def add_hybrid_group(text: str, line_number: int) -> Edit | None:
    """`line_number` counts from 1, as in the scan evidence."""
    lines = split_lines(text)
    if not 0 < line_number <= len(lines):
        return None
    match = _DIRECTIVE.match(lines[line_number - 1].rstrip("\r\n"))
    if not match or "MLKEM" in match[2].upper() or match[2] == "auto":
        return None
    return replace_line(text, line_number - 1, f"{match[1]}{HYBRID}:{match[2]}{match[3]}")
