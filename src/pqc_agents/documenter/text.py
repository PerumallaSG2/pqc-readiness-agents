"""Small helpers that keep text from the scanned project from breaking the report."""

from __future__ import annotations

import re

_SECRET_WORD = r"(?:password|passwd|pwd|secret|token|api[-_.]?key|access[-_.]?key|private[-_.]?key)"
_SECRET_NAME = rf"[\w.\-]*{_SECRET_WORD}"
MASK = "****"

# "${DB_PASSWORD:local-default}" keeps the name and hides the default.
_DEFAULT = re.compile(rf"(?i)(\$\{{{_SECRET_NAME}:)[^}}]+(\}})")
_QUOTED = re.compile(rf"(?i)({_SECRET_NAME}[\"']?\s*[:=]\s*)([\"'])(?!\$\{{[^}}]*\}}\2)(.+?)\2")
_FLAG = re.compile(rf"(?i)((?<!\S)-{{1,2}}{_SECRET_NAME}=)(?!\$\{{)[^\s\"']+")
_XML = re.compile(rf"(?i)(<({_SECRET_NAME})>)(?!\$\{{)[^<]+(</\2>)")
# A whole line of YAML, .properties or .env, also inside a diff.
_LINE = re.compile(
    rf"(?im)^([+\- ]?[ \t]*(?:-[ \t]+)?(?:export[ \t]+|ENV[ \t]+)?{_SECRET_NAME}[ \t]*([:=])[ \t]*)(\S.*?)[ \t]*$"
)
_PLACEHOLDER = re.compile(r"\$\{[^}]*\}")
_PATH = re.compile(r"(?:\.{0,2}/|file:|classpath:)\S+")
_URL_LOGIN = re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)")
_BEARER = re.compile(r"(?i)(\bBearer\s+)[\w.~+/=\-]{8,}")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PEM_KEY = re.compile(
    r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL
)


def mask_secrets(text: str) -> str:
    """Diffs carry unchanged lines around an edit, and those can hold passwords."""
    text = _PEM_KEY.sub(rf"\1 {MASK} \2", text)
    text = _DEFAULT.sub(rf"\1{MASK}\2", text)
    text = _QUOTED.sub(rf"\1\2{MASK}\2", text)
    text = _FLAG.sub(rf"\1{MASK}", text)
    text = _XML.sub(rf"\1{MASK}\3", text)
    text = _LINE.sub(_mask_line, text)
    text = _URL_LOGIN.sub(rf"\1{MASK}\3", text)
    text = _BEARER.sub(rf"\1{MASK}", text)
    return _AWS_KEY.sub(MASK, text)


def _mask_line(match: re.Match[str]) -> str:
    name, separator, value = match.groups()
    is_code = separator == "=" and ("(" in value or value.endswith(";"))
    is_key_file = "key" in name.lower() and _PATH.fullmatch(value)
    if is_code or is_key_file or _PLACEHOLDER.fullmatch(value) or MASK in value:
        return match[0]
    return name + MASK


def inline(text: object) -> str:
    """One line of plain text: no line breaks, no HTML, no table or emphasis characters taking effect."""
    flat = " ".join(mask_secrets(str(text)).split())
    flat = flat.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\|*\[\]])", r"\\\1", flat)


def code(text: object) -> str:
    """Inline code. Falls back to escaped text for a pipe, which would split a table row even inside code."""
    flat = " ".join(mask_secrets(str(text)).split())
    if not flat:
        return ""
    if "|" in flat:
        return inline(flat).replace("`", "\\`")
    ticks = "`" * (_longest_run(flat) + 1)
    pad = " " if flat.startswith("`") or flat.endswith("`") else ""
    return f"{ticks}{pad}{flat}{pad}{ticks}"


def fence(text: str, language: str = "") -> str:
    marks = "`" * max(3, _longest_run(text) + 1)
    return f"{marks}{language}\n{text.rstrip(chr(10))}\n{marks}"


def table(header: list[str], rows: list[list[str]]) -> str:
    """Cells must already be passed through inline() or code()."""
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines)


def _longest_run(text: str) -> int:
    return max((len(run) for run in re.findall(r"`+", text)), default=0)
