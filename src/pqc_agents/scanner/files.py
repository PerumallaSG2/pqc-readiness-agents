"""Lists and reads the files of the target, and builds evidence with secrets masked."""

from __future__ import annotations

import os
import re
from collections import Counter
from pathlib import Path

from ..models import Evidence
from .gitignore import is_ignored

SKIP_DIRS = {
    "target", "build", "out", "dist", "node_modules", ".git", ".gradle", ".idea", ".mvn",
    ".venv", "venv", "__pycache__",
}  # fmt: skip
TEST_DIR = re.compile(r"^(test|testFixtures|integrationTest|it)$")
MAX_BYTES = 1_000_000
MAX_SNIPPET = 160

_SECRET_WORD = (
    r"[\w.-]*(?:password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credentials?)"
)
_SECRET_VALUE = re.compile(rf"(?i)({_SECRET_WORD}[\"']?\s*[=:]\s*)([^\s,;&]+|\"[^\"]*\")")
_URL_USER = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")


class Tree:
    """All files that will be scanned. Everything goes through here, so nothing is read twice or by accident."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.files: list[str] = []  # relative, with "/" on every platform
        self.skipped: Counter[str] = Counter()
        self._cache: dict[str, str] = {}
        self._walk()

    def _walk(self) -> None:
        for folder, dirs, names in os.walk(self.root, followlinks=False):
            here = Path(folder).relative_to(self.root)
            dirs[:] = sorted(name for name in dirs if self._keep_dir(here, name))
            for name in sorted(names):
                path = Path(folder, name)
                # A link could point outside the target.
                if path.is_symlink() or not path.is_file():
                    self.skipped["symbolic links and special files"] += 1
                elif path.stat().st_size > MAX_BYTES:
                    self.skipped["files over 1 MB"] += 1
                else:
                    self.files.append((here / name).as_posix())
        self.files.sort()

    def _keep_dir(self, here: Path, name: str) -> bool:
        inside_src = "src" in here.parts
        # Below src/, "build" or "target" can be a normal Java package.
        if name in SKIP_DIRS and not inside_src:
            self.skipped[f"{name}/"] += 1
            return False
        if here.name == "src" and TEST_DIR.match(name):
            self.skipped["test sources (src/test and similar)"] += 1
            return False
        return True

    def read(self, rel: str) -> str:
        if rel not in self._cache:
            self._cache[rel] = (self.root / rel).read_bytes().decode("utf-8", errors="replace")
        return self._cache[rel]

    def matching(self, pattern: str) -> list[str]:
        """Files whose name (without folders) fully matches the regular expression."""
        regex = re.compile(pattern)
        return [rel for rel in self.files if regex.fullmatch(rel.rsplit("/", 1)[-1])]

    def git_ignores(self, rel: str) -> bool:
        return is_ignored(rel, self.files, self.read)

    def line(self, rel: str, number: int) -> str:
        lines = self.read(rel).split("\n")
        return lines[number - 1] if 0 < number <= len(lines) else ""

    def evidence(self, rel: str, line: int) -> Evidence:
        return Evidence(file=rel, line=line, snippet=mask(self.line(rel, line)))


def mask(text: str) -> str:
    text = _URL_USER.sub(r"\1***:***@", text)
    text = _SECRET_VALUE.sub(r"\1***", text)
    text = " ".join(text.split())
    return text if len(text) <= MAX_SNIPPET else text[: MAX_SNIPPET - 3] + "..."


def folder_of(rel: str) -> str:
    return rel.rpartition("/")[0]


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def strip_java_comments(text: str) -> str:
    """Blanks out comments but keeps every offset and line number, so matches still point at the right place."""

    def blank(match: re.Match[str]) -> str:
        found = match[0]
        return found if found[0] in "\"'" else re.sub(r"[^\n]", " ", found)

    # Strings come first in the pattern, so "http://x" is not taken for a comment.
    return re.sub(
        r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*[\s\S]*?\*/', blank, text
    )
