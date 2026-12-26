"""Writes changes into the copy and remembers what is needed to undo them.

The record holds hashes and positions, no file contents, because edited files can contain passwords.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .textedit import split_lines

RECORD_FILE = ".pqc-changes.json"


class ChangeError(Exception):
    """The change can't be made. Nothing was written."""


@dataclass
class EditRecord:
    action_id: str
    path: str
    offset: int  # where the new text starts


@dataclass
class Record:
    # path -> hash: `original` before the first edit, `current` after the last change (edited and added files)
    original: dict[str, str] = field(default_factory=dict)
    current: dict[str, str] = field(default_factory=dict)
    edits: list[EditRecord] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    folders: list[str] = field(default_factory=list)  # made for the added files

    def save(self, workdir: Path) -> None:
        (workdir / RECORD_FILE).write_text(json.dumps(asdict(self), indent=2) + "\n", encoding="utf-8")

    @staticmethod
    def load(workdir: Path) -> Record:
        data = json.loads((workdir / RECORD_FILE).read_text(encoding="utf-8"))
        edits = [EditRecord(**e) for e in data.pop("edits")]
        return Record(**data, edits=edits)


@dataclass
class Batch:
    """The changes of actions that belong together. Prepared in memory first, then written all or not at all."""

    workdir: Path  # already resolved
    record: Record
    # path -> new content, and the mode if the file is new
    files: dict[str, tuple[bytes, int | None]] = field(default_factory=dict)
    edits: list[EditRecord] = field(default_factory=list)

    def edit(self, action_id: str, path: str, before: str, after: str) -> str:
        """Returns the diff."""
        if not before:
            raise ChangeError("The text to replace is empty")
        # The real path, so a link inside the copy and the file it points to count as one.
        path = inside(self.workdir, path).relative_to(self.workdir).as_posix()
        old = self._read(path)
        count = old.count(before)
        if count != 1:
            raise ChangeError(
                f"The text to replace was found {count} times in {path}; it must be there exactly once"
            )
        new = old.replace(before, after)
        self.files[path] = (new.encode(), None)
        self.edits.append(EditRecord(action_id, path, old.index(before)))
        return diff(path, old, new)

    def add(self, path: str, content: str, mode: int = 0o644) -> str:
        """Adds a new file, or replaces one that an earlier action of the same run added. Returns the diff."""
        file = inside(self.workdir, path)
        old = None
        if path in self.record.added:
            old = file.read_bytes().decode()
        elif file.exists() or file.is_symlink():
            raise ChangeError(f"{path} already exists")
        self.files[path] = (content.encode(), mode)
        return diff(path, old, content)

    def write(self) -> None:
        old = {
            path: digest(file.read_bytes()) for path in self.files if (file := self.workdir / path).exists()
        }
        folders = {p for path in self.files for p in Path(path).parents if not (self.workdir / p).exists()}
        write_all(self.workdir, self.files)
        edited = {e.path for e in self.edits}
        for path, (content, _) in self.files.items():
            if path in edited and path not in self.record.added:
                self.record.original.setdefault(path, old[path])
            elif path not in self.record.added:
                self.record.added.append(path)
            self.record.current[path] = digest(content)
        self.record.edits += self.edits
        self.record.folders += sorted(p.as_posix() for p in folders)
        self.record.save(self.workdir)

    def _read(self, path: str) -> str:
        if path in self.files:
            return self.files[path][0].decode()
        file = inside(self.workdir, path)
        if not file.is_file():
            raise ChangeError(f"{path} does not exist")
        try:
            return file.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            raise ChangeError(f"{path} is not UTF-8 text") from None


def write_all(workdir: Path, files: dict[str, tuple[bytes, int | None]]) -> None:
    """Writes every file, or puts back the ones already written."""
    before = {path: file.read_bytes() if (file := workdir / path).exists() else None for path in files}
    try:
        for path, (content, mode) in files.items():
            _write(workdir / path, content, mode)
    except OSError as error:
        for path, content in before.items():
            if content is None:
                (workdir / path).unlink(missing_ok=True)
            elif (workdir / path).read_bytes() != content:
                _write(workdir / path, content, None)
        raise ChangeError(f"Could not write: {error}") from error


def inside(workdir: Path, path: str) -> Path:
    """The real location of a path from a plan. Refuses to leave the copy, also through a link."""
    root = workdir.resolve()
    file = root / path
    if (
        not path
        or Path(path).is_absolute()
        or ".." in Path(path).parts
        or not file.resolve().is_relative_to(root)
    ):
        raise ChangeError(f"{path!r} is outside the copy")
    if file.resolve() in (root, root / RECORD_FILE):
        raise ChangeError(f"{path!r} can't be changed")
    return file.resolve() if file.exists() else file


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def diff(path: str, old: str | None, new: str) -> str:
    """A unified diff that `patch -p1` understands."""
    lines = difflib.unified_diff(
        split_lines(old or ""), split_lines(new), f"a/{path}" if old is not None else "/dev/null", f"b/{path}"
    )
    return "".join(
        line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n" for line in lines
    )


def _write(file: Path, content: bytes, mode: int | None) -> None:
    """Replaces the file in one step, so a crash never leaves half a file."""
    file.parent.mkdir(parents=True, exist_ok=True)
    temporary = file.with_name(f".{file.name}.pqc-tmp")
    try:
        temporary.write_bytes(content)
        temporary.chmod(mode if mode is not None else file.stat().st_mode & 0o7777)
        os.replace(temporary, file)
    finally:
        temporary.unlink(missing_ok=True)
