"""Takes back everything that apply() did to the copy."""

from __future__ import annotations

from pathlib import Path

from ..models import ActionStatus, RemediationResult
from .changes import RECORD_FILE, ChangeError, Record, digest, inside, write_all


def rollback(result: RemediationResult) -> RemediationResult:
    """All or nothing. If a file of the project was edited since, nothing is touched and the details say why.

    A changed file that apply() had added, such as pqc/gateway.json, is no obstacle: it is kept under another name.
    """
    applied = [a for a in result.actions if a.status is ActionStatus.APPLIED]
    if not applied:
        return result
    workdir = Path(result.workdir).resolve()
    try:
        kept, leftovers = _undo(
            workdir, {a.action.id: (a.action.before or "", a.action.after or "") for a in applied}
        )
    except (ChangeError, OSError, ValueError, KeyError, TypeError) as error:
        reason = f"There is no usable {RECORD_FILE}" if not isinstance(error, ChangeError) else str(error)
        return _with(
            result, ActionStatus.APPLIED, f"Not rolled back: {reason}. Nothing was changed.", result.routes
        )
    detail = "Rolled back. The edited files have their original content again (checked by hash)."
    if kept:
        detail += f" You had changed files that were added; your versions are now {', '.join(kept)}."
    if leftovers:
        detail += f" Left in place, because a person's files are still there: {', '.join(leftovers)}."
    return _with(result, ActionStatus.ROLLED_BACK, detail, [])


def _undo(workdir: Path, texts: dict[str, tuple[str, str]]) -> tuple[list[str], list[str]]:
    """Returns the changed files that were kept, and other files that were left in the added folders."""
    record = Record.load(workdir)
    for path, expected in record.current.items():
        file = inside(workdir, path)
        if path in record.added:
            continue  # checked when it is removed
        if not file.is_file() or digest(file.read_bytes()) != expected:
            raise ChangeError(f"{path} was changed after the fix")

    contents: dict[str, str] = {}
    for edit in reversed(record.edits):
        if edit.path in record.added:
            continue  # removed as a whole
        before, after = texts[edit.action_id]
        if edit.path not in contents:
            contents[edit.path] = inside(workdir, edit.path).read_bytes().decode()
        text = contents[edit.path]
        end = edit.offset + len(after)
        if text[edit.offset : end] != after:
            raise ChangeError(f"The change in {edit.path} was not found")
        contents[edit.path] = text[: edit.offset] + before + text[end:]
    originals = {path: text.encode() for path, text in contents.items()}
    for path, content in originals.items():
        if digest(content) != record.original[path]:
            raise ChangeError(f"{path} would not get its original content back")
    write_all(workdir, {path: (content, None) for path, content in originals.items()})

    kept = [_remove_added(workdir, path, record.current[path]) for path in _removable(workdir, record.added)]
    (workdir / RECORD_FILE).unlink()
    kept = [path for path in kept if path]
    return kept, [path for path in _remove_folders(workdir, record.folders) if path not in kept]


def _removable(workdir: Path, added: list[str]) -> list[str]:
    """Everything that was added, except a .gitignore that still keeps someone's private key out of git."""
    return [
        path
        for path in added
        if not (path.endswith("/.gitignore") and any((workdir / path).parent.glob("*.pem")))
    ]


def _remove_added(workdir: Path, path: str, expected: str) -> str | None:
    """Removes the file. If someone changed it, moves it aside instead and returns the new name."""
    file = inside(workdir, path)
    if not file.is_file():
        return None
    if digest(file.read_bytes()) == expected:
        file.unlink()
        return None
    names = (f"{path}.changed{number or ''}" for number in range(1000))
    new_name = next(name for name in names if not (workdir / name).exists())
    file.rename(workdir / new_name)
    return new_name


def _remove_folders(workdir: Path, folders: list[str]) -> list[str]:
    """Removes the folders made for added files. Returns what someone else put there, such as a development key."""
    leftovers = []
    for name in sorted(folders, key=len, reverse=True):
        folder = workdir / name
        if not folder.is_dir():
            continue
        if others := [p for p in folder.iterdir() if p.is_file()]:
            leftovers += sorted(p.relative_to(workdir).as_posix() for p in others)
        elif not any(folder.iterdir()):
            folder.rmdir()
    return leftovers


def _with(result: RemediationResult, status: ActionStatus, detail: str, routes: list) -> RemediationResult:
    actions = [
        a.model_copy(update={"status": status, "detail": detail}) if a.status is ActionStatus.APPLIED else a
        for a in result.actions
    ]
    return result.model_copy(update={"actions": actions, "routes": routes})
