"""Copies the project, so the original is never touched."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

log = logging.getLogger(__name__)

SKIPPED = {".git", "node_modules", ".venv"}


def make(target: Path, workdir: Path) -> None:
    source, copy = target.resolve(), workdir.resolve()
    if not source.is_dir():
        raise ValueError(f"{target} is not a folder")
    if copy == source or copy.is_relative_to(source) or source.is_relative_to(copy):
        raise ValueError(f"The copy ({copy}) must be outside the project ({source})")
    if copy.exists() and (not copy.is_dir() or any(copy.iterdir())):
        raise ValueError(f"{copy} already exists and is not empty")
    existed = copy.exists()
    try:
        copy.mkdir(parents=True, exist_ok=True)
        _copy(source, copy)
    except BaseException:
        shutil.rmtree(copy, ignore_errors=True)
        if existed:
            copy.mkdir(exist_ok=True)
        raise


def _copy(source: Path, copy: Path) -> None:
    links = []
    for folder, dirs, files in os.walk(source, followlinks=False):
        here = Path(folder)
        relative = here.relative_to(source)
        links += [relative / name for name in dirs + files if (here / name).is_symlink()]
        dirs[:] = [d for d in dirs if not (here / d).is_symlink() and not _skip(relative, d)]
        (copy / relative).mkdir(exist_ok=True)
        for name in files:
            path = here / name
            if path.is_symlink() or name in SKIPPED:  # in a git worktree, .git is a file
                continue
            if path.is_file():
                shutil.copy2(path, copy / relative / name)
            else:
                log.warning("not copied, not a regular file: %s", relative / name)
    for link in links:
        _copy_link(source, copy, link)


def _skip(folder: Path, name: str) -> bool:
    # Below src/, "target" can be a normal Java package.
    return name in SKIPPED or (name == "target" and "src" not in folder.parts)


def _copy_link(source: Path, copy: Path, link: Path) -> None:
    """Keeps a relative link that stays inside. Any other link could lead an edit back into the original."""
    goal = Path(os.readlink(source / link))
    if not goal.is_absolute():
        (copy / link).symlink_to(goal)
        if (copy / link).resolve().is_relative_to(copy):
            return
        (copy / link).unlink()
    log.warning("not copied, the link leaves the project: %s", link)
