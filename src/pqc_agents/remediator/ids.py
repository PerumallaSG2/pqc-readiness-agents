"""Action ids. They are a hash of the content, so an approval belongs to exactly the change that was shown."""

from __future__ import annotations

import hashlib
import json

from ..models import Action, ActionKind


def make(kind: ActionKind, name: str, **content: object) -> str:
    raw = json.dumps([kind, name, content], sort_keys=True, default=str)
    return f"{kind.value.replace('_', '-')}-{hashlib.sha256(raw.encode()).hexdigest()[:10]}"


def edit(path: str, before: str, after: str, **fields: object) -> Action:
    kind = ActionKind.EDIT_FILE
    action_id = make(kind, path, before=before, after=after)
    return Action(id=action_id, kind=kind, path=path, before=before, after=after, **fields)
