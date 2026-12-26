"""Applies the approved actions of a plan to a copy of the project."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Action, ActionKind, ActionStatus, AppliedAction, GatewayRoute, Plan, RemediationResult
from . import gateway_files, workcopy
from .changes import Batch, ChangeError, Record


def apply(plan: Plan, approved: set[str], workdir: Path) -> RemediationResult:
    actions = {a.id: a for a in plan.actions}
    if len(actions) != len(plan.actions):
        raise ValueError("Two actions in this plan have the same id")
    if unknown := set(approved) - set(actions):
        raise ValueError(f"Not in this plan: {', '.join(sorted(unknown))}")

    units = _units(plan.actions)
    target, copy = Path(plan.target).resolve(), Path(workdir).resolve()
    workcopy.make(target, copy)
    run = _Run(copy, set(approved))
    for unit in units:
        run.apply(unit)
    return RemediationResult(
        target=str(target),
        workdir=str(copy),
        actions=[run.done[a.id] for a in plan.actions],
        routes=[_public_part(route) for route in run.routes],
    )


def _units(actions: list[Action]) -> list[list[Action]]:
    """What has to be applied together: a gateway, the edits for its endpoint, and the edits it names.

    Two gateways that depend on the same edit form one unit with it. Applying the edit for one of them would close the
    port of the other without a replacement.
    """
    by_id = {a.id: a for a in actions}
    unit_of = {a.id: {a.id} for a in actions}
    for gateway in (a for a in actions if a.kind is ActionKind.GATEWAY):
        needed = _requires(gateway)
        if missing := set(needed) - set(by_id):
            raise ValueError(
                f"{gateway.id} needs actions that are not in this plan: {', '.join(sorted(missing))}"
            )
        same_endpoint = [
            a.id
            for a in actions
            if a.kind is not ActionKind.MANUAL
            and gateway.endpoint_id
            and a.endpoint_id == gateway.endpoint_id
        ]
        joined = set().union(*(unit_of[i] for i in [gateway.id, *needed, *same_endpoint]))
        for member in joined:
            unit_of[member] = joined
    units = {id(members): members for members in unit_of.values()}
    return [[a for a in actions if a.id in members] for members in units.values()]


class _Run:
    def __init__(self, workdir: Path, approved: set[str]):
        self.workdir = workdir
        self.approved = approved
        self.record = Record()
        # As in gateway.json. GatewayRoute has no field for block_paths, so the full form is kept here.
        self.routes: list[dict[str, object]] = []
        self.done: dict[str, AppliedAction] = {}

    def apply(self, unit: list[Action]) -> None:
        if unit[0].kind is ActionKind.MANUAL:
            self._finish(unit[0], ActionStatus.MANUAL, "Has to be done by a person.")
            return
        rejected = [a for a in unit if a.id not in self.approved]
        for action in rejected:
            self._finish(action, ActionStatus.REJECTED, "Not approved.")
        wanted = [a for a in unit if a.id in self.approved]
        if rejected and wanted:
            for action in wanted:
                self._finish(action, ActionStatus.FAILED, _alone(action, rejected))
            return
        if wanted:
            self._apply_together(wanted)

    def _apply_together(self, unit: list[Action]) -> None:
        batch = Batch(self.workdir, self.record)
        routes = list(self.routes)
        diffs: dict[str, str] = {}
        current = unit[0]
        try:
            for current in unit:
                diffs[current.id] = self._prepare(current, batch, routes)
            batch.write()
        except ChangeError as error:
            for action in unit:
                if action is current:
                    self._finish(action, ActionStatus.FAILED, f"{error}. Nothing was changed.")
                else:
                    detail = f'Not applied, because "{current.title}" failed and only makes sense together with this.'
                    self._finish(action, ActionStatus.FAILED, detail)
            return
        self.routes = routes
        for action in unit:
            self._finish(action, ActionStatus.APPLIED, self._note(action), diffs[action.id])

    def _prepare(self, action: Action, batch: Batch, routes: list[dict[str, object]]) -> str:
        if action.kind is ActionKind.EDIT_FILE:
            return batch.edit(action.id, action.path or "", action.before or "", action.after or "")
        if action.kind is ActionKind.ADD_FILE:
            return batch.add(action.path or "", action.after or "")
        routes.append(_route(action))
        diff = batch.add(gateway_files.CONFIG, gateway_files.config(routes))
        for path, (content, mode) in gateway_files.STATIC.items():
            if path not in self.record.added:
                diff += batch.add(path, content, mode)
        return diff

    def _note(self, action: Action) -> str:
        if action.kind is not ActionKind.GATEWAY:
            return "Takes effect after a restart."
        return f"Written to {gateway_files.CONFIG}. Not running yet: see {gateway_files.FOLDER}/START-GATEWAY.md."

    def _finish(self, action: Action, status: ActionStatus, detail: str, diff: str = "") -> None:
        self.done[action.id] = AppliedAction(action=action, status=status, detail=detail, diff=diff)


def _route(action: Action) -> dict[str, object]:
    try:
        route = json.loads(action.after or "")
        route.pop(gateway_files.REQUIRES, None)
        _public_part(route)
    except (ValueError, AttributeError, TypeError):
        raise ChangeError("The gateway route in this action is not valid") from None
    return route


def _requires(action: Action) -> list[str]:
    """Ids of the edits that a gateway action names."""
    try:
        return list(json.loads(action.after or "").get(gateway_files.REQUIRES, []))
    except (ValueError, AttributeError, TypeError):
        return []  # reported when the action is applied


def _public_part(route: dict[str, object]) -> GatewayRoute:
    return GatewayRoute(**{k: v for k, v in route.items() if k != "block_paths"})


def _alone(action: Action, rejected: list[Action]) -> str:
    missing = " and ".join(f'"{a.title}"' for a in rejected)
    if action.kind is ActionKind.GATEWAY:
        why = "the service's open port would let clients go around the gateway"
    else:
        why = "other machines could no longer reach the service at all"
    return f"Approved, but not applied: it belongs together with {missing}, which was not approved. Alone, {why}."
