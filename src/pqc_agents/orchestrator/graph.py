"""The agents as one LangGraph workflow:

    scan -> explain -> plan -> [a person approves] -> fix -> verify -> document

The run is saved in SQLite after every step, so approval can come minutes or days later from another terminal.
Monitoring is not a step here, because it never ends. See `pqc-agents monitor`.
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from .. import documenter, remediator, scanner
from ..models import ActionKind, Model, Plan, RemediationResult, ScanReport
from ..scanner.cbom import to_cyclonedx
from .explain import Ask, explain

RUN_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")


class State(TypedDict, total=False):
    target: str
    live: bool
    host: str | None  # where to check live; None means the address found in the config
    before: dict[str, Any]
    notes: dict[str, str]
    model_warning: str | None
    plan: dict[str, Any]
    approved: list[str]
    result: dict[str, Any]
    after: dict[str, Any]
    documents: list[str]


@dataclass(frozen=True)
class RunView:
    """What the command line shows about a run."""

    run_id: str
    folder: Path
    waiting: bool  # True while a person still has to approve
    unfinished: bool  # True if the program was stopped in the middle; see Runner.resume
    state: State

    @property
    def before(self) -> ScanReport:
        return ScanReport.model_validate(self.state["before"])

    @property
    def plan(self) -> Plan:
        return Plan.model_validate(self.state["plan"])

    @property
    def result(self) -> RemediationResult | None:
        return RemediationResult.model_validate(self.state["result"]) if "result" in self.state else None

    @property
    def after(self) -> ScanReport | None:
        return ScanReport.model_validate(self.state["after"]) if "after" in self.state else None


def approvable(plan: Plan) -> set[str]:
    return {a.id for a in plan.actions if a.kind is not ActionKind.MANUAL}


class Runner:
    def __init__(self, runs: Path, ask: Ask | None = None):
        self.runs = runs.resolve()
        self.ask = ask

    # --- commands -------------------------------------------------------------------------------------------------

    def start(self, target: Path, *, live: bool = False, host: str | None = None) -> RunView:
        target = target.resolve()
        if not target.is_dir():
            raise ValueError(f"{target} is not a folder")
        if self.runs == target or target in self.runs.parents:
            raise ValueError("Keep the runs folder outside the scanned project (use --runs)")
        run_id = uuid.uuid4().hex[:8]
        self.folder(run_id).mkdir(parents=True)
        first: State = {"target": str(target), "live": live, "host": host}
        return self._advance(run_id, first)

    def approve(self, run_id: str, approved: set[str]) -> RunView:
        view = self.view(run_id)
        if view.unfinished:
            raise ValueError(f"Run {run_id} was interrupted. Continue it with: pqc-agents resume {run_id}")
        if not view.waiting:
            raise ValueError(f"Run {run_id} is not waiting for approval")
        unknown = approved - approvable(view.plan)
        if unknown:
            raise ValueError(f"Not in this plan: {', '.join(sorted(unknown))}")
        return self._advance(run_id, Command(resume=sorted(approved)))

    def resume(self, run_id: str) -> RunView:
        """Continue a run that was interrupted, with the approval that was already given."""
        if not self.view(run_id).unfinished:
            raise ValueError(f"Run {run_id} was not interrupted")
        return self._advance(run_id, None)

    def recheck(self, run_id: str, host: str | None = None) -> RunView:
        """Scan the changed copy again, this time with live checks, and rewrite the documents."""
        view = self.view(run_id)
        if view.result is None or view.unfinished:
            raise ValueError(f"Run {run_id} has no finished changes yet")
        state = dict(view.state) | {"live": True, "host": host or view.state.get("host")}
        state |= self._verify(state, run_id)
        state |= self._document(state, run_id)
        with self._graph(run_id) as graph:
            graph.update_state(_config(run_id), state, as_node="document")
        return self.view(run_id)

    def rollback(self, run_id: str) -> RunView:
        view = self.view(run_id)
        if view.result is None or view.unfinished:
            raise ValueError(f"Run {run_id} has no finished changes yet")
        state: State = {"result": _dump(remediator.rollback(view.result))}
        merged = dict(view.state) | state
        state |= self._verify(merged, run_id)
        state |= self._document(merged | state, run_id)
        with self._graph(run_id) as graph:
            graph.update_state(_config(run_id), state, as_node="document")
        return self.view(run_id)

    def view(self, run_id: str) -> RunView:
        folder = self.folder(run_id)
        if not (folder / "state.sqlite").is_file():
            raise ValueError(f"No run {run_id} in {self.runs}")
        with self._graph(run_id) as graph:
            snapshot = graph.get_state(_config(run_id))
        waiting = "approve" in snapshot.next and bool(snapshot.interrupts)
        return RunView(run_id, folder, waiting, bool(snapshot.next) and not waiting, snapshot.values)

    def folder(self, run_id: str) -> Path:
        if not RUN_ID.fullmatch(run_id):
            raise ValueError(f"Bad run id {run_id!r}")
        return self.runs / run_id

    # --- workflow -------------------------------------------------------------------------------------------------

    def _advance(self, run_id: str, step: State | Command | None) -> RunView:
        with self._graph(run_id) as graph:
            graph.invoke(step, _config(run_id))
        return self.view(run_id)

    def _graph(self, run_id: str) -> _OpenGraph:
        return _OpenGraph(self.folder(run_id) / "state.sqlite", lambda: self._build(run_id))

    def _build(self, run_id: str) -> StateGraph:
        def step(function: Callable[[State, str], State]) -> Callable[[State], State]:
            return lambda state: function(state, run_id)

        g = StateGraph(State)
        order = {
            "scan": self._scan,
            "explain": self._explain,
            "make_plan": self._plan,  # a step can't share its name with the state key "plan"
            "approve": self._approve,
            "fix": self._fix,
            "verify": self._verify,
            "document": self._document,
        }
        for name, function in order.items():
            g.add_node(name, step(function))
        for a, b in zip([START, *order], [*order, END], strict=True):
            g.add_edge(a, b)
        return g

    def _scan(self, state: State, run_id: str) -> State:
        report = _scan(Path(state["target"]), state)
        self._save(run_id, "scan-before.json", _dump(report))
        self._save(run_id, "cbom-before.json", to_cyclonedx(report))
        return {"before": _dump(report)}

    def _explain(self, state: State, run_id: str) -> State:
        notes, warning = explain(ScanReport.model_validate(state["before"]).findings, self.ask)
        return {"notes": notes, "model_warning": warning}

    def _plan(self, state: State, run_id: str) -> State:
        plan = remediator.plan(ScanReport.model_validate(state["before"]))
        self._save(run_id, "plan.json", _dump(plan))
        return {"plan": _dump(plan)}

    def _approve(self, state: State, run_id: str) -> State:
        plan = Plan.model_validate(state["plan"])
        if not approvable(plan):
            return {"approved": []}
        answer = interrupt({"waiting_for": "approval", "actions": sorted(approvable(plan))})
        return {"approved": sorted(set(answer) & approvable(plan))}

    def _fix(self, state: State, run_id: str) -> State:
        copies = self.folder(run_id) / "fixed"
        if copies.exists():  # left over from an interrupted run, and never recorded as a result
            shutil.rmtree(copies)
        copies.mkdir()
        # Same folder name as the original: a service without a configured name is named after its folder.
        workdir = copies / Path(state["target"]).name
        result = remediator.apply(Plan.model_validate(state["plan"]), set(state["approved"]), workdir)
        self._save(run_id, "result.json", _dump(result))
        return {"result": _dump(result)}

    def _verify(self, state: State, run_id: str) -> State:
        workdir = Path(state["result"]["workdir"])
        report = _scan(workdir, state)
        self._save(run_id, "scan-after.json", _dump(report))
        self._save(run_id, "cbom-after.json", to_cyclonedx(report))
        return {"after": _dump(report)}

    def _document(self, state: State, run_id: str) -> State:
        files = documenter.write(
            ScanReport.model_validate(state["before"]),
            RemediationResult.model_validate(state["result"]),
            ScanReport.model_validate(state["after"]),
            self.folder(run_id) / "report",
        )
        return {"documents": [str(f) for f in files]}

    def _save(self, run_id: str, name: str, data: dict[str, Any]) -> None:
        (self.folder(run_id) / name).write_text(json.dumps(data, indent=2) + "\n")


class _OpenGraph:
    """Opens the saved run, and closes the database file again afterwards."""

    def __init__(self, database: Path, build: Callable[[], StateGraph]):
        self.database, self.build = database, build

    def __enter__(self):
        self.connection = sqlite3.connect(self.database, check_same_thread=False)
        return self.build().compile(checkpointer=SqliteSaver(self.connection))

    def __exit__(self, *_: object) -> None:
        self.connection.close()


def _scan(folder: Path, state: State) -> ScanReport:
    hosts = {}
    if state["live"] and state.get("host"):
        hosts = {e.id: state["host"] for e in scanner.scan(folder).endpoints}
    return scanner.scan(folder, probe=state["live"], hosts=hosts)


def _config(run_id: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": run_id}}


def _dump(model: Model) -> dict[str, Any]:
    return model.model_dump(mode="json")
