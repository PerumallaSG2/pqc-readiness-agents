"""The workflow itself, with stand-ins for the agents so these tests stay fast and exact."""

from pathlib import Path

import pytest

from pqc_agents.models import (
    Action,
    ActionKind,
    ActionStatus,
    AppliedAction,
    Finding,
    Plan,
    RemediationResult,
    Risk,
    ScanReport,
    Severity,
)
from pqc_agents.orchestrator import Runner, graph

FIX = Action(id="fix-1", kind=ActionKind.EDIT_FILE, title="t", reason="r", finding_ids=["f1"], path="a", before="x",
             after="y")
FIX2 = FIX.model_copy(update={"id": "fix-2"})
HAND = Action(id="hand-1", kind=ActionKind.MANUAL, title="t", reason="r", finding_ids=["f1"])


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def scan(target, probe=False, hosts=None):
        seen.append(("scan", Path(target).name, probe))
        return ScanReport(target=str(target), findings=[
            Finding(id="f1", rule="r", title="t", risk=Risk.PLAINTEXT, severity=Severity.HIGH, why="w", recommendation="r")
        ])

    def apply(plan, approved, workdir):
        seen.append(("apply", sorted(approved)))
        workdir.mkdir()
        status = {True: ActionStatus.APPLIED, False: ActionStatus.REJECTED}
        return RemediationResult(target=plan.target, workdir=str(workdir),
                                 actions=[AppliedAction(action=a, status=status[a.id in approved]) for a in plan.actions])

    def write(before, result, after, out):
        seen.append(("document",))
        out.mkdir(exist_ok=True)
        (out / "CHANGES.md").write_text("ok")
        return [out / "CHANGES.md"]

    monkeypatch.setattr(graph.scanner, "scan", scan)
    monkeypatch.setattr(graph.remediator, "plan", lambda r: Plan(target=r.target, actions=[FIX, FIX2, HAND]))
    monkeypatch.setattr(graph.remediator, "apply", apply)
    monkeypatch.setattr(graph.documenter, "write", write)
    monkeypatch.setattr(graph, "to_cyclonedx", lambda r: {"bomFormat": "CycloneDX"})
    return seen


@pytest.fixture
def target(tmp_path):
    folder = tmp_path / "service"
    folder.mkdir()
    return folder


def test_nothing_is_changed_before_a_person_approves(calls, target, tmp_path):
    view = Runner(tmp_path / "runs").start(target)
    assert view.waiting and view.result is None
    assert [c[0] for c in calls] == ["scan"]


def test_approval_works_from_a_new_process_and_applies_only_what_was_approved(calls, target, tmp_path):
    run_id = Runner(tmp_path / "runs").start(target).run_id
    view = Runner(tmp_path / "runs").approve(run_id, {"fix-2"})
    assert not view.waiting
    assert ("apply", ["fix-2"]) in calls
    assert [c for c in calls if c[0] == "scan"] == [("scan", "service", False), ("scan", "service", False)]
    assert (view.folder / "report" / "CHANGES.md").is_file()


def test_approving_nothing_is_a_valid_answer(calls, target, tmp_path):
    runner = Runner(tmp_path / "runs")
    view = runner.approve(runner.start(target).run_id, set())
    assert not view.waiting and ("apply", []) in calls


@pytest.mark.parametrize("bad", ["nope", "hand-1"])
def test_ids_outside_the_plan_and_manual_actions_cannot_be_approved(calls, target, tmp_path, bad):
    runner = Runner(tmp_path / "runs")
    run_id = runner.start(target).run_id
    with pytest.raises(ValueError, match="Not in this plan"):
        runner.approve(run_id, {bad})
    assert runner.view(run_id).waiting


def test_a_run_cannot_be_approved_twice(calls, target, tmp_path):
    runner = Runner(tmp_path / "runs")
    run_id = runner.start(target).run_id
    runner.approve(run_id, {"fix-1"})
    with pytest.raises(ValueError, match="not waiting"):
        runner.approve(run_id, {"fix-1"})


def test_a_plan_with_only_manual_work_does_not_wait(calls, target, tmp_path, monkeypatch):
    monkeypatch.setattr(graph.remediator, "plan", lambda r: Plan(target=r.target, actions=[HAND]))
    assert not Runner(tmp_path / "runs").start(target).waiting


def test_recheck_scans_the_changed_copy_live(calls, target, tmp_path):
    runner = Runner(tmp_path / "runs")
    run_id = runner.start(target).run_id
    runner.approve(run_id, {"fix-1"})
    runner.recheck(run_id)
    assert [c for c in calls if c[0] == "scan"][-1] == ("scan", "service", True)
    assert not runner.view(run_id).waiting


def test_run_ids_cannot_leave_the_runs_folder(tmp_path):
    for bad in ("../x", "/etc", "", "A" * 99):
        with pytest.raises(ValueError):
            Runner(tmp_path).view(bad)


def test_the_runs_folder_must_be_outside_the_target(calls, target):
    with pytest.raises(ValueError, match="outside"):
        Runner(target / "runs").start(target)


def test_a_host_is_used_for_every_endpoint(calls, target, tmp_path, monkeypatch):
    from pqc_agents.models import Endpoint, Exposure, Protocol

    asked = []

    def scan(folder, probe=False, hosts=None):
        asked.append((probe, hosts))
        found = [Endpoint(id=i, service="s", port=1, protocol=Protocol.HTTP, exposure=Exposure.PUBLIC) for i in ("a", "b")]
        return ScanReport(target=str(folder), endpoints=found)

    monkeypatch.setattr(graph.scanner, "scan", scan)
    Runner(tmp_path / "runs").start(target, live=True, host="192.0.2.7")
    assert asked[-1] == (True, {"a": "192.0.2.7", "b": "192.0.2.7"})


def test_an_interrupted_fix_can_be_resumed_with_the_same_approval(calls, target, tmp_path, monkeypatch):
    runner = Runner(tmp_path / "runs")
    run_id = runner.start(target).run_id
    apply = graph.remediator.apply

    def crash(plan, approved, workdir):
        apply(plan, approved, workdir)
        raise KeyboardInterrupt

    monkeypatch.setattr(graph.remediator, "apply", crash)
    with pytest.raises(KeyboardInterrupt):
        runner.approve(run_id, {"fix-2"})
    monkeypatch.setattr(graph.remediator, "apply", apply)

    assert runner.view(run_id).unfinished
    with pytest.raises(ValueError, match="resume"):
        runner.approve(run_id, {"fix-1"})
    view = Runner(tmp_path / "runs").resume(run_id)
    assert not view.unfinished and view.state["approved"] == ["fix-2"]
    with pytest.raises(ValueError, match="not interrupted"):
        runner.resume(run_id)
