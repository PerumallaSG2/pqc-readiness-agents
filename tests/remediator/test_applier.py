import os
import subprocess
from pathlib import Path

import pytest

from pqc_agents.models import Action, ActionKind, ActionStatus, Plan
from pqc_agents.remediator import apply, changes, plan, rollback

API_CONFIG = "api/src/main/resources/application.properties"
COMPOSE_FILE = "infra/docker-compose.yml"
A, R, F, M = ActionStatus.APPLIED, ActionStatus.REJECTED, ActionStatus.FAILED, ActionStatus.MANUAL


def snapshot(root):
    return {
        p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mode)
        for p in root.rglob("*")
        if p.is_file()
    }


def everything(a_plan):
    return {a.id for a in a_plan.actions if a.kind is not ActionKind.MANUAL}


def edit(path="f.txt", before="a", after="b", action_id="e1", endpoint_id=None):
    return Action(id=action_id, kind=ActionKind.EDIT_FILE, title=action_id, reason="", finding_ids=[], path=path,
                  before=before, after=after, endpoint_id=endpoint_id)  # fmt: skip


def small(tmp_path, *actions, text="a"):
    root = tmp_path / "small"
    root.mkdir()
    (root / "f.txt").write_text(text)
    return root, Plan(target=str(root), actions=list(actions))


def test_approved_changes_go_into_the_copy_only(scan, project, tmp_path):
    original, a_plan = snapshot(project), plan(scan)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    copy = Path(result.workdir)
    assert snapshot(project) == original
    assert [a.status for a in result.actions] == [A] * 7 + [M] * 2
    assert [a.action.id for a in result.actions] == [a.id for a in a_plan.actions]
    assert "server.port=8081\nserver.address=${SERVER_ADDRESS:127.0.0.1}\n" in (copy / API_CONFIG).read_text()
    assert (copy / COMPOSE_FILE).read_text().count('"127.0.0.1:') == 3
    assert {r.endpoint_id: r.listen for r in result.routes} == {
        "api:8081": "0.0.0.0:8481",
        "ledger:8083": "0.0.0.0:8483",
    }


def test_what_is_copied(scan, tmp_path):
    copy = tmp_path / "copy"
    apply(plan(scan), set(), copy)
    assert (
        not (copy / ".git").exists()
        and not (copy / "api/target").exists()
        and not (copy / "ui/node_modules").exists()
    )
    assert (copy / "api/src/main/java/com/example/target/Goal.java").is_file()  # a package, not build output


def test_diffs_are_what_patch_expects(scan, project, tmp_path):
    a_plan = plan(scan)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    patched = tmp_path / "patched"
    apply(Plan(target=str(project)), set(), patched)
    for action in result.actions:
        if action.diff:
            subprocess.run(["patch", "-p1", "-s", "-d", patched], input=action.diff, text=True, check=True)
    changed = {k: v[0] for k, v in snapshot(tmp_path / "copy").items() if k != changes.RECORD_FILE}
    assert {k: v[0] for k, v in snapshot(patched).items()} == changed


def test_diff_without_a_newline_at_the_end():
    assert changes.diff("f", "a", "b") == (
        "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n"
    )


def test_nothing_approved(scan, project, tmp_path):
    result = apply(plan(scan), set(), tmp_path / "copy")
    assert {a.status for a in result.actions} == {R, M} and result.routes == []
    assert (tmp_path / "copy" / API_CONFIG).read_text() == (project / API_CONFIG).read_text()
    assert not (tmp_path / "copy/pqc").exists()


@pytest.mark.parametrize("approved_kind", [ActionKind.GATEWAY, ActionKind.EDIT_FILE])
def test_a_gateway_and_its_edit_are_applied_together_or_not_at_all(scan, tmp_path, approved_kind):
    a_plan = plan(scan)
    approved = {a.id for a in a_plan.actions if a.endpoint_id == "api:8081" and a.kind is approved_kind}
    result = apply(a_plan, approved, tmp_path / "copy")
    pair = {a.action.kind: a for a in result.actions if a.action.endpoint_id == "api:8081"}
    applied = pair.pop(approved_kind)
    assert applied.status is F and "was not approved" in applied.detail
    assert [a.status for a in pair.values()] == [R]
    assert result.routes == [] and not (tmp_path / "copy/pqc").exists()
    assert "server.address" not in (tmp_path / "copy" / API_CONFIG).read_text()


def test_a_failed_edit_takes_its_gateway_with_it_and_leaves_the_rest_alone(scan, project, tmp_path):
    a_plan = plan(scan)
    (project / API_CONFIG).write_text("server.port=9999\n")  # changed between plan and approval
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    pair = [a for a in result.actions if a.action.endpoint_id == "api:8081"]
    assert [a.status for a in pair] == [F, F]
    assert "failed" in pair[0].detail and "found 0 times" in pair[1].detail
    assert [r.endpoint_id for r in result.routes] == ["ledger:8083"]
    assert "8081" not in (tmp_path / "copy/pqc/gateway.json").read_text()


@pytest.mark.parametrize(("text", "count"), [("x", 0), ("aa", 2)])
def test_the_text_must_be_there_exactly_once(tmp_path, text, count):
    _, a_plan = small(tmp_path, edit(), text=text)
    result = apply(a_plan, {"e1"}, tmp_path / "copy")
    assert result.actions[0].status is F and f"found {count} times" in result.actions[0].detail
    assert (tmp_path / "copy/f.txt").read_text() == text


@pytest.mark.parametrize(
    "path", ["../outside.txt", "/etc/hostname", "x/../../outside.txt", "", ".", "missing.txt"]
)
def test_paths_must_stay_inside(tmp_path, path):
    (tmp_path / "outside.txt").write_text("a")
    _, a_plan = small(tmp_path, edit(path))
    assert apply(a_plan, {"e1"}, tmp_path / "copy").actions[0].status is F
    assert (tmp_path / "outside.txt").read_text() == "a"


def test_links_cannot_lead_an_edit_out_of_the_copy(tmp_path):
    root, a_plan = small(tmp_path, edit("absolute.txt", action_id="e1"), edit("up.txt", action_id="e2"),
                         edit("inside.txt", action_id="e3"), edit("folder/f.txt", action_id="e4"))  # fmt: skip
    (tmp_path / "outside").mkdir()
    for file in (tmp_path / "outside.txt", tmp_path / "outside/f.txt"):
        file.write_text("a")
    (root / "absolute.txt").symlink_to(root / "f.txt")  # would lead from the copy back into the original
    (root / "up.txt").symlink_to("../outside.txt")
    (root / "folder").symlink_to(tmp_path / "outside")
    (root / "inside.txt").symlink_to("f.txt")
    result = apply(a_plan, {"e1", "e2", "e3", "e4"}, tmp_path / "copy")
    assert [a.status for a in result.actions] == [F, F, A, F]
    assert (tmp_path / "copy/f.txt").read_text() == "b"
    originals = [root / "f.txt", tmp_path / "outside.txt", tmp_path / "outside/f.txt"]
    assert [f.read_text() for f in originals] == ["a"] * 3
    assert rollback(result).actions[2].status is ActionStatus.ROLLED_BACK
    assert (tmp_path / "copy/f.txt").read_text() == "a"


def test_where_the_copy_may_not_go(scan, project, tmp_path):
    a_plan = plan(scan)
    (tmp_path / "full").mkdir()
    (tmp_path / "full/file").write_text("keep")
    (tmp_path / "link").symlink_to(project)
    for bad in (
        project,
        project / "copy",
        tmp_path,
        tmp_path / "full",
        tmp_path / "link",
        tmp_path / "link/sub",
    ):
        with pytest.raises(ValueError):
            apply(a_plan, set(), bad)
    assert (tmp_path / "full/file").read_text() == "keep"
    (tmp_path / "empty").mkdir()
    apply(a_plan, set(), tmp_path / "empty")


def test_unknown_and_repeated_ids(tmp_path):
    _, a_plan = small(tmp_path, edit())
    with pytest.raises(ValueError, match="Not in this plan: nope"):
        apply(a_plan, {"nope"}, tmp_path / "copy")
    with pytest.raises(ValueError, match="same id"):
        apply(Plan(target=a_plan.target, actions=[edit(), edit()]), set(), tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_a_write_error_leaves_no_half_change(tmp_path, monkeypatch):
    first, second = edit(endpoint_id="x"), edit("g.txt", action_id="e2", endpoint_id="x")
    gateway = Action(id="g", kind=ActionKind.GATEWAY, title="g", reason="", finding_ids=[], endpoint_id="x",
                     after='{"endpoint_id": "x", "listen": "0.0.0.0:1", "upstream": "http://127.0.0.1:2"}')  # fmt: skip
    root, a_plan = small(tmp_path, first, second, gateway)
    (root / "g.txt").write_text("a")
    real, calls = os.replace, []

    def fails_the_third_time(source, target):
        calls.append(target)
        if len(calls) == 3:
            raise OSError("disk full")
        real(source, target)

    monkeypatch.setattr(changes.os, "replace", fails_the_third_time)
    result = apply(a_plan, {"e1", "e2", "g"}, tmp_path / "copy")
    assert [a.status for a in result.actions] == [F] * 3
    assert {k: v[0] for k, v in snapshot(tmp_path / "copy").items()} == {"f.txt": b"a", "g.txt": b"a"}


def test_an_existing_file_is_never_overwritten(tmp_path):
    new = Action(
        id="n", kind=ActionKind.ADD_FILE, title="", reason="", finding_ids=[], path="f.txt", after="new"
    )
    _, a_plan = small(tmp_path, new)
    result = apply(a_plan, {"n"}, tmp_path / "copy")
    assert result.actions[0].status is F and "already exists" in result.actions[0].detail


def test_rollback_gives_the_original_content_back(scan, project, tmp_path):
    a_plan = plan(scan)
    untouched = tmp_path / "untouched"
    apply(a_plan, set(), untouched)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    undone = rollback(result)
    assert [a.status for a in undone.actions] == [ActionStatus.ROLLED_BACK] * 7 + [M] * 2
    assert undone.routes == [] and all(a.diff for a in undone.actions[:7])
    assert snapshot(tmp_path / "copy") == snapshot(untouched)
    assert not (tmp_path / "copy/pqc").exists()
    assert rollback(undone) == undone


def test_rollback_keeps_edits_made_afterwards(scan, tmp_path):
    a_plan = plan(scan)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    file = tmp_path / "copy" / API_CONFIG
    file.write_text(file.read_text() + "new.setting=1\n")
    before = snapshot(tmp_path / "copy")
    undone = rollback(result)
    assert (
        undone.actions[0].status is A
        and f"{API_CONFIG} was changed after the fix" in undone.actions[0].detail
    )
    assert undone.routes == result.routes and snapshot(tmp_path / "copy") == before


def test_rollback_leaves_a_generated_key_and_says_so(scan, tmp_path):
    a_plan = plan(scan)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    (tmp_path / "copy/pqc/dev-key.pem").write_text("x")
    assert "pqc/dev-key.pem" in rollback(result).actions[0].detail
    # .gitignore stays as well: it keeps the key out of git.
    assert {p.name for p in (tmp_path / "copy/pqc").iterdir()} == {".gitignore", "dev-key.pem"}


def test_rollback_after_changing_the_gateway_configuration(scan, project, tmp_path):
    """The guide tells people to set their own certificate in gateway.json. That must not block a rollback."""
    a_plan = plan(scan)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    config = tmp_path / "copy/pqc/gateway.json"
    changed = config.read_text().replace("dev-cert.pem", "/etc/tls/real.pem")
    config.write_text(changed)
    (config.parent / "gateway.json.changed").write_text("from an earlier rollback")
    undone = rollback(result)
    assert undone.actions[0].status is ActionStatus.ROLLED_BACK
    assert "pqc/gateway.json.changed1" in undone.actions[0].detail
    assert not config.exists() and (config.parent / "gateway.json.changed1").read_text() == changed
    assert (config.parent / "gateway.json.changed").read_text() == "from an earlier rollback"
    assert (tmp_path / "copy" / API_CONFIG).read_bytes() == (project / API_CONFIG).read_bytes()


def two_ports_one_edit(make, project):
    """Both endpoints get their address from the same line."""
    (project / API_CONFIG).write_text("server.address=0.0.0.0\nserver.port=8081\n")
    return plan(
        make.report(
            project, [make.endpoint("a", 8081, API_CONFIG, 2), make.endpoint("b", 8082, API_CONFIG, 2)]
        )
    )


def test_gateways_that_share_an_edit_need_it_and_each_other(make, project, tmp_path):
    a_plan = two_ports_one_edit(make, project)
    first, shared, second = a_plan.actions
    assert [a.kind for a in a_plan.actions] == [ActionKind.GATEWAY, ActionKind.EDIT_FILE, ActionKind.GATEWAY]
    assert shared.finding_ids == sorted(first.finding_ids + second.finding_ids)
    cases = [
        {first.id},
        {second.id},
        {first.id, second.id},
        {shared.id},
        {first.id, shared.id},
        {second.id, shared.id},
    ]
    for number, approved in enumerate(cases):
        result = apply(a_plan, approved, tmp_path / str(number))
        assert {a.status for a in result.actions} == {F, R} or len(approved) == 3
        assert (
            result.routes == []
            and "server.address=0.0.0.0" in (tmp_path / str(number) / API_CONFIG).read_text()
        )
    result = apply(a_plan, everything(a_plan), tmp_path / "all")
    assert {a.status for a in result.actions} == {A} and len(result.routes) == 2
    assert "requires_edits" not in (tmp_path / "all/pqc/gateway.json").read_text()


def test_a_gateway_whose_edit_is_missing_from_the_plan_is_an_error(scan, tmp_path):
    a_plan = plan(scan)
    a_plan.actions = [a for a in a_plan.actions if a.kind is not ActionKind.EDIT_FILE]
    with pytest.raises(ValueError, match="not in this plan"):
        apply(a_plan, set(), tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


def test_two_ports_on_one_line_are_changed_separately(make, project, tmp_path):
    (project / COMPOSE_FILE).write_text(
        'services:\n  web:\n    image: x\n    ports: ["8081:8080", "8091:8080"]\n'
    )
    ports = [make.endpoint("web", port, COMPOSE_FILE, 4) for port in (8081, 8091)]
    a_plan = plan(make.report(project, ports))
    result = apply(a_plan, everything(a_plan), tmp_path / "both")
    assert [a.status for a in result.actions] == [A] * 4
    assert '["127.0.0.1:8081:8080", "127.0.0.1:8091:8080"]' in (tmp_path / "both" / COMPOSE_FILE).read_text()
    rollback(result)
    assert (tmp_path / "both" / COMPOSE_FILE).read_text() == (project / COMPOSE_FILE).read_text()
    second = {a.id for a in a_plan.actions if a.endpoint_id == "web:8091"}
    apply(a_plan, second, tmp_path / "one")
    assert '["8081:8080", "127.0.0.1:8091:8080"]' in (tmp_path / "one" / COMPOSE_FILE).read_text()


def test_rollback_without_a_record(scan, tmp_path):
    a_plan = plan(scan)
    result = apply(a_plan, everything(a_plan), tmp_path / "copy")
    (tmp_path / "copy" / changes.RECORD_FILE).unlink()
    assert rollback(result).actions[0].status is A


def test_the_record_holds_no_file_content(scan, tmp_path):
    a_plan = plan(scan)
    apply(a_plan, everything(a_plan), tmp_path / "copy")
    record = (tmp_path / "copy" / changes.RECORD_FILE).read_text()
    assert "DB_PASSWORD" not in record and "8081" not in record.replace("api:8081", "")
