"""The real agents, on a small Spring service without a configured name (it is then named after its folder)."""

import shutil
from pathlib import Path

import pytest

from pqc_agents import cli
from pqc_agents.models import TlsState
from pqc_agents.orchestrator import Runner
from pqc_agents.orchestrator.watch import _watched


@pytest.fixture
def run(tmp_path):
    main = tmp_path / "my-service" / "src" / "main"
    (main / "resources").mkdir(parents=True)
    (main / "java").mkdir()
    (tmp_path / "my-service" / "pom.xml").write_text("<project><artifactId>x</artifactId></project>")
    (main / "resources" / "application.properties").write_text("server.port=8081\n")
    (main / "java" / "Api.java").write_text(
        '@RestController class Api { @GetMapping("/hello") String hello() { return "hi"; } }'
    )
    runner = Runner(tmp_path / "runs")
    view = runner.start(tmp_path / "my-service")
    return runner, runner.approve(view.run_id, {a.id for a in view.plan.actions if a.kind != "manual"})


def test_the_gateway_of_an_unnamed_service_is_monitored(run):
    _, view = run
    route = view.result.routes[0]
    watched, expected = _watched(view, "192.0.2.7")
    gateway = next(e for e in watched if e.port == int(route.listen.rpartition(":")[2]))
    assert expected.get(gateway.id, {TlsState.PROTECTED}) == {TlsState.PROTECTED}
    assert any(e.port == 8081 and expected[e.id] == {TlsState.DOWN} for e in watched)


def test_monitor_fails_while_the_gateway_is_not_running(run, capsys):
    runner, view = run
    args = ["--runs", str(runner.runs), "monitor", view.run_id, "--once"]
    assert cli.main(args) == 1


def test_a_missing_copy_gives_a_message_and_not_a_traceback(run, capsys):
    runner, view = run
    shutil.rmtree(view.folder / "fixed")
    assert cli.main(["--runs", str(runner.runs), "rollback", view.run_id]) != 0


def test_a_bad_port_gives_a_message(run, capsys):
    runner, view = run
    assert cli.main(["--runs", str(runner.runs), "monitor", view.run_id, "--port", "99999"]) == 2
    assert "error:" in capsys.readouterr().err


def test_rollback_restores_the_original(run):
    runner, view = run
    view = runner.rollback(view.run_id)
    changed = Path(view.result.workdir) / "src/main/resources/application.properties"
    assert changed.read_text() == "server.port=8081\n"
