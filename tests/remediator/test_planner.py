import json

import pytest
import yaml

from pqc_agents.models import (
    ActionKind,
    ActionStatus,
    Evidence,
    Exposure,
    ProbeResult,
    Protocol,
    Risk,
    TlsState,
)
from pqc_agents.remediator import apply, plan
from pqc_agents.remediator.ports import assign

API_CONFIG = "api/src/main/resources/application.properties"
COMPOSE_FILE = "infra/docker-compose.yml"
LEDGER_CONFIG = "ledger/src/main/resources/application.yml"
YAML = "server:\n  port: 8083\n"
ADDRESS = "server.address=0.0.0.0\n"


def of_kind(result, kind):
    return [a for a in result.actions if a.kind is kind]


def routes(result):
    return {a.endpoint_id: json.loads(a.after) for a in of_kind(result, ActionKind.GATEWAY)}


def test_the_whole_plan(scan):
    result = plan(scan)
    assert [(a.kind.value, a.endpoint_id) for a in result.actions] == [
        ("gateway", "api:8081"),
        ("edit_file", "api:8081"),
        ("gateway", "ledger:8083"),
        ("edit_file", "ledger:8083"),
        ("edit_file", "postgres:5434"),
        ("edit_file", "kafka-ui:8085"),  # an admin tool: closed to other machines, not published
        ("edit_file", "kafka:9095"),
        ("manual", None),
        ("manual", None),
    ]
    edit = next(a for a in result.actions if a.endpoint_id == "api:8081" and a.kind is ActionKind.EDIT_FILE)
    assert routes(result)["api:8081"] == {
        "endpoint_id": "api:8081",
        "listen": "0.0.0.0:8481",
        "upstream": "http://127.0.0.1:8081",
        "allow_classical": False,
        "block_paths": ["/internal/"],
        "requires_edits": [edit.id],
    }
    assert routes(result)["ledger:8083"]["listen"] == "0.0.0.0:8483"
    for action in result.actions:
        assert action.reason and action.risk_note and action.finding_ids
        assert action.kind is not ActionKind.MANUAL or len(action.steps) > 1


def test_same_report_same_plan_and_ids_follow_the_content(scan, project):
    first, second = plan(scan), plan(scan)
    assert first.actions == second.actions
    path = project / API_CONFIG
    path.write_text(path.read_text().replace("server.port=8081", "server.port=8081 "))
    ids = [{a.id for a in p.actions if a.path == API_CONFIG} for p in (first, plan(scan))]
    assert ids[0].isdisjoint(ids[1])


def test_the_project_is_not_changed_by_planning(scan, project):
    before = {p: p.read_bytes() for p in project.rglob("*") if p.is_file()}
    plan(scan)
    assert before == {p: p.read_bytes() for p in project.rglob("*") if p.is_file()}


def test_nothing_to_do_for_safe_and_local_endpoints(make, project):
    local = make.endpoint("api", 8081, API_CONFIG, exposure=Exposure.LOCAL)
    gateway = make.endpoint("api-gateway", 8481, "pqc/gateway.json")
    findings = [
        make.finding("http-plaintext", endpoint_id=local.id),
        make.finding("http-hybrid-tls", Risk.OK, endpoint_id=gateway.id),
        make.finding("java-aes-cipher", Risk.OK),
    ]
    assert plan(make.report(project, [local, gateway], findings)).actions == []


def test_classical_https_gets_a_gateway_with_an_https_upstream(make, project):
    api = make.endpoint("api", 8081, API_CONFIG)
    report = make.report(
        project, [api], [make.finding("http-classical-tls", Risk.HARVEST_NOW, endpoint_id=api.id)]
    )
    assert routes(plan(report))[api.id]["upstream"] == "https://127.0.0.1:8081"


def test_a_live_probe_is_enough(make, project):
    api = make.endpoint("api", 8081, API_CONFIG)
    report = make.report(project, [api], [])
    assert plan(report).actions == []
    report.probes = [ProbeResult(endpoint_id=api.id, host="127.0.0.1", port=8081, state=TlsState.PLAINTEXT)]
    assert [a.kind for a in plan(report).actions] == [ActionKind.GATEWAY, ActionKind.EDIT_FILE]


def test_classical_fallback_is_left_to_a_person(make, project):
    api = make.endpoint("api", 8081, API_CONFIG)
    found = make.finding("http-classical-fallback", Risk.HARVEST_NOW, endpoint_id=api.id)
    (action,) = plan(make.report(project, [api], [found])).actions
    assert action.kind is ActionKind.MANUAL and action.finding_ids == [found.id]


def test_a_service_with_only_internal_routes_is_closed_but_not_published(make, project):
    api = make.endpoint("api", 8081, API_CONFIG, 2, routes=["GET /internal/a", "GET /actuator"])
    (action,) = plan(make.report(project, [api])).actions
    assert action.kind is ActionKind.EDIT_FILE and action.path == API_CONFIG


def test_a_similar_name_is_not_an_internal_path(make, project):
    api = make.endpoint(
        "api", 8081, API_CONFIG, routes=["GET /internals", "GET /v1/internal/{id}", "GET /{x}/internal"]
    )
    assert routes(plan(make.report(project, [api])))[api.id]["block_paths"] == ["/v1/internal/"]


def test_a_service_in_a_container_keeps_its_own_address(make, project):
    """Loopback inside a container would cut the service off. Only the published port may move."""
    (project / COMPOSE_FILE).write_text(
        'services:\n  web:\n    build: ../api\n    ports:\n      - "9000:8081"\n'
    )
    in_compose = make.endpoint("web", 9000, COMPOSE_FILE, 5)
    in_spring = make.endpoint("api", 8081, API_CONFIG, 2, routes=["GET /internal/a", "GET /b"])
    result = plan(make.report(project, [in_spring, in_compose]))
    assert [a.path for a in of_kind(result, ActionKind.EDIT_FILE)] == [COMPOSE_FILE]
    route = routes(result)["web:9000"]
    assert route["upstream"] == "http://127.0.0.1:9000" and route["block_paths"] == ["/internal/"]
    assert len(of_kind(result, ActionKind.GATEWAY)[0].finding_ids) == 2


def test_default_port_without_a_server_port_line(make, project):
    (project / API_CONFIG).write_text("spring.application.name=api\n")
    api = make.endpoint("api", 8080, "api/src/main/java/com/example/Api.java")
    (edit,) = of_kind(plan(make.report(project, [api])), ActionKind.EDIT_FILE)
    assert edit.path == API_CONFIG and edit.after.startswith("server.address=")


def test_a_profile_that_sets_its_own_address_is_left_to_a_person(make, project):
    api = make.endpoint("api", 8081, API_CONFIG)
    (project / API_CONFIG).with_name("application-prod.yml").write_text("server:\n  address: 0.0.0.0\n")
    kinds = [a.kind for a in plan(make.report(project, [api])).actions]
    assert kinds == [ActionKind.MANUAL]


def test_port_that_cannot_be_closed_automatically(make, project):
    api = make.endpoint("node-app", 3000, "server.js")
    (by_hand,) = plan(make.report(project, [api])).actions  # no gateway that only looks like protection
    assert by_hand.kind is ActionKind.MANUAL and "127.0.0.1:3000" in by_hand.steps[0]
    assert '"listen": "0.0.0.0:8400"' in by_hand.steps[-1]


def test_management_port_has_its_own_address(make, project, tmp_path):
    (project / LEDGER_CONFIG).write_text(
        "server:\n  port: 8083\n  address: 0.0.0.0\nmanagement:\n  server:\n    port: 9083\n"
    )
    main = make.endpoint("ledger", 8083, LEDGER_CONFIG, 2, routes=["GET /accounts"])
    management = make.endpoint("ledger-management", 9083, LEDGER_CONFIG, 6, routes=["GET /actuator"])
    for endpoint in (main, management):
        endpoint.evidence.append(Evidence(file=LEDGER_CONFIG, line=3, snippet="address: 0.0.0.0"))
    a_plan = plan(make.report(project, [main, management]))
    assert [(a.kind.value, a.endpoint_id) for a in a_plan.actions] == [
        ("gateway", "ledger:8083"),
        ("edit_file", "ledger:8083"),
        ("edit_file", "ledger-management:9083"),
    ]
    result = apply(a_plan, {a.id for a in a_plan.actions}, tmp_path / "copy")
    assert {a.status for a in result.actions} == {ActionStatus.APPLIED}
    settings = yaml.safe_load((tmp_path / "copy" / LEDGER_CONFIG).read_text())
    assert settings["server"]["address"] == "${SERVER_ADDRESS:127.0.0.1}"
    assert settings["management"]["server"]["address"] == "${MANAGEMENT_SERVER_ADDRESS:127.0.0.1}"


@pytest.mark.parametrize(
    ("files", "edited"),
    [
        ({"application.yml": YAML, "application.properties": ADDRESS}, "application.properties"),
        (
            {"application.yml": YAML + "  address: 0.0.0.0\n", "application.properties": "a=1\n"},
            "application.yml",
        ),
        (
            {"application.yml": YAML + "  address: 0.0.0.0\n", "application.properties": ADDRESS},
            "application.properties",
        ),
        (
            {"application.properties": ADDRESS, "config/application.yml": YAML + "  address: 0.0.0.0\n"},
            "config/application.yml",
        ),
        ({"application.yml": YAML, "application-prod.properties": ADDRESS}, None),
        ({"application.yml": YAML, "config/application-prod.yml": "server:\n  address: 0.0.0.0\n"}, None),
        ({"application.yml": YAML, "../../../config/application.properties": ADDRESS}, None),
    ],
)
def test_the_file_with_the_last_word_is_edited(make, project, files, edited):
    folder = (project / LEDGER_CONFIG).parent
    (project / LEDGER_CONFIG).unlink()
    for name, text in files.items():
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(text)
    port_file = next(n for n, text in files.items() if "port" in text)
    ledger = make.endpoint("ledger", 8083, f"ledger/src/main/resources/{port_file}", 2, routes=["GET /a"])
    result = plan(make.report(project, [ledger]))
    edits = [a.path for a in of_kind(result, ActionKind.EDIT_FILE)]
    assert edits == ([f"ledger/src/main/resources/{edited}"] if edited else [])
    assert len(of_kind(result, ActionKind.GATEWAY)) == len(edits)


def test_actuator_with_its_own_base_path_is_blocked(make, project):
    (project / API_CONFIG).write_text(
        "server.port=8081\nserver.servlet.context-path=/shop\nmanagement.endpoints.web.base-path=/manage\n"
    )
    api = make.endpoint("api", 8081, API_CONFIG, 1, routes=["GET /shop/manage", "GET /shop/managers"])
    assert routes(plan(make.report(project, [api])))[api.id]["block_paths"] == ["/shop/manage/"]


def test_a_management_port_with_its_own_base_path_is_not_published(make, project):
    (project / API_CONFIG).write_text(
        "management.server.port=9081\nmanagement.endpoints.web.base-path=/manage\n"
    )
    management = make.endpoint("api-management", 9081, API_CONFIG, 1, routes=["GET /manage"])
    (action,) = plan(make.report(project, [management])).actions
    assert action.kind is ActionKind.EDIT_FILE and "management.server.address=" in action.after


def test_internal_routes_that_cannot_be_blocked_are_named(make, project):
    api = make.endpoint("api", 8081, API_CONFIG, routes=["GET /{tenant}/internal/y", "POST /{?}", "GET /a"])
    (gateway,) = of_kind(plan(make.report(project, [api])), ActionKind.GATEWAY)
    assert json.loads(gateway.after)["block_paths"] == []
    assert "WARNING" in gateway.risk_note and "GET /{tenant}/internal/y" in gateway.risk_note
    assert "could not read the path of POST /{?}" in gateway.risk_note


def test_java_versions_in_the_advice(scan, make, project):
    """Hybrid TLS is in JDK 27 and in JDK 25 from update 25.0.5."""
    found = [make.finding("jdk-no-hybrid-tls", Risk.HARVEST_NOW), make.finding("http-client-plaintext")]
    advice = plan(make.report(project, [], found)).actions
    texts = [a.risk_note for a in of_kind(plan(scan), ActionKind.GATEWAY)] + [
        " ".join(a.steps) for a in advice
    ]
    assert len(texts) == 4 and all("25.0.5" in text and "27" in text for text in texts)


def test_findings_about_one_subject_become_one_action(make, project):
    findings = [make.finding("java-rsa-signature", Risk.FORGEABLE, "A.java", n) for n in range(1, 13)]
    findings += [make.finding("java-ec-keygen", Risk.FORGEABLE, "B.java")]
    findings += [
        make.finding("java-rsa-jwt", Risk.FORGEABLE),
        make.finding("jwt-config-classical", Risk.FORGEABLE),
    ]
    findings += [
        make.finding("java-rsa-cipher", Risk.HARVEST_NOW),
        make.finding("java-md5-digest", Risk.WEAK_CLASSICAL),
    ]
    findings += [
        make.finding("certificate-classical", Risk.FORGEABLE),
        make.finding("jdk-no-hybrid-tls", Risk.HARVEST_NOW),
    ]
    findings += [make.finding("something-new", Risk.PLAINTEXT)]
    result = plan(make.report(project, [], findings))
    assert all(a.kind is ActionKind.MANUAL for a in result.actions)
    assert sorted(len(a.finding_ids) for a in result.actions) == [1, 1, 1, 1, 1, 2, 13]
    assert {f for a in result.actions for f in a.finding_ids} == {f.id for f in findings}
    signatures = next(a for a in result.actions if len(a.finding_ids) == 13)
    assert "A.java:1" in signatures.steps[0] and "5 more places" in signatures.steps[0]


def test_other_findings_of_an_endpoint_are_not_lost(make, project):
    api = make.endpoint("api", 8081, API_CONFIG)
    certificate = make.finding("certificate-classical", Risk.FORGEABLE, endpoint_id=api.id)
    result = plan(
        make.report(project, [api], [make.finding("http-plaintext", endpoint_id=api.id), certificate])
    )
    assert result.actions[-1].kind is ActionKind.MANUAL and result.actions[-1].finding_ids == [certificate.id]


def test_nginx_groups_are_edited(make, project):
    (project / "nginx.conf").write_text("ssl_ecdh_curve X25519;\n")
    found = make.finding("tls-classical-groups", Risk.HARVEST_NOW, "nginx.conf", 1, "ssl_ecdh_curve X25519;")
    (action,) = plan(make.report(project, [], [found])).actions
    assert action.kind is ActionKind.EDIT_FILE and action.after == "ssl_ecdh_curve X25519MLKEM768:X25519;"


def test_evidence_that_points_outside_is_ignored(make, project, tmp_path):
    (tmp_path / "application.properties").write_text("server.port=1\n")
    api = make.endpoint("api", 1, "../application.properties")
    api.evidence.append(Evidence(file="/etc/application.properties", line=1, snippet=""))
    assert of_kind(plan(make.report(project, [api])), ActionKind.EDIT_FILE) == []


def test_redis_is_closed_and_explained(make, project):
    (project / COMPOSE_FILE).write_text(
        'services:\n  redis:\n    image: redis:7\n    ports:\n      - "6379:6379"\n'
    )
    redis = make.endpoint("redis", 6379, COMPOSE_FILE, 5, Protocol.TCP)
    assert [a.kind for a in plan(make.report(project, [redis])).actions] == [
        ActionKind.EDIT_FILE,
        ActionKind.MANUAL,
    ]


def test_gateway_ports():
    assert assign({"a": 8081, "b": 8082}, set()) == {"a": 8481, "b": 8482}
    assert assign({"a": 8081, "b": 8082, "new": 8080}, set()) == {"a": 8481, "b": 8482, "new": 8480}
    assert assign({"a": 8081, "b": 9081}, {8482}) == {"a": 8481, "b": 8483}
    assert assign({"a": 8499, "b": 99}, set()) == {"b": 8400, "a": 8401}
    with pytest.raises(ValueError):
        assign({str(n): 10_000 + n for n in range(101)}, set())
