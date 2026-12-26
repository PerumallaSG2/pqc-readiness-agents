import json
import re
from datetime import UTC, datetime

import pytest

from pqc_agents.documenter import write
from pqc_agents.documenter.text import code, fence, inline, mask_secrets, table
from pqc_agents.models import (
    Action,
    ActionKind,
    ActionStatus,
    AppliedAction,
    Endpoint,
    Evidence,
    Exposure,
    Finding,
    GatewayRoute,
    ProbeResult,
    Protocol,
    RemediationResult,
    Risk,
    ScanReport,
    Severity,
    TlsState,
)

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 1, 11, 0, tzinfo=UTC)
PAY = "payment-api:8081"


def finding(id="http-1", file="src/app.yml", risk=Risk.PLAINTEXT, **extra):
    values = {
        "rule": id.rpartition("-")[0],
        "title": f"Title of {id}",
        "severity": Severity.HIGH,
        "endpoint_id": PAY,
        "evidence": [Evidence(file=file, line=3, snippet="x")] if file else [],
        "why": "why",
        "recommendation": "do something",
    }
    return Finding(id=id, risk=risk, **(values | extra))


def endpoint(id=PAY, port=8081):
    return Endpoint(id=id, service="payment-api", port=port, protocol=Protocol.HTTP, exposure=Exposure.PUBLIC)


def probe(state, port=8081, host="127.0.0.1", id=PAY, **extra):
    return ProbeResult(endpoint_id=id, host=host, port=port, state=state, checked_at=T1, **extra)


def scan(findings=(), probes=(), files=10, notes=(), endpoints=None, at=T0):
    return ScanReport(
        target="/src",
        started_at=at,
        endpoints=[endpoint()] if endpoints is None else endpoints,
        findings=list(findings),
        probes=list(probes),
        files_scanned=files,
        notes=list(notes),
    )


def applied(
    status=ActionStatus.APPLIED, kind=ActionKind.GATEWAY, ids=("http-1",), diff="", detail="", **extra
):
    action = {"id": "act-1", "title": "Add gateway", "reason": "plaintext", "endpoint_id": PAY} | extra
    return AppliedAction(
        action=Action(kind=kind, finding_ids=list(ids), **action),
        status=status,
        diff=diff,
        detail=detail,
        at=T1,
    )


def outcome(*actions, routes=True):
    route = GatewayRoute(endpoint_id=PAY, listen="0.0.0.0:8443", upstream="http://127.0.0.1:8081")
    return RemediationResult(
        target="/src", workdir="/work", actions=list(actions), routes=[route] if routes else []
    )


def run(tmp_path, before, result, after):
    md, data = write(before, result, after, tmp_path / "out")
    assert (md.name, data.name) == ("CHANGES.md", "changes.json")
    return md.read_text(), json.loads(data.read_text())


def test_protected_needs_a_live_check(tmp_path):
    before = scan([finding()], [probe(TlsState.PLAINTEXT)])
    md, data = run(tmp_path, before, outcome(applied()), scan())
    assert data["endpoints"][0]["before"] == "plaintext"
    assert data["endpoints"][0]["after"] == "configured, not verified live"
    assert data["summary"]["endpoints"]["after"]["protected"] == 0
    assert "| protected | 0 | 0 |" in md
    assert "No live checks were made after the change" in md
    assert data["findings"]["fixed"][0]["note"].endswith("not verified live.")


def test_protected_with_live_check_and_loopback_upstream(tmp_path):
    live = probe(TlsState.PROTECTED, 8443, group="X25519MLKEM768", certificate_algorithm="ECDSA-P256")
    after = scan(probes=[live, probe(TlsState.PLAINTEXT)])
    md, data = run(tmp_path, scan([finding()], [probe(TlsState.PLAINTEXT)]), outcome(applied()), after)
    end = data["endpoints"][0]
    assert end["after"] == "protected"
    assert "does not show whether other machines can reach it" in end["notes"][0]
    assert "key exchange X25519MLKEM768, classical-only client refused, certificate ECDSA-P256" in md


def test_a_way_around_the_gateway_is_not_protected(tmp_path):
    after = scan(probes=[probe(TlsState.PROTECTED, 8443), probe(TlsState.PLAINTEXT, host="10.0.0.5")])
    _, data = run(tmp_path, scan([finding()]), outcome(applied()), after)
    assert data["endpoints"][0]["after"] == "plaintext"
    assert "around the gateway" in data["endpoints"][0]["notes"][-1]
    assert [f["id"] for f in data["findings"]["unconfirmed"]] == ["http-1"]


@pytest.mark.parametrize("port", [8443, 8081], ids=["gateway", "original port"])
def test_unknown_is_never_protected_or_fixed(tmp_path, port):
    probes = [
        probe(TlsState.PROTECTED, 8443),
        probe(TlsState.UNKNOWN, port, "10.0.0.5", detail="odd | answer"),
    ]
    before = scan([finding(), finding("rsa-1", risk=Risk.FORGEABLE)])
    result = outcome(applied(ids=["http-1", "rsa-1"]))
    md, data = run(tmp_path, before, result, scan(probes=probes))
    assert data["endpoints"][0]["after"] == "unknown"
    assert data["summary"]["endpoints"]["after"] | {"unknown": 0} == dict.fromkeys(
        data["summary"]["endpoints"]["after"], 0
    )
    assert data["findings"]["fixed"] == []
    assert {f["id"] for f in data["findings"]["unconfirmed"]} == {"http-1", "rsa-1"}
    assert "| unknown | 0 | 1 |" in md
    assert "nothing proven: odd \\| answer" in md
    assert "Unknown: the port accepts connections" in md


def test_unknown_does_not_hide_a_bad_gateway(tmp_path):
    probes = [probe(TlsState.CLASSICAL, 8443), probe(TlsState.UNKNOWN, host="10.0.0.5")]
    _, data = run(tmp_path, scan(), outcome(applied()), scan(probes=probes))
    assert data["endpoints"][0]["after"] == "classical"


def test_gateway_port_listed_under_another_id_is_the_same_endpoint(tmp_path):
    after = scan(
        endpoints=[endpoint(), endpoint("gateway:8443", 8443)],
        probes=[probe(TlsState.PROTECTED, 8443, id="gateway:8443")],
    )
    _, data = run(tmp_path, scan(), outcome(applied()), after)
    assert [(e["id"], e["after"]) for e in data["endpoints"]] == [(PAY, "protected")]


def test_rolled_back_gateway_is_not_configured(tmp_path):
    _, data = run(tmp_path, scan(), outcome(applied(ActionStatus.ROLLED_BACK)), scan())
    assert data["endpoints"][0]["after"] == "not checked live"


def compare(tmp_path, before, after, *actions):
    _, data = run(tmp_path, before, outcome(*actions, routes=False), after)
    return {name: [f["id"] for f in items] for name, items in data["findings"].items() if items}


def test_fixed_open_and_new(tmp_path):
    before = scan([finding("a-1", "a.java"), finding("b-1", "b.java")])
    after = scan([finding("b-1", "b.java"), finding("c-1", "c.java")])
    assert compare(tmp_path, before, after, applied(ids=["a-1"])) == {
        "fixed": ["a-1"],
        "still_open": ["b-1"],
        "new": ["c-1"],
    }


@pytest.mark.parametrize(
    "after",
    [
        scan(files=9),
        scan(notes=["skipped src/app.yml: too large"]),
        scan(notes=["Could not read `src/`."]),
        scan(probes=[probe(TlsState.CLASSICAL)]),
    ],
    ids=["fewer files", "file in notes", "folder in notes", "live check disagrees"],
)
def test_missing_finding_is_not_fixed_when_the_rescan_is_weaker(tmp_path, after):
    assert compare(tmp_path, scan([finding()]), after, applied()) == {"unconfirmed": ["http-1"]}


def test_missing_finding_without_a_change_is_not_fixed(tmp_path):
    rejected = applied(ActionStatus.REJECTED)
    assert compare(tmp_path, scan([finding()]), scan(), rejected) == {"unconfirmed": ["http-1"]}


def test_live_only_finding_needs_a_live_rescan(tmp_path):
    before = scan([finding(file=None)])
    assert compare(tmp_path, before, scan(), applied()) == {"unconfirmed": ["http-1"]}
    down = scan(probes=[probe(TlsState.DOWN)])
    assert compare(tmp_path, before, down, applied()) == {"unconfirmed": ["http-1"]}
    good = scan(probes=[probe(TlsState.PROTECTED)])
    assert compare(tmp_path, before, good, applied()) == {"fixed": ["http-1"]}


def test_fewer_files_but_this_one_was_read(tmp_path):
    other = finding("z-1", "src/app.yml")
    after = scan([other], files=9)
    assert compare(tmp_path, scan([finding(), other]), after, applied())["fixed"] == ["http-1"]


def test_note_that_was_there_before_raises_no_doubt(tmp_path):
    note = ["src/app.yml: imports were not followed"]
    assert compare(tmp_path, scan([finding()], notes=note), scan(notes=note), applied()) == {
        "fixed": ["http-1"]
    }


def test_moved_finding_is_still_open(tmp_path):
    before, after = scan([finding("rsa-1", "K.java")]), scan([finding("rsa-2", "K.java")])
    assert compare(tmp_path, before, after, applied(ids=["rsa-1"])) == {"still_open": ["rsa-2"]}


def test_every_status_is_reported(tmp_path):
    diff = "--- a/Dockerfile\n+++ b/Dockerfile\n@@ -1 +1 @@\n-FROM jdk:21\n+FROM jdk:27\n"
    edit = {"kind": ActionKind.EDIT_FILE, "path": "Dockerfile", "endpoint_id": None}
    result = outcome(
        applied(diff=diff, id="edit", title="New JDK", risk_note="may not compile", **edit),
        applied(ActionStatus.REJECTED, id="no", title="Refused change", detail="not now"),
        applied(ActionStatus.FAILED, id="bad", title="Broken change", detail="text not found"),
        applied(
            ActionStatus.MANUAL, ActionKind.MANUAL, id="man", title="Kafka", steps=["step one", "step two"]
        ),
    )
    md, _ = run(
        tmp_path, scan([finding()], notes=["old"]), result, scan([finding()], notes=["vendor/ skipped"])
    )
    parts = dict(re.findall(r"^## (.+?)\n\n(.*?)(?=^## |\Z)", md, re.MULTILINE | re.DOTALL))
    changed = parts["What was changed"]
    for text in ("New JDK", "may not compile", "Title of http-1", diff, "patch -R -p1 < change.diff"):
        assert text in changed
    assert "Refused change" in parts["What was rejected"]
    assert "not now" in parts["What was rejected"]
    assert "text not found" in parts["What failed or was undone"]
    assert "1. step one\n2. step two" in parts["What still needs a person"]
    assert "- vendor/ skipped" in parts["What was not checked"]
    assert "First scan only: old" in parts["What was not checked"]
    protection = parts["What this does and doesn't protect"]
    assert "Certificates are still classical" in protection
    assert "Nobody can detect a quantum attacker" in protection


def test_same_input_same_bytes(tmp_path):
    args = scan([finding("b-1"), finding("a-1")]), outcome(applied(diff="+x")), scan()
    first = [p.read_bytes() for p in write(*args, tmp_path / "1")]
    assert first == [p.read_bytes() for p in write(*args, tmp_path / "2")]
    # The report must not depend on the order in which a scan lists its findings.
    args[0].findings.reverse()
    assert first == [p.read_bytes() for p in write(*args, tmp_path / "3")]


def test_empty_input(tmp_path):
    md, data = run(tmp_path, scan(endpoints=[]), outcome(routes=False), scan(endpoints=[]))
    assert "No endpoints were found." in md
    assert data["actions"] == []


def test_scanned_text_cannot_break_the_report(tmp_path):
    nasty = finding(title="a | b\n## Fake heading <script>`x`")
    diff = "--- a/README.md\n+++ b/README.md\n+````\n+## Not a heading\n+````\n"
    md, _ = run(tmp_path, scan([nasty]), outcome(applied(diff=diff)), scan([nasty]))
    assert "`````diff\n" + diff + "`````" in md
    assert "\n## Fake heading" not in md
    assert "<script>" not in md
    for block in re.findall(r"(?:^\|.*\n)+", md, re.MULTILINE):
        columns = {len(re.findall(r"(?<!\\)\|", row)) for row in block.splitlines()}
        assert len(columns) == 1, block


def test_text_helpers():
    assert inline("a|b\\") == "a\\|b\\\\"
    assert code("a`b") == "``a`b``"
    assert code("`a`") == "`` `a` ``"
    assert "\\|" in code("a|b")
    assert fence("x").startswith("```\n")
    assert table(["a"], [["b"]]) == "| a |\n| --- |\n| b |"


@pytest.mark.parametrize(
    "text",
    [
        "+  password: hunter2",
        "   password: hunter2 two words # dev",
        "-spring.datasource.password=hunter2",
        '+  "apiKey": "hunter2",',
        '    String dbPassword = "hunter2";',
        "+      - POSTGRES_PASSWORD=hunter2",
        "+  password: ${DB_PASSWORD:hunter2}",
        '@Value("${app.token:hunter2}")',
        "java --db.password=hunter2 -jar app.jar",
        "<password>hunter2</password>",
        "url: postgres://app:hunter2@db/pay",
        "Authorization: Bearer hunter2hunter2",
        "-----BEGIN PRIVATE KEY-----\nhunter2\n-----END PRIVATE KEY-----",
    ],
)
def test_secrets_are_masked(text):
    assert "hunter2" not in mask_secrets(text)


@pytest.mark.parametrize(
    "text",
    [
        "+  password: ${DB_PASSWORD}",
        '"${DB_PASSWORD}"',
        "    password = reader.readPassword();",
        "ssl.key.private-key: /etc/tls/key.pem",
        "  token-uri: http://localhost/token",
        'Cipher.getInstance("RSA")',
    ],
)
def test_ordinary_text_is_kept(text):
    assert mask_secrets(text) == text


def test_masked_diff_is_not_offered_as_a_patch(tmp_path):
    diff = "--- a/app.yml\n+++ b/app.yml\n password: hunter2\n-a: 1\n+a: 2\n"
    action = applied(
        diff=diff, kind=ActionKind.EDIT_FILE, path="app.yml", before="password: hunter2", after="a"
    )
    md, data = run(tmp_path, scan([finding()]), outcome(action), scan())
    assert "hunter2" not in md + json.dumps(data)
    assert "patch -R" not in md
    assert data["actions"][0]["diff_has_masked_secrets"] is True
