from __future__ import annotations

from types import SimpleNamespace

import pytest

from pqc_agents.models import Endpoint, Evidence, Exposure, Finding, Protocol, Risk, ScanReport, Severity

COMPOSE = """\
services:
  postgres:
    image: postgres:16-alpine
    ports:
      - "${DB_PORT:-5434}:5432"
  kafka:
    image: apache/kafka:3.9.2
    ports:
      - "${KAFKA_PORT:-9095}:9095"
  kafka-ui:
    image: provectuslabs/kafka-ui:v0.7.2
    ports:
      - "8085:8080"
"""
API = """\
# Server
server.port=8081
spring.application.name=api
spring.datasource.password=${DB_PASSWORD:app}
"""
LEDGER = """\
server:
  port: 8083
spring:
  application:
    name: ledger
"""
API_CONFIG = "api/src/main/resources/application.properties"
LEDGER_CONFIG = "ledger/src/main/resources/application.yml"
COMPOSE_FILE = "infra/docker-compose.yml"


@pytest.fixture
def project(tmp_path):
    """A small copy of the real target: two web services, PostgreSQL, Kafka and an admin tool."""
    root = tmp_path / "project"
    files = {
        COMPOSE_FILE: COMPOSE,
        API_CONFIG: API,
        LEDGER_CONFIG: LEDGER,
        "api/target/classes/application.properties": API,
        ".git/config": "secret",
        "ui/node_modules/x/index.js": "x",
        "api/src/main/java/com/example/target/Goal.java": "class Goal {}",
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def finding(
    rule, risk=Risk.PLAINTEXT, file="A.java", line=1, snippet="", endpoint_id=None, severity=None
) -> Finding:
    return Finding(
        id=Finding.make_id(rule, file, line, endpoint_id),
        rule=rule,
        title=rule,
        risk=risk,
        severity=severity or Severity.HIGH,
        endpoint_id=endpoint_id,
        evidence=[Evidence(file=file, line=line, snippet=snippet)],
        why="",
        recommendation="",
    )


def endpoint(
    service, port, file, line=1, protocol=Protocol.HTTP, exposure=Exposure.PUBLIC, routes=(), snippet=""
):
    return Endpoint(
        id=f"{service}:{port}",
        service=service,
        port=port,
        protocol=protocol,
        exposure=exposure,
        routes=list(routes),
        evidence=[Evidence(file=file, line=line, snippet=snippet)],
    )


def report(root, endpoints, findings=None) -> ScanReport:
    """Without `findings`, every endpoint is plaintext."""
    if findings is None:
        findings = [finding(f"{e.protocol.value}-plaintext", endpoint_id=e.id) for e in endpoints]
    return ScanReport(target=str(root), endpoints=endpoints, findings=findings)


@pytest.fixture
def make():
    """Builds report parts by hand."""
    return SimpleNamespace(finding=finding, endpoint=endpoint, report=report)


@pytest.fixture
def scan(project) -> ScanReport:
    return report(
        project,
        [
            endpoint("api", 8081, API_CONFIG, 2, routes=["POST /payments", "GET /internal/report"]),
            endpoint("ledger", 8083, LEDGER_CONFIG, 2, routes=["GET /accounts/{id}"]),
            endpoint("kafka-ui", 8085, COMPOSE_FILE, 13),
            endpoint("postgres", 5434, COMPOSE_FILE, 5, Protocol.POSTGRES),
            endpoint("kafka", 9095, COMPOSE_FILE, 9, Protocol.KAFKA),
        ],
    )
