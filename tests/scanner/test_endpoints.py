from __future__ import annotations

import json

from pqc_agents.models import Exposure, Protocol, Severity

APP = "@SpringBootApplication\npublic class App {}\n"
PROPERTIES = "svc/src/main/resources/application.properties"
JAVA = "svc/src/main/java/a/"
POM = "<project><properties><java.version>21</java.version></properties></project>"


def by_id(report):
    return {endpoint.id: endpoint for endpoint in report.endpoints}


def test_spring_service_with_routes(scanned):
    report = scanned(
        {
            "svc/pom.xml": POM,
            PROPERTIES: "# comment\nserver.port=${PORT:8081}\nspring.application.name=payment-api\n",
            JAVA + "App.java": APP,
            JAVA + "PaymentController.java": """
                @RestController
                @RequestMapping("/payments")
                class PaymentController {
                    // @GetMapping("/old")
                    @PostMapping(consumes = "application/json") void create() {}
                    @GetMapping("/{id}") void get() {}
                    @RequestMapping(value = {"/a", "/b"}, method = {RequestMethod.PUT, RequestMethod.DELETE}) void x() {}
                }""",
            JAVA + "InternalController.java": """
                @RestController
                @RequestMapping(path = "/internal/things")
                class InternalController { @GetMapping void all() {} }""",
        }
    )
    endpoint = by_id(report)["payment-api:8081"]
    assert endpoint.exposure is Exposure.PUBLIC
    assert endpoint.routes == [
        "GET /internal/things",
        "POST /payments",
        "DELETE /payments/a",
        "PUT /payments/a",
        "DELETE /payments/b",
        "PUT /payments/b",
        "GET /payments/{id}",
    ]
    assert (endpoint.evidence[0].file, endpoint.evidence[0].line) == (PROPERTIES, 2)


def test_only_internal_routes_is_still_public_without_an_address(scanned):
    report = scanned(
        {
            PROPERTIES: "server.port=8082\nspring.application.name=worker",
            JAVA + "C.java": '@RestController class C { @GetMapping("/internal/x") void x() {} }',
        }
    )
    assert by_id(report)["worker:8082"].exposure is Exposure.PUBLIC


def test_loopback_address_makes_it_local(scanned, one):
    report = scanned(
        {
            PROPERTIES: "server.port=8081\nserver.address=${SERVER_ADDRESS:127.0.0.1}\nspring.application.name=api"
        }
    )
    assert by_id(report)["api:8081"].exposure is Exposure.LOCAL
    finding = one(report, "http-plaintext")
    assert finding.severity is Severity.LOW
    assert "same machine" in finding.why


def test_yaml_default_port_context_path_and_management_port(scanned):
    report = scanned(
        {
            "svc/pom.xml": "<artifactId>spring-boot-starter-actuator</artifactId>",
            "svc/src/main/resources/application.yml": (
                "spring:\n  application:\n    name: shop\n"
                "server:\n  servlet:\n    contextPath: /api\n"
                "management:\n  server:\n    port: 9001\n    address: 127.0.0.1\n"
                "---\nspring.config.activate.on-profile: prod\nserver.port: 1234\n"
            ),
            JAVA + "C.java": '@Controller class C { @GetMapping("/x") void x() {} }',
        }
    )
    endpoints = by_id(report)
    assert endpoints["shop:8080"].routes == ["GET /api/x"]
    assert endpoints["shop-management:9001"].exposure is Exposure.LOCAL
    assert endpoints["shop-management:9001"].routes == ["GET /actuator"]
    assert any("profile-only" in note for note in report.notes)


def test_a_library_or_worker_is_not_an_endpoint(scanned):
    report = scanned(
        {
            "lib/pom.xml": POM,
            "lib/src/main/java/a/Util.java": "class Util {}",
            "job/pom.xml": POM,
            "job/src/main/java/a/App.java": APP,
            "off/src/main/resources/application.properties": "server.port=-1",
        }
    )
    assert report.endpoints == []


def test_compose_ports(scanned):
    report = scanned(
        {
            "docker-compose.yml": """
services:
  db:
    image: postgres:16
    ports: ["${DB_PORT:-5434}:5432"]
  kafka:
    image: apache/kafka:3.9.2
    ports:
      - "127.0.0.1:${KAFKA_PORT:-9095}:9095"
    environment:
      KAFKA_LISTENERS: INTERNAL://:9092,EXTERNAL://:9095
      KAFKA_LISTENER_SECURITY_PROTOCOL_MAP: INTERNAL:PLAINTEXT,EXTERNAL:SSL
  kafka-ui:
    image: provectuslabs/kafka-ui
    ports:
      - target: 8080
        published: "8085"
        host_ip: "::1"
  cache:
    image: redis:7
    ports: ["6379:6379", "6000", "53:53/udp"]
  range:
    image: example/thing
    ports: ["[::1]:7000-7001:80-81"]
"""
        }
    )
    seen = {e.id: (e.protocol, e.exposure) for e in report.endpoints}
    assert seen == {
        "db:5434": (Protocol.POSTGRES, Exposure.PUBLIC),
        "kafka:9095": (Protocol.KAFKA, Exposure.LOCAL),
        "kafka-ui:8085": (Protocol.HTTP, Exposure.LOCAL),
        "cache:6379": (Protocol.TCP, Exposure.PUBLIC),
        "range:7000": (Protocol.HTTP, Exposure.LOCAL),
        "range:7001": (Protocol.TCP, Exposure.LOCAL),
    }
    found = {f.endpoint_id: (f.rule, f.severity) for f in report.findings}
    assert found["db:5434"] == ("postgres-plaintext", Severity.CRITICAL)
    assert found["kafka:9095"] == ("kafka-classical-tls", Severity.LOW)
    assert found["cache:6379"] == ("tcp-plaintext", Severity.CRITICAL)
    assert "range:7001" not in found  # unknown: said in the notes instead of guessed
    assert any("range:7001" in note for note in report.notes)
    assert any("random, UDP" in note for note in report.notes)


def test_compose_merge_keys_and_http_addresses(scanned, one):
    report = scanned(
        {
            "compose.yml": (
                "x-app: &app\n  image: example/web\n  ports: ['8080:8080']\n"
                "services:\n  web:\n    <<: *app\n    environment:\n"
                "      PEER_URL: http://ledger:8083\n      SELF: http://localhost:1\n      BAD: http://[x\n"
            )
        }
    )
    assert [e.id for e in report.endpoints] == ["web:8080"]
    finding = one(report, "http-client-plaintext")
    assert (finding.severity, finding.evidence[0].line) == (Severity.HIGH, 8)


def test_same_service_in_spring_and_compose_is_one_endpoint(scanned, one):
    report = scanned(
        {
            PROPERTIES: (
                "server.port=8081\nserver.address=127.0.0.1\nspring.application.name=api\n"
                "server.ssl.key-store=classpath:k.p12\n"
            ),
            "compose.yaml": 'services:\n  api:\n    build: ./svc\n    ports: ["8081:8081"]\n',
        }
    )
    assert [e.id for e in report.endpoints] == ["api:8081"]
    assert report.endpoints[0].exposure is Exposure.PUBLIC
    assert one(report, "http-classical-tls").endpoint_id == "api:8081"


def test_gateway_file(scanned, one):
    route = {"endpoint_id": "api:8081", "listen": "0.0.0.0:8443", "upstream": "http://127.0.0.1:8081"}
    files = {
        PROPERTIES: "server.port=8081\nserver.address=${SERVER_ADDRESS:127.0.0.1}\nspring.application.name=api",
        JAVA + "C.java": '@RestController class C { @GetMapping("/x") void x() {} }',
        "pqc/gateway.json": json.dumps(
            {"admin": "127.0.0.1:9100", "routes": [route | {"allow_classical": False}]}
        ),
    }
    report = scanned(files)
    gateway = by_id(report)["api-gateway:8443"]
    assert (gateway.exposure, gateway.protocol, gateway.routes) == (
        Exposure.PUBLIC,
        Protocol.HTTP,
        ["GET /x"],
    )
    assert one(report, "http-hybrid-tls").severity is Severity.INFO

    files["pqc/gateway.json"] = json.dumps({"routes": [route | {"allow_classical": True}]}, indent=2)
    report = scanned(files)
    finding = one(report, "http-classical-fallback")
    assert finding.severity is Severity.HIGH
    assert '"listen": "0.0.0.0:8443"' in finding.evidence[0].snippet

    files["pqc/gateway.json"] = '{"routes": [{"listen": 5}]}'
    assert any("gateway" in note for note in scanned(files).notes)
