from __future__ import annotations

from pathlib import Path

import pytest

from pqc_agents.models import Exposure, Risk, Severity
from pqc_agents.scanner import der, placeholders, scan
from pqc_agents.scanner.files import mask
from pqc_agents.scanner.gitignore import is_ignored
from pqc_agents.scanner.severity import peer_exposure, severity

PROPERTIES = "svc/src/main/resources/application.properties"


def pom(java: int | str) -> str:
    return f"<project><properties><java.version>{java}</java.version></properties></project>"


def test_severity_order():
    ranks = list(Severity)
    for exposure in Exposure:
        order = [severity(r, exposure) for r in (Risk.PLAINTEXT, Risk.HARVEST_NOW, Risk.FORGEABLE, Risk.OK)]
        assert order == sorted(order, key=ranks.index)
    assert severity(Risk.PLAINTEXT, Exposure.PUBLIC) is Severity.CRITICAL
    assert severity(Risk.PLAINTEXT, Exposure.LOCAL) is Severity.LOW


@pytest.mark.parametrize(
    ("host", "exposure"),
    [
        ("localhost", Exposure.LOCAL),
        ("127.0.0.5", Exposure.LOCAL),
        ("ledger", Exposure.INTERNAL),
        ("10.1.2.3", Exposure.INTERNAL),
        ("db.prod.svc", Exposure.INTERNAL),
        ("api.example.com", Exposure.PUBLIC),
    ],
)
def test_peer_exposure(host, exposure):
    assert peer_exposure(host) is exposure


def test_placeholders():
    assert placeholders.spring("${A:http://${B:localhost}:${C:80}}") == "http://localhost:80"
    assert placeholders.spring("${a.b}/x", {"a.b": "v"}) == "v/x"
    assert placeholders.spring("${SELF}", {"SELF": "${SELF}"}) == "${SELF}"
    assert placeholders.compose("${A:-1}:${B-2}:${C}") == "1:2:${C}"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("spring.datasource.password=${DB:hunter2}", "hunter2"),
        ("url: postgres://bob:hunter2@db/x", "hunter2"),
        ('POSTGRES_PASSWORD: "hunter2 x"', "hunter2"),
        ("jdbc:postgresql://db/x?user=a&password=hunter2&ssl=true", "hunter2"),
    ],
)
def test_masking(text, secret):
    assert secret not in mask(text)


def test_outgoing_connections(scanned):
    report = scanned(
        {
            "svc/pom.xml": pom(21),
            PROPERTIES: (
                "spring.application.name=api\n"
                "spring.kafka.bootstrap-servers=${K:kafka}:9092\n"
                "spring.datasource.url=jdbc:postgresql://${H:localhost}:5434/x\n"
                "peer.url=${PEER:http://ledger:8083}\n"
                "partner.url=http://api.example.com\n"
                "safe.url=https://api.example.com\n"
            ),
        }
    )
    found = {
        (f.rule, f.severity, f.evidence[0].line) for f in report.findings if f.rule != "jdk-no-hybrid-tls"
    }
    assert found == {
        ("kafka-client-plaintext", Severity.HIGH, 2),
        ("postgres-client-plaintext", Severity.LOW, 3),
        ("http-client-plaintext", Severity.HIGH, 4),
        ("http-client-plaintext", Severity.CRITICAL, 5),
    }


@pytest.mark.parametrize(
    ("java", "extra", "expected"),
    [
        (21, "SSL", {"kafka-client-classical-tls", "postgres-client-classical-tls", "jdk-no-hybrid-tls"}),
        (27, "SASL_SSL", set()),
        (27, "SASL_PLAINTEXT", {"kafka-client-plaintext"}),
    ],
)
def test_encrypted_connections_depend_on_the_java_version(scanned, rules, java, extra, expected):
    report = scanned(
        {
            "svc/pom.xml": pom(java),
            PROPERTIES: (
                f"spring.kafka.bootstrap-servers=k:9092\nspring.kafka.properties.security.protocol={extra}\n"
                "spring.datasource.url=jdbc:postgresql://db/x?sslmode=verify-full\n"
            ),
        }
    )
    assert rules(report) == expected


@pytest.mark.parametrize("mode", ["disable", "prefer"])
def test_sslmode_that_does_not_force_tls(scanned, rules, mode):
    report = scanned({PROPERTIES: f"spring.datasource.url=jdbc:postgresql://db/x?sslmode={mode}"})
    assert rules(report) == {"postgres-client-plaintext"}


@pytest.mark.parametrize(
    ("java", "settings", "rule"),
    [
        (21, "server.ssl.bundle=web", "http-classical-tls"),
        (27, "server.ssl.bundle=web", "http-classical-fallback"),
        (
            27,
            "server.ssl.bundle=web\nspring.ssl.bundle.pem.web.options.enabled-protocols=TLSv1.2",
            "http-classical-tls",
        ),
        (27, "server.ssl.bundle=web\nserver.ssl.enabled=false", "http-plaintext"),
        (27, "", "http-plaintext"),
    ],
)
def test_spring_server_tls(scanned, one, java, settings, rule):
    report = scanned({"svc/pom.xml": pom(java), PROPERTIES: f"server.port=8443\n{settings}"})
    assert one(report, rule).endpoint_id == "svc:8443"


def test_old_protocols_in_spring(scanned, one):
    report = scanned(
        {PROPERTIES: "server.port=1\nserver.ssl.key-store=k\nserver.ssl.enabled-protocols=TLSv1.1,TLSv1.2"}
    )
    assert one(report, "tls-legacy-protocol").algorithm == "TLSV1.1"
    assert one(report, "tls13-disabled")


def test_java_version_of_the_image_beats_the_build_file(scanned):
    report = scanned(
        {
            "pom.xml": pom(21),
            "a/pom.xml": "<project/>",
            "a/Dockerfile": "FROM maven:3 AS build\nFROM eclipse-temurin:27-jre\n",
            "a/src/main/resources/application.properties": "server.port=1\nserver.ssl.certificate=c",
            "b/pom.xml": "<project/>",
            "b/src/main/resources/application.properties": "server.port=2\nserver.ssl.certificate=c",
        }
    )
    found = {f.endpoint_id: f.rule for f in report.findings if f.endpoint_id}
    assert found == {"a:1": "http-classical-fallback", "b:2": "http-classical-tls"}


@pytest.mark.parametrize(
    ("file", "text", "rule"),
    [
        ("Dockerfile", "FROM eclipse-temurin:25.0.5_8-jre", None),
        ("Dockerfile", "FROM amazoncorretto:25.0.10-alpine", None),
        ("Dockerfile", "FROM eclipse-temurin:27-jre", None),
        ("Dockerfile", "FROM eclipse-temurin:25.0.4_7-jre", "jdk-no-hybrid-tls"),
        ("Dockerfile", "FROM eclipse-temurin:25-jre", "jdk-hybrid-depends-on-update"),
        ("Dockerfile", "FROM eclipse-temurin:26.0.2_9-jre", "jdk-no-hybrid-tls"),
        ("Dockerfile", "FROM eclipse-temurin:21-jre", "jdk-no-hybrid-tls"),
        ("pom.xml", "<java.version>25</java.version>", "jdk-hybrid-depends-on-update"),
        ("pom.xml", "<java.version>25.0.5</java.version>", None),
        ("pom.xml", "<java.version>24</java.version>", "jdk-no-hybrid-tls"),
        ("pom.xml", "<maven.compiler.source>1.8</maven.compiler.source>", "jdk-no-hybrid-tls"),
        ("build.gradle", "languageVersion = JavaLanguageVersion.of(25)", "jdk-hybrid-depends-on-update"),
    ],
)
def test_which_java_has_hybrid_tls(scanned, file, text, rule):
    findings = scanned({file: text}).findings
    assert [f.rule for f in findings] == ([rule] if rule else [])
    if rule:
        depends = rule == "jdk-hybrid-depends-on-update"
        assert findings[0].severity is (Severity.LOW if depends else Severity.MEDIUM)
        assert "25.0.5" in findings[0].why


@pytest.mark.parametrize(
    ("version", "rule", "reason"),
    [
        ("25.0.5", "http-classical-fallback", "JDK 25.0.5 still accepts"),
        ("25", "http-classical-tls", "only from update 25.0.5"),
        ("26", "http-classical-tls", "no hybrid TLS as far as known"),
    ],
)
def test_spring_tls_on_java_25_and_26(scanned, one, version, rule, reason):
    report = scanned({"svc/pom.xml": pom(version), PROPERTIES: "server.port=8443\nserver.ssl.bundle=web"})
    assert reason in one(report, rule).why


def test_nginx(scanned, one, rules):
    report = scanned(
        {
            "nginx/nginx.conf": (
                "http {\n  # ssl_protocols SSLv3;\n  ssl_protocols TLSv1 TLSv1.2;\n"
                "  server { listen 443 ssl; ssl_ecdh_curve X25519:prime256v1; }\n}\n"
            )
        }
    )
    assert one(report, "tls-legacy-protocol").severity is Severity.HIGH
    assert one(report, "tls13-disabled").evidence[0].line == 3
    assert one(report, "tls-classical-groups").algorithm == "X25519, prime256v1"
    good = scanned({"nginx/nginx.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"})
    assert rules(good) == {"tls-hybrid-groups"}


@pytest.mark.parametrize(
    ("line", "bad"),
    [
        ("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256", True),
        ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", False),
        ("KexAlgorithms +diffie-hellman-group14-sha256", False),
        ("KexAlgorithms -mlkem768x25519-sha256", True),
        ("#KexAlgorithms curve25519-sha256", False),
    ],
)
def test_sshd(scanned, rules, line, bad):
    assert rules(scanned({"etc/ssh/sshd_config": line + "\n"})) == ({"ssh-classical-kex"} if bad else set())


def test_committed_certificates_and_keys(project, make_cert, one):
    root = project({"readme.txt": "x"})
    for kind in ("rsa", "ec", "ed25519"):
        cert, key = make_cert(kind)
        (root / f"{kind}.crt").write_bytes(cert.read_bytes())
        (root / f"{kind}.key").write_bytes(key.read_bytes())
    report = scan(root)
    certificates = {
        f.evidence[0].file: f.algorithm for f in report.findings if f.rule == "certificate-classical"
    }
    keys = {f.evidence[0].file: f.algorithm for f in report.findings if f.rule == "private-key-in-repo"}
    assert certificates == {"rsa.crt": "RSA-2048", "ec.crt": "ECDSA-P256", "ed25519.crt": "Ed25519"}
    assert keys == {"rsa.key": "RSA-2048", "ec.key": "ECDSA-P256", "ed25519.key": "Ed25519"}
    body = make_cert("rsa")[1].read_text().splitlines()[1]
    assert body not in report.model_dump_json()


def test_ignored_key_is_not_called_part_of_the_repository(project, make_cert, one):
    cert, key = make_cert("rsa")
    root = project({"pqc/.gitignore": "*.pem\n"})
    (root / "pqc/dev-key.pem").write_text(key.read_text())
    (root / "pqc/dev-cert.pem").write_text(cert.read_text())
    report = scan(root)
    finding = one(report, "private-key-ignored")
    assert finding.severity is Severity.LOW
    assert "working folder" in finding.title and "not tracked" in finding.why
    assert "same machine" not in finding.why
    assert ".gitignore" in one(report, "certificate-classical").why
    assert "private-key-in-repo" not in report.model_dump_json()

    (root / "pqc/.gitignore").unlink()
    assert one(scan(root), "private-key-in-repo").severity is Severity.HIGH


@pytest.mark.parametrize(
    ("files", "path", "expected"),
    [
        ({".gitignore": "*.pem"}, "a/b/k.pem", True),
        ({".gitignore": "# *.pem\n\n*.key"}, "k.pem", False),
        ({".gitignore": "certs/"}, "x/certs/k.pem", True),
        ({".gitignore": "certs/"}, "certs", False),
        ({".gitignore": "/k.pem"}, "a/k.pem", False),
        ({".gitignore": "a/*.pem"}, "a/k.pem", True),
        ({".gitignore": "a/*.pem"}, "a/b/k.pem", False),
        ({".gitignore": "a/**/k.pem"}, "a/b/c/k.pem", True),
        ({".gitignore": "a/**"}, "a/b/k.pem", True),
        ({".gitignore": "*.pem\n!k.pem"}, "k.pem", False),
        ({".gitignore": "*.pem", "a/.gitignore": "!k.pem"}, "a/k.pem", False),
        ({".gitignore": "certs/\n!certs/k.pem"}, "certs/k.pem", True),
        ({".gitignore": "k[0-9].p?m"}, "k1.pem", True),
        ({".gitignore": "k[!0-9].pem"}, "k1.pem", False),
        ({".gitignore": "[z-a].pem"}, "k.pem", False),
        ({"other/.gitignore": "*.pem"}, "a/k.pem", False),
    ],
)
def test_gitignore_rules(files, path, expected):
    assert is_ignored(path, files, files.__getitem__) is expected


def test_unreadable_pem_is_noted_not_raised(scanned):
    text = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    assert any("could not be read" in note for note in scanned({"x.crt": text}).notes)


def test_post_quantum_public_key():
    # SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING }
    algorithm = bytes.fromhex("300b0609608648016503040312")
    node = der.Node(0x30, algorithm + bytes.fromhex("0302 0000"))
    assert der.public_key(node) == "ML-DSA-65"


def test_broken_files_do_not_stop_the_scan(project):
    root = project(
        {
            "docker-compose.yml": "services: [",
            "src/main/resources/application.yml": "a: [",
            "src/main/java/A.java": "class A { void x( { MessageDigest.getInstance(",
        }
    )
    (root / "blob.bin").write_bytes(bytes(range(256)))
    (root / "link").symlink_to("/etc/hostname")
    report = scan(root)
    assert sum("not valid YAML" in note for note in report.notes) == 2
    assert any("symbolic links" in note for note in report.notes)


def test_a_missing_target_is_an_error(tmp_path: Path):
    with pytest.raises(NotADirectoryError):
        scan(tmp_path / "nothing")
