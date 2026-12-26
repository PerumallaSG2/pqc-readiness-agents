from __future__ import annotations

import json

import pytest

from pqc_agents.models import ProbeResult, TlsState
from pqc_agents.scanner.cbom import to_cyclonedx

FILES = {
    "svc/pom.xml": "<project><properties><java.version>21</java.version></properties></project>",
    "svc/src/main/resources/application.properties": (
        "server.port=8443\nserver.ssl.bundle=web\nspring.application.name=api\n"
        "spring.security.oauth2.resourceserver.jwt.issuer-uri=https://issuer.example.com\n"
    ),
    "svc/src/main/java/a/C.java": """
        @RestController class C { @GetMapping("/x") void run() {
            KeyPairGenerator.getInstance("RSA"); Signature.getInstance("SHA256withRSA");
            Cipher.getInstance("AES/GCM/NoPadding"); Cipher.getInstance("DES/CBC/PKCS5Padding");
            MessageDigest.getInstance("SHA-256"); Mac.getInstance("HmacSHA256"); KeyAgreement.getInstance("ECDH");
            KeyPairGenerator.getInstance("ML-KEM-768"); SSLContext.getInstance("TLSv1.2");
        } }""",
    "nginx.conf": "ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519:prime256v1;\n",
    "sshd_config": "KexAlgorithms curve25519-sha256\n",
    "docker-compose.yml": 'services:\n  db:\n    image: postgres:16\n    ports: ["5432:5432"]\n',
}


@pytest.fixture
def bom(scanned, make_cert):
    cert, key = make_cert("rsa")
    report = scanned(FILES | {"certs/a.crt": cert.read_text(), "certs/a.key": key.read_text()})
    report.probes = [
        ProbeResult(
            endpoint_id="api:8443", host="127.0.0.1", port=8443, state=TlsState.FALLBACK, tls_version="TLSv1.3",
            group="X25519MLKEM768", classical_group="X25519", certificate_algorithm="RSA-2048",
        )
    ]  # fmt: skip
    return to_cyclonedx(report)


def test_it_is_valid_cyclonedx_1_6(bom):
    schema = pytest.importorskip("cyclonedx.schema", reason="needs cyclonedx-python-lib[json-validation]")
    from cyclonedx.validation.json import JsonStrictValidator

    error = JsonStrictValidator(schema.SchemaVersion.V1_6).validate_str(json.dumps(bom))
    assert error is None, error


def test_algorithms(bom):
    found = {
        c["name"]: c["cryptoProperties"]["algorithmProperties"]
        for c in bom["components"]
        if c["cryptoProperties"]["assetType"] == "algorithm"
    }
    assert found["SHA256withRSA"] == {"primitive": "signature", "nistQuantumSecurityLevel": 0}
    assert found["ML-KEM-768"] == {"primitive": "kem", "nistQuantumSecurityLevel": 3}
    assert found["AES/GCM/NoPadding"] == {"primitive": "ae", "mode": "gcm"}
    assert found["ECDH"]["primitive"] == "key-agree"
    assert found["HmacSHA256"]["primitive"] == "mac"


def test_evidence_has_file_and_line(bom):
    des = next(c for c in bom["components"] if c["name"].startswith("DES"))
    assert des["evidence"]["occurrences"] == [{"location": "svc/src/main/java/a/C.java", "line": 4}]


def test_services_and_their_tls(bom):
    services = {s["name"]: s for s in bom["services"]}
    assert services["api"]["endpoints"] == ["https://127.0.0.1:8443"]
    assert {"name": "pqc:tls", "value": "plaintext"} in services["db"]["properties"]
    needs = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert needs["service/api:8443"] == ["crypto/protocol/tls/api:8443"]
    assert "crypto/algorithm/x25519mlkem768/kem" in needs["crypto/protocol/tls/api:8443"]
    assert "service/db:5432" not in needs


def test_references_exist_and_are_unique(bom):
    refs = [c["bom-ref"] for c in bom["components"]] + [s["bom-ref"] for s in bom["services"]]
    assert len(refs) == len(set(refs))
    assert {r for d in bom["dependencies"] for r in [d["ref"], *d["dependsOn"]]} <= set(refs)


def test_no_key_material_and_no_local_path(bom, make_cert, tmp_path):
    text = json.dumps(bom)
    assert make_cert("rsa")[1].read_text().splitlines()[1] not in text
    assert str(tmp_path) not in text
