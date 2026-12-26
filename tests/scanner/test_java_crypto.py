from __future__ import annotations

import pytest

from pqc_agents.models import Risk, Severity
from pqc_agents.scanner import java_crypto

FILE = "src/main/java/a/Crypto.java"

CLASSICAL = """
import java.security.*;
class Crypto {
    static final String ALG = "RSA";
    void run() throws Exception {
        KeyPairGenerator.getInstance(ALG);
        KeyFactory.getInstance("EC");
        KeyPairGenerator.getInstance("X25519");
        KeyPairGenerator.getInstance("Ed25519");
        Signature.getInstance("SHA256withRSA");
        Signature.getInstance("SHA256withECDSA");
        Signature.getInstance("SHA1withRSA");
        javax.crypto.KeyAgreement.getInstance("DH");
        KeyFactory.getInstance("DSA");
    }
}
"""


@pytest.fixture(params=["semgrep", "regex"])
def engine(request, monkeypatch):
    if request.param == "regex":
        monkeypatch.setattr(java_crypto, "semgrep_path", lambda: None)
    elif not java_crypto.semgrep_path():
        pytest.skip("semgrep is not installed")
    return request.param


def risks(report):
    return {f.rule: f.risk for f in report.findings if f.rule.startswith("java-")}


def test_classical_public_key_algorithms(engine, scanned):
    report = scanned({FILE: CLASSICAL})
    expected = {
        "java-rsa-keygen": Risk.FORGEABLE,
        "java-ec-key-factory": Risk.FORGEABLE,
        "java-xdh-keygen": Risk.HARVEST_NOW,
        "java-eddsa-keygen": Risk.FORGEABLE,
        "java-rsa-signature": Risk.FORGEABLE,
        "java-ec-signature": Risk.FORGEABLE,
        "java-sha1-signature": Risk.WEAK_CLASSICAL,
        "java-dh-key-agreement": Risk.HARVEST_NOW,
        "java-dsa-key-factory": Risk.FORGEABLE,
    }
    if engine == "regex":
        del expected["java-rsa-keygen"]  # kept in a constant: only Semgrep follows it, and the notes say so
        assert any("Semgrep is not installed" in note for note in report.notes)
    assert risks(report) == expected


def test_symmetric_hash_and_tls(engine, scanned):
    report = scanned(
        {
            FILE: """
            class Crypto { void run() {
                MessageDigest.getInstance("MD5"); MessageDigest.getInstance("SHA-1"); MessageDigest.getInstance("SHA-256");
                Cipher.getInstance("DES/CBC/PKCS5Padding"); Cipher.getInstance("DESede");
                Cipher.getInstance("AES"); Cipher.getInstance("AES/GCM/NoPadding");
                Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
                Mac.getInstance("HmacSHA256");
                KeyGenerator.getInstance("AES");
                SSLContext.getInstance("TLSv1.1"); SSLContext.getInstance("TLSv1.2"); SSLContext.getInstance("TLS");
                KeyPairGenerator.getInstance("ML-KEM-768");
            } }"""
        }
    )
    assert risks(report) == {
        "java-md5-digest": Risk.WEAK_CLASSICAL,
        "java-sha1-digest": Risk.WEAK_CLASSICAL,
        "java-sha2-digest": Risk.OK,
        "java-des-cipher": Risk.WEAK_CLASSICAL,
        "java-3des-cipher": Risk.WEAK_CLASSICAL,
        "java-ecb-cipher": Risk.WEAK_CLASSICAL,
        "java-aes-cipher": Risk.OK,
        "java-rsa-cipher": Risk.HARVEST_NOW,
        "java-hmac-mac": Risk.OK,
        "java-aes-secret-key": Risk.OK,
        "java-legacy-tls": Risk.WEAK_CLASSICAL,
        "java-tls12-tls": Risk.HARVEST_NOW,
        "java-tls-tls": Risk.OK,
        "java-mlkem-keygen": Risk.OK,
    }
    assert all(f.severity is Severity.INFO for f in report.findings if f.risk is Risk.OK)


def test_token_algorithms(engine, scanned):
    report = scanned(
        {
            FILE: """
            class Crypto { void run() {
                Jwts.builder().signWith(key, SignatureAlgorithm.RS256);
                new JWSHeader(JWSAlgorithm.ES256);
                Algorithm.HMAC256(secret);
                use(JWEAlgorithm.RSA_OAEP_256);
            } }"""
        }
    )
    found = sorted((f.rule, f.algorithm, f.risk) for f in report.findings)
    assert found == [
        ("java-ec-jwt", "ES256", Risk.FORGEABLE),
        ("java-hmac-jwt", "HMAC256", Risk.OK),
        ("java-rsa-jwt", "RS256", Risk.FORGEABLE),
        ("java-rsa-jwt", "RSA_OAEP_256", Risk.HARVEST_NOW),
    ]


def test_names_and_comments_do_not_match(engine, scanned):
    report = scanned(
        {
            "src/main/java/a/RSAPayment.java": """
            /** Not used: KeyPairGenerator.getInstance("RSA") */
            class RSAPayment {
                // Signature.getInstance("SHA256withRSA"); MD5, DES and SHA-1 are only words here
                String note = "RSA MD5 DES http://example.com";
                RSAPayment getInstance(String name) { return Registry.getInstance("RSA"); }
                void add() { totals.md5(); SignatureAlgorithmPicker.pick("RS256"); }
            }"""
        }
    )
    assert report.findings == []


def test_key_used_for_encryption_in_the_same_file_is_harvest_now(engine, scanned):
    report = scanned(
        {
            FILE: """class Crypto { void run() {
                KeyPairGenerator.getInstance("EC"); KeyAgreement.getInstance("ECDH"); KeyPairGenerator.getInstance("RSA");
            } }"""
        }
    )
    assert risks(report)["java-ec-keygen"] is Risk.HARVEST_NOW
    assert risks(report)["java-rsa-keygen"] is Risk.FORGEABLE


def test_named_groups(engine, scanned, one):
    report = scanned(
        {FILE: 'class C { void r() { p.setNamedGroups(new String[]{"x25519", "secp256r1"}); } }'}
    )
    assert one(report, "tls-classical-groups").algorithm == "x25519, secp256r1"
    report = scanned({FILE: 'class C { void r() { p.setNamedGroups(new String[]{"X25519MLKEM768"}); } }'})
    assert one(report, "tls-hybrid-groups").risk is Risk.OK


def test_same_line_twice_is_one_finding_with_two_places(engine, scanned, one):
    line = (
        '    void {}() {{ MessageDigest.getInstance("MD5"); }}\n'.replace("{}", "x")
        .replace("{{", "{")
        .replace("}}", "}")
    )
    report = scanned({FILE: "class C {\n" + line + "\n" + line + "}\n"})
    assert [e.line for e in one(report, "java-md5-digest").evidence] == [2, 4]


def test_ids_survive_unrelated_edits(engine, scanned):
    before = scanned({FILE: CLASSICAL})
    after = scanned({FILE: "// new header\n\n" + CLASSICAL})
    assert {f.id for f in before.findings} == {f.id for f in after.findings}
    assert before.findings[0].evidence[0].line + 2 == after.findings[0].evidence[0].line


def test_hard_coded_secret_is_not_quoted(engine, scanned, one):
    report = scanned(
        {
            FILE: 'class C { void r() { Mac.getInstance("HmacSHA256").init(new Key("hunter2-key", "HmacSHA256")); } }'
        }
    )
    snippet = one(report, "java-hmac-mac").evidence[0].snippet
    assert "hunter2" not in report.model_dump_json()
    assert 'getInstance("HmacSHA256")' in snippet


def test_name_chosen_at_run_time_is_noted(scanned):
    if not java_crypto.semgrep_path():
        pytest.skip("semgrep is not installed")
    report = scanned({FILE: "class C { void r(String name) { Signature.getInstance(name); } }"})
    assert report.findings == []
    assert any("chosen at run time" in note for note in report.notes)


def test_test_sources_are_skipped_and_noted(scanned):
    report = scanned({"src/test/java/a/T.java": CLASSICAL, "target/T.java": CLASSICAL})
    assert report.findings == []
    assert any("src/test" in note and "target/" in note for note in report.notes)
