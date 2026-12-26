"""Every endpoint and configuration rule in one place: its title, why it matters and what to do.

Rules for Java code are built in java_crypto.py and are named "java-<family>-<use>".
"""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Risk

HYBRID = "X25519MLKEM768"
HYBRID_JDK = "JDK 27, or 25 with update 25.0.5 or newer"


@dataclass(frozen=True)
class Rule:
    title: str
    risk: Risk
    why: str
    fix: str


READABLE = "Nothing is encrypted, so anyone on the network path can read and change this traffic today."
_RECORDED = (
    "Without a hybrid group the key exchange is classical (RSA, DH or elliptic curve). Someone can record that "
    "traffic today and decrypt it once a large quantum computer exists."
)

RULES: dict[str, Rule] = {
    # Listening endpoints
    "http-plaintext": Rule(
        "HTTP endpoint without TLS",
        Risk.PLAINTEXT,
        READABLE,
        f"Bind the service to 127.0.0.1 and put a TLS 1.3 gateway in front that only accepts {HYBRID}.",
    ),
    "http-classical-tls": Rule(
        "HTTPS endpoint without confirmed post-quantum key exchange",
        Risk.HARVEST_NOW,
        _RECORDED,
        f"Run on {HYBRID_JDK}, or put a TLS 1.3 gateway with {HYBRID} in front.",
    ),
    "http-classical-fallback": Rule(
        "HTTPS endpoint still accepts classical clients",
        Risk.HARVEST_NOW,
        "Clients that support the hybrid group are protected, but older clients still get a classical key exchange "
        "and their traffic can be recorded now and decrypted later.",
        f"When every client supports it, allow only {HYBRID}.",
    ),
    "http-hybrid-tls": Rule(
        "HTTPS endpoint with hybrid post-quantum key exchange",
        Risk.OK,
        f"The configuration allows only {HYBRID}. This protects the key exchange; the certificate signature is a "
        "separate question.",
        "Keep checking it with the live probe.",
    ),
    "kafka-plaintext": Rule(
        "Kafka listener without TLS",
        Risk.PLAINTEXT,
        READABLE,
        "Publish the port on 127.0.0.1 only, or give the broker an SSL listener.",
    ),
    "kafka-classical-tls": Rule(
        "Kafka TLS listener without confirmed post-quantum key exchange",
        Risk.HARVEST_NOW,
        _RECORDED + " Kafka uses the TLS of the JDK it runs on; which JDK the image has was not checked.",
        f"Run broker and clients on {HYBRID_JDK}, with TLS 1.3.",
    ),
    "postgres-plaintext": Rule(
        "PostgreSQL port without TLS",
        Risk.PLAINTEXT,
        READABLE + " The official image starts with ssl=off unless it is told otherwise.",
        "Publish the port on 127.0.0.1 only, or turn on ssl with TLS 1.3.",
    ),
    "postgres-classical-tls": Rule(
        "PostgreSQL TLS, post-quantum key exchange not confirmed",
        Risk.HARVEST_NOW,
        _RECORDED
        + " Hybrid groups need a server built with OpenSSL 3.5 or newer; the configuration does not show it.",
        f"Use an image with OpenSSL 3.5+ and check with the live probe that {HYBRID} is chosen.",
    ),
    "tcp-plaintext": Rule(
        "Service port without TLS",
        Risk.PLAINTEXT,
        READABLE + " This image has no TLS in its default configuration.",
        "Publish the port on 127.0.0.1 only, or turn on TLS.",
    ),
    # Outgoing connections
    "http-client-plaintext": Rule(
        "Calls another service over http://",
        Risk.PLAINTEXT,
        READABLE,
        "Use an https:// address, ideally of a gateway with hybrid key exchange.",
    ),
    "kafka-client-plaintext": Rule(
        "Kafka client without TLS",
        Risk.PLAINTEXT,
        READABLE,
        "Set spring.kafka.security.protocol=SSL (or SASL_SSL) once the broker has a TLS listener.",
    ),
    "kafka-client-classical-tls": Rule(
        "Kafka client TLS without confirmed post-quantum key exchange",
        Risk.HARVEST_NOW,
        _RECORDED,
        f"Run the client and the broker on {HYBRID_JDK}, with TLS 1.3.",
    ),
    "postgres-client-plaintext": Rule(
        "Database connection without enforced TLS",
        Risk.PLAINTEXT,
        "The connection doesn't insist on encryption, so queries and results can travel as plain text.",
        "Turn on TLS in the database and add sslmode=verify-full to the URL.",
    ),
    "postgres-client-classical-tls": Rule(
        "Database TLS without confirmed post-quantum key exchange",
        Risk.HARVEST_NOW,
        _RECORDED,
        f"Run the service on {HYBRID_JDK}, and the database on OpenSSL 3.5 or newer.",
    ),
    # Settings
    "jdk-no-hybrid-tls": Rule(
        "Java version has no post-quantum TLS",
        Risk.HARVEST_NOW,
        f"As far as known, this version's own TLS can't negotiate {HYBRID}. JDK 27 and update 25.0.5 do it by default "
        "(JEP 527). Every connection made with this JDK's own TLS uses a classical key exchange.",
        f"Move to {HYBRID_JDK}, or terminate TLS in a gateway that supports the hybrid group.",
    ),
    "jdk-hybrid-depends-on-update": Rule(
        "Java 25 has post-quantum TLS only from update 25.0.5",
        Risk.HARVEST_NOW,
        f"Update 25.0.5 (October 2026) turned on {HYBRID} by default; older updates of 25 don't have it. This file "
        "names no update, so it can be either.",
        "Check with java -version that the server runs 25.0.5 or newer, and write the full version in the image tag.",
    ),
    "tls-legacy-protocol": Rule(
        "Outdated TLS version allowed",
        Risk.WEAK_CLASSICAL,
        "SSL, TLS 1.0 and TLS 1.1 are retired and have known attacks that need no quantum computer.",
        "Allow TLS 1.3 only, or TLS 1.3 and 1.2 while old clients remain.",
    ),
    "tls13-disabled": Rule(
        "TLS 1.3 is not allowed",
        Risk.HARVEST_NOW,
        "Hybrid key exchange exists only in TLS 1.3. Without it every connection is classical and can be recorded "
        "now and decrypted later.",
        "Add TLS 1.3 to the allowed protocols.",
    ),
    "tls-classical-groups": Rule(
        "Key exchange list has no hybrid group",
        Risk.HARVEST_NOW,
        f"This list replaces the defaults. {HYBRID} is not in it, so hybrid key exchange is off even when the TLS "
        "library supports it.",
        f"Put {HYBRID} first in the list, or remove the setting on OpenSSL 3.5 and newer.",
    ),
    "tls-hybrid-groups": Rule(
        "Key exchange list has a hybrid group",
        Risk.OK,
        f"{HYBRID} (or another hybrid group) is in the list. Classical groups in the same list are still accepted.",
        "Check with the live probe that the server really picks it.",
    ),
    "ssh-classical-kex": Rule(
        "SSH key exchange list has no post-quantum method",
        Risk.HARVEST_NOW,
        "The list leaves out mlkem768x25519-sha256 and sntrup761x25519-sha512, so recorded SSH sessions can be "
        "decrypted later. Current OpenSSH versions have them on by default.",
        "Put mlkem768x25519-sha256 first in KexAlgorithms, or remove the line on a current OpenSSH.",
    ),
    "jwt-config-classical": Rule(
        "Tokens are checked with a classical signature",
        Risk.FORGEABLE,
        "RSA and elliptic-curve signatures can be forged once a large quantum computer exists. Tokens live only for a "
        "short time, so this can wait longer than the key exchange.",
        "Plan the move to ML-DSA (FIPS 204) when the identity provider supports it.",
    ),
    "certificate-classical": Rule(
        "Certificate with a classical signature key",
        Risk.FORGEABLE,
        "Whoever breaks this key with a quantum computer can pretend to be this server. Recorded traffic is not "
        "affected by it; that depends on the key exchange.",
        "Keep certificates short-lived and plan for ML-DSA (FIPS 204) certificates before 2030.",
    ),
    "certificate-pq": Rule(
        "Certificate with a post-quantum key",
        Risk.OK,
        "The key uses a NIST post-quantum signature.",
        "Nothing to do.",
    ),
    "private-key-in-repo": Rule(
        "Private key among the project files, not covered by .gitignore",
        Risk.WEAK_CLASSICAL,
        "Once this file is committed, everyone who can read the repository has the key. That breaks it today, no matter "
        "which algorithm it uses.",
        "Load the key from a secret store. If it was ever committed, replace it and remove it from the history.",
    ),
    "private-key-ignored": Rule(
        "Private key in the working folder, ignored by git",
        Risk.WEAK_CLASSICAL,
        "The key lies in the working folder as a plain file. A .gitignore rule keeps it out of git, so it is not "
        "tracked unless it was added before that rule. Anyone who can read this folder can still copy it, which is "
        "fine for a development key only.",
        "Use it for development only, and load the production key from a secret store.",
    ),
}
