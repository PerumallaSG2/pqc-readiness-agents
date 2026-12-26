"""Work that a person has to do. Findings about the same subject become one action, so the plan stays short."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from ..models import Action, ActionKind, Finding, Risk, Severity
from . import ids

MAX_PLACES = 8
HYBRID_JAVA = "JDK 27, or JDK 25 from update 25.0.5"
_ORDER = list(Severity)


@dataclass(frozen=True)
class Topic:
    title: str
    reason: str
    risk_note: str
    steps: tuple[str, ...]


TOPICS: dict[str, Topic] = {
    "private-key": Topic(
        "Replace private keys that are stored in the repository",
        "Anyone with access to the repository has these keys, so they protect nothing today.",
        "Everything that uses the old key stops working until it has the new one.",
        (
            "Create a new key and certificate, and roll them out.",
            "Revoke the old certificate, or remove the old public key wherever it is trusted.",
            "Load the new key from a secret store or a mounted file. Don't commit it.",
            "Remove the old key from the repository and its history. This alone is not enough: treat the old key as known.",
        ),
    ),
    "local-key": Topic(
        "Check the private keys in the working folder",
        "Git ignores these files now, but a key that was committed before the ignore rule was added is still in the history.",
        "",
        (
            "Run `git log --all -- <file>`. If it shows commits, treat the key as known and replace it.",
            "Use these keys for development only.",
        ),
    ),
    "weak": Topic(
        "Replace algorithms that are already weak",
        "These can be attacked with ordinary computers. That is a problem now, with or without quantum computers.",
        "Stored data, old signatures and other systems may still need the old algorithm for reading during a move.",
        (
            "Check what each place is for. MD5 or SHA-1 as a cache key or file checksum is not a security problem.",
            "MD5 and SHA-1 for security: use SHA-256 or SHA-384. For passwords use Argon2id or bcrypt, not a plain hash.",
            "DES, 3DES, RC4, Blowfish and AES in ECB mode: use AES-GCM with a new random nonce for every message.",
            "TLS 1.0 and 1.1: allow TLS 1.3, plus 1.2 only while old clients need it.",
            "Keep reading old data with the old algorithm, write only with the new one, and convert the rest in a job.",
        ),
    ),
    "kafka": Topic(
        "Encrypt Kafka traffic",
        "Brokers and clients exchange messages in plaintext or with a classical key exchange. pqgate only forwards HTTP, "
        "so it can't protect this.",
        "Every client has to change together with the broker. TLS also costs CPU, because the broker can't use zero-copy "
        "any more.",
        (
            "Until this is done, keep the brokers on loopback or a private network.",
            "Add a second listener with protocol SSL (or SASL_SSL) to the broker, with ssl.enabled.protocols=TLSv1.3.",
            (
                f"Kafka uses the TLS of its JDK. Hybrid key exchange needs {HYBRID_JAVA}, on the broker and on every "
                "client. Check which Java versions your Kafka release supports."
            ),
            "Move clients to security.protocol=SSL, then remove the PLAINTEXT listener.",
            "To refuse classical clients, start the broker with -Djdk.tls.namedGroups=X25519MLKEM768.",
            "If the JDK can't change yet, plain TLS 1.3 is still a real gain: it stops reading today, not recording for later.",
        ),
    ),
    "postgres": Topic(
        "Encrypt PostgreSQL connections",
        "Queries, results and passwords cross the connection in plaintext or with a classical key exchange. pqgate only "
        "forwards HTTP, so it can't protect this.",
        "Clients without TLS are refused once hostssl is enforced. A major version upgrade needs a dump or pg_upgrade.",
        (
            "Until this is done, keep the database on loopback or a private network.",
            "On the server set ssl=on, ssl_min_protocol_version='TLSv1.3' and a certificate.",
            (
                "Hybrid key exchange needs PostgreSQL 18 or newer built with OpenSSL 3.5 or newer. There, set "
                "ssl_groups='X25519MLKEM768' (add ':X25519' while older clients remain)."
            ),
            "In pg_hba.conf use hostssl instead of host for remote addresses.",
            (
                "In the JDBC URL set sslmode=verify-full and sslrootcert. The driver uses the TLS of the JDK, so the client "
                f"also needs {HYBRID_JAVA}."
            ),
            (
                "Check a real connection: SELECT ssl, version, cipher FROM pg_stat_ssl. It does not show the group, so probe "
                "the port as well."
            ),
        ),
    ),
    "other-port": Topic(
        "Protect the other open ports",
        "These ports are not HTTP, so pqgate can't stand in front of them.",
        "Clients need the new address or TLS settings at the same time.",
        (
            "Bind the port to loopback or a private network if other machines don't need it.",
            "Otherwise turn on the product's own TLS 1.3, on a build with OpenSSL 3.5 or newer.",
            "Set its key exchange list to X25519MLKEM768 and check it with a live probe.",
        ),
    ),
    "http-by-hand": Topic(
        "Finish these HTTP endpoints by hand",
        "The files don't show a change here that is safe to make automatically.",
        "Clients that can't do TLS 1.3 with X25519MLKEM768 are refused once classical groups are off.",
        (
            (
                "If TLS already works with the hybrid group but classical clients still get in: allow only X25519MLKEM768 when "
                "all clients support it. In pqgate that is allow_classical=false; in Java it is "
                "-Djdk.tls.namedGroups=X25519MLKEM768."
            ),
            "If the endpoint has no hybrid TLS: put pqgate in front and bind the service to 127.0.0.1.",
        ),
    ),
    "service-calls": Topic(
        "Encrypt calls between services",
        "These calls use http://. On one machine they never touch the network, but they become readable as soon as a "
        "service moves to another host.",
        "The calling service must trust the certificate of the service it calls.",
        (
            "Calls to localhost can stay as they are while both services run on the same machine.",
            "For calls to another machine, use the https:// address of a gateway in front of the called service.",
            (
                "The caller needs hybrid TLS as well. A Java client on JDK 21 has none, so pqgate would refuse it. Move the "
                f"caller to {HYBRID_JAVA}, or set allow_classical for that route until then."
            ),
            (
                "Internal paths are blocked on the public gateway routes. Give internal callers a route of their own on a "
                "private address."
            ),
        ),
    ),
    "tls-settings": Topic(
        "Change TLS settings that keep hybrid key exchange off",
        "Hybrid key exchange exists only in TLS 1.3, and only when the hybrid group is allowed.",
        "Clients without TLS 1.3 are refused if you also remove TLS 1.2.",
        (
            "Allow TLSv1.3 in the protocol list.",
            (
                "Put X25519MLKEM768 first in the list of groups (named groups, curves), or remove the list when the TLS "
                "library already prefers it."
            ),
            f"The TLS library must support the group: OpenSSL 3.5 or newer, Go 1.24 or newer, or {HYBRID_JAVA}.",
        ),
    ),
    "code-key-exchange": Topic(
        "Replace classical key exchange and encryption in the code",
        "What RSA, DH or ECDH protects today can be recorded and decrypted later. Code like this is never rewritten "
        "automatically: the other side and stored data have to change with it.",
        "Old ciphertexts and partners that only know the old algorithm still have to work during the move.",
        (
            "Find out what each place protects and for how long it must stay secret. Start with the longest.",
            (
                "Use a hybrid: ML-KEM-768 (FIPS 203) together with X25519, and derive an AES-256-GCM key from both secrets "
                "with HKDF."
            ),
            "On JDK 24 or newer use javax.crypto.KEM with ML-KEM. On older versions use a current Bouncy Castle.",
            "Store an algorithm name and key id with every ciphertext, so the next change is easier.",
            "Encrypt data that must stay secret again with the new scheme. Copies that already leaked can't be protected.",
        ),
    ),
    "jwt": Topic(
        "Plan post-quantum signatures for tokens",
        "RS256, PS256, ES256 and EdDSA signatures can be forged once a large quantum computer exists. Tokens live for "
        "minutes, so this is less urgent than key exchange, where recorded data stays useful.",
        "ML-DSA-65 signatures are about 3.3 kB. A token that carries one can exceed the 8 kB header limit of many servers.",
        (
            "Keep token lifetimes short and make sure keys can be rotated through the JWKS endpoint.",
            "Accept only the algorithms you expect. Never take the algorithm from the token alone.",
            "Ask the identity provider and the JWT library when they support ML-DSA (FIPS 204).",
            (
                "If one party both signs and checks the tokens, HS256 with a random 256-bit key is already safe against "
                "quantum computers. It does not fit when others verify, because they could then sign too."
            ),
            "For the move: publish both keys, accept both algorithms, switch signing, then drop the old one.",
        ),
    ),
    "code-signatures": Topic(
        "Plan post-quantum signatures in the code",
        "RSA, DSA and elliptic-curve signatures can be forged once a large quantum computer exists. NIST deprecates them "
        "after 2030 and disallows them after 2035 (IR 8547). Old signatures only matter if someone still relies on them "
        "then.",
        "ML-DSA keys and signatures are kilobytes, not bytes. Database columns, headers and protocols may be too small.",
        (
            (
                "List what is signed, who verifies it and for how many years. Long-lived signatures (contracts, firmware, "
                "audit logs) come first."
            ),
            "Use ML-DSA-65 (FIPS 204) for general use. SLH-DSA (FIPS 205) fits rare signatures that must last very long.",
            'On JDK 24 or newer it is Signature.getInstance("ML-DSA"). On older versions use a current Bouncy Castle.',
            "During the move, sign with both the old and the new algorithm and verify both.",
        ),
    ),
    "certificate": Topic(
        "Plan post-quantum certificates",
        "The certificate proves who the server is, with an RSA or elliptic-curve key. The hybrid key exchange does not "
        "change that. An attacker would need a quantum computer during the connection, so recorded traffic is not at risk.",
        "Most public CAs and browsers don't accept ML-DSA certificates yet. A private CA can move earlier.",
        (
            "Automate renewal (ACME) and keep certificates short-lived, so a change of algorithm is a normal renewal.",
            "For internal services, test ML-DSA-65 certificates from a private CA (OpenSSL 3.5 or newer can issue them).",
            "Ask your public CA for its ML-DSA date and plan the move before 2030.",
        ),
    ),
    "jdk": Topic(
        "Move to a Java version with post-quantum TLS",
        "TLS made by this Java version always uses a classical key exchange: outgoing calls, Kafka and JDBC included. The "
        "gateway only protects incoming HTTP.",
        "A new JDK can break agents, mocking libraries and code that uses internal classes. Run the full test suite.",
        (
            (
                "To stay on an LTS release, move to JDK 25, update 25.0.5 or newer. Since that update it prefers "
                "X25519MLKEM768 by default. Earlier 25 updates don't have it."
            ),
            "JDK 27 has it from the start (JEP 527), but is not an LTS release. JDK 26 is not enough.",
            "Check that your Spring Boot, Kafka client and build plugins support the version you choose.",
            "After the change, check a real connection with the live probe. The version number alone proves nothing.",
        ),
    ),
    "ssh": Topic(
        "Turn on post-quantum key exchange for SSH",
        "This key exchange list leaves out the post-quantum methods that current OpenSSH versions use by default.",
        "Very old SSH clients can't connect if you also remove the classical methods. Keep a second session open.",
        (
            "Remove the KexAlgorithms line on a current OpenSSH, or put mlkem768x25519-sha256 first.",
            "Test the file with sshd -t, reload, and check a new login with ssh -v.",
        ),
    ),
    "other": Topic(
        "Check these findings by hand",
        "There is no automatic fix for them.",
        "",
        ("Follow the recommendation of each finding.",),
    ),
}

_BY_PREFIX = (
    ("private-key-in-repo", "private-key"),
    ("private-key-ignored", "local-key"),
    ("kafka-", "kafka"),
    ("postgres-", "postgres"),
    ("tcp-", "other-port"),
    ("http-client-", "service-calls"),
    ("http-", "http-by-hand"),
    ("jdk-", "jdk"),
    ("certificate", "certificate"),
    ("ssh-", "ssh"),
)


def actions(findings: list[Finding]) -> list[Action]:
    """One action per topic, most severe first."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        groups[topic_of(finding)].append(finding)
    order = list(TOPICS)
    ranked = sorted(groups, key=lambda t: (min(_ORDER.index(f.severity) for f in groups[t]), order.index(t)))
    return [_action(name, groups[name]) for name in ranked]


def topic_of(finding: Finding) -> str:
    rule = finding.rule
    for prefix, topic in _BY_PREFIX:
        if rule.startswith(prefix):
            return topic
    if finding.risk is Risk.WEAK_CLASSICAL:
        return "weak"
    if "jwt" in rule and finding.risk is Risk.FORGEABLE:
        return "jwt"
    if rule.startswith("tls") or rule.endswith("-tls"):
        return "tls-settings"
    return {
        Risk.HARVEST_NOW: "code-key-exchange",
        Risk.FORGEABLE: "code-signatures",
    }.get(finding.risk, "other")


def _action(name: str, findings: list[Finding]) -> Action:
    topic = TOPICS[name]
    return Action(
        id=ids.make(ActionKind.MANUAL, name),
        kind=ActionKind.MANUAL,
        title=topic.title,
        reason=topic.reason,
        finding_ids=sorted({f.id for f in findings}),
        risk_note=topic.risk_note,
        steps=[_places(findings), *topic.steps],
    )


def _places(findings: list[Finding]) -> str:
    places = sorted({(f.evidence[0].file, f.evidence[0].line) for f in findings if f.evidence})
    if not places:
        return "Where: " + "; ".join(sorted({f.title for f in findings})[:MAX_PLACES])
    shown = ", ".join(f"{file}:{line}" for file, line in places[:MAX_PLACES])
    more = len(places) - MAX_PLACES
    return f"Where: {shown}" + (f" and {more} more places" if more > 0 else "")
