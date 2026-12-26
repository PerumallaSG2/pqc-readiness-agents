"""Finds cryptography in Java code. Semgrep does the matching; a small regex pass is used when it isn't installed."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from ..models import Evidence, Exposure, Finding, Risk
from . import findings as build
from .algorithms import Algorithm, classify, is_hybrid_group
from .catalog import HYBRID
from .files import Tree, line_of, mask, strip_java_comments
from .severity import peer_exposure, severity, url_host

RULES_DIR = Path(__file__).parent / "rules"
SEMGREP_TIMEOUT_S = 600
_WORDS = re.compile(
    r"getInstance|Algorithm|Jwts|DigestUtils|Hashing|setProtocols|setEnabledProtocols|[nN]amedGroups|http://"
)


@dataclass(frozen=True)
class Match:
    use: str  # which kind of API: keygen, cipher, jwt, ...
    value: str  # algorithm name, group list or URL
    file: str
    line: int


def find(tree: Tree, java_files: list[str], notes: list[str]) -> list[Finding]:
    # Every rule needs one of these words, so other files (usually most of them) don't have to be parsed.
    java_files = [rel for rel in java_files if _WORDS.search(tree.read(rel))]
    if not java_files:
        return []
    matches = _semgrep(tree, java_files, notes)
    if matches is None:
        matches = _regex(tree, java_files)
        notes.append(
            "Semgrep is not installed or failed, so Java code was checked with simple text patterns. Algorithm names "
            "kept in constants were missed. Install it with: pip install 'pqc-readiness-agents[semgrep]'"
        )
    return _to_findings(tree, sorted(set(matches), key=lambda m: (m.file, m.line, m.use, m.value)), notes)


# ---- Matching ----


def semgrep_path() -> str | None:
    # A virtual environment that is used without being activated isn't on PATH.
    beside_python = shutil.which("semgrep", path=str(Path(sys.executable).parent))
    return beside_python or shutil.which("semgrep")


def _semgrep(tree: Tree, java_files: list[str], notes: list[str]) -> list[Match] | None:
    program = semgrep_path()
    if not program:
        return None
    with tempfile.TemporaryDirectory(prefix="pqc-scan-") as temp:
        # Semgrep has its own skip lists (.gitignore, .semgrepignore). Copying the chosen files and giving an empty
        # ignore file makes sure it reads exactly the files this scan counted.
        source = Path(temp, "source")
        for rel in java_files:
            copy = source / rel
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_text(tree.read(rel), encoding="utf-8")
        (source / ".semgrepignore").write_text("")
        command = [
            program, "scan", "--metrics=off", "--disable-version-check", "--disable-nosem", "--no-git-ignore",
            "--quiet", "--json", "--config", str(RULES_DIR), ".",
        ]  # fmt: skip
        env = os.environ | {
            "SEMGREP_SETTINGS_FILE": str(Path(temp, "settings.yml")),
            "SEMGREP_LOG_FILE": str(Path(temp, "semgrep.log")),
        }
        try:
            done = subprocess.run(
                command,
                cwd=source,
                env=env,
                capture_output=True,
                text=True,
                timeout=SEMGREP_TIMEOUT_S,
                check=False,
            )
            output = json.loads(done.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            return None
    if any(error.get("type") in ("Rule parse error", "InvalidRuleSchemaError") for error in output["errors"]):
        return None
    broken = sorted({str(error["path"]) for error in output["errors"] if error.get("path")})
    if broken:
        notes.append(f"Semgrep could only partly read: {', '.join(broken)}")
    return [
        Match(
            result["extra"]["metadata"]["use"],
            result["extra"]["message"],
            Path(result["path"]).as_posix(),
            result["start"]["line"],
        )
        for result in output["results"]
    ]


_GET_INSTANCE = {
    "KeyPairGenerator": "keygen",
    "KeyFactory": "keyfactory",
    "Signature": "signature",
    "KeyAgreement": "keyagreement",
    "Cipher": "cipher",
    "KeyGenerator": "secretkey",
    "SecretKeyFactory": "secretkey",
    "MessageDigest": "digest",
    "Mac": "mac",
    "KEM": "kem",
    "SSLContext": "tls",
}
_FALLBACK: list[tuple[re.Pattern[str], Callable[[re.Match[str]], tuple[str, str]]]] = [
    (
        re.compile(rf'\b({"|".join(_GET_INSTANCE)})\s*\.\s*getInstance\s*\(\s*"([^"]+)"'),
        lambda m: (_GET_INSTANCE[m[1]], m[2]),
    ),
    (
        re.compile(
            r"\b(?:SignatureAlgorithm|MacAlgorithm|JWSAlgorithm|Jwts\.SIG|Jwts\.KEY|JWEAlgorithm)\s*\.\s*"
            r"((?:RS|PS|ES|HS)\d{3}K?|EdDSA|Ed25519|RSA_?OAEP\w*|RSA1_5|ECDH_ES\w*)\b"
        ),
        lambda m: ("jwt", m[1]),
    ),
    (re.compile(r"(?<!\.)\bAlgorithm\s*\.\s*((?:RSA|ECDSA|HMAC)\d{3})\s*\("), lambda m: ("jwt", m[1])),
    (re.compile(r"\.setNamedGroups\s*\(([^)]*)\)"), lambda m: ("groups", m[1])),
    (re.compile(r"\b(?:DigestUtils\.md5\w*|Hashing\.md5)\s*\("), lambda m: ("digest", "MD5")),
    (re.compile(r"\b(?:DigestUtils\.sha1(?:Hex)?|Hashing\.sha1)\s*\("), lambda m: ("digest", "SHA-1")),
    (
        re.compile(
            r'(?:URI\.create|new UR[IL]|\.baseUrl|\.rootUri|\w+Client\.create)\s*\(\s*"(http://[^"]+)"'
        ),
        lambda m: ("url", m[1]),
    ),
]


def _regex(tree: Tree, java_files: list[str]) -> list[Match]:
    matches = []
    for rel in java_files:
        text = strip_java_comments(tree.read(rel))
        for pattern, read in _FALLBACK:
            matches += [Match(*read(m), rel, line_of(text, m.start())) for m in pattern.finditer(text)]
    return matches


# ---- Meaning ----

_USE_TITLES = {
    "keygen": "key pair",
    "keyfactory": "key",
    "signature": "signature",
    "keyagreement": "key agreement",
    "cipher": "encryption",
    "secretkey": "secret key",
    "digest": "hash",
    "mac": "message authentication code",
    "kem": "key encapsulation",
    "tls": "TLS version",
    "jwt": "token algorithm",
}
_USE_IDS = {"keyfactory": "key-factory", "keyagreement": "key-agreement", "secretkey": "secret-key"}

_WHY = {
    Risk.HARVEST_NOW: (
        "The secret depends on a classical public key. Data recorded today could be decrypted later.",
        "Move to ML-KEM (FIPS 203), best combined with X25519. JDK 24 and newer have it built in.",
    ),
    Risk.FORGEABLE: (
        "A large quantum computer could forge these signatures. Signatures already checked are not affected.",
        "Plan the move to ML-DSA (FIPS 204). JDK 24 and newer have it built in.",
    ),
    Risk.WEAK_CLASSICAL: (
        "This is already broken or outdated and needs no quantum computer to attack.",
        "Replace it with a current algorithm: SHA-256 for hashes, AES-GCM for encryption, TLS 1.3 for connections.",
    ),
    Risk.OK: ("Listed for the inventory. It is not a quantum problem.", "Nothing to do."),
}


def _to_findings(tree: Tree, matches: list[Match], notes: list[str]) -> list[Finding]:
    exchanging = {(m.file, _family(m)) for m in matches if _is_key_exchange(m)}
    merged: dict[str, Finding] = {}
    for match in matches:
        evidence = _evidence(tree, match)
        if match.use == "dynamic":
            notes.append(
                f"{match.file}:{match.line}: algorithm is chosen at run time and was not classified."
            )
            continue
        finding = _finding(match, evidence, exchanging, notes)
        if not finding:
            continue
        # The same line of code twice in one file is one finding with two places.
        if finding.id in merged:
            merged[finding.id].evidence.append(evidence)
        else:
            merged[finding.id] = finding
    return list(merged.values())


def _finding(
    match: Match, evidence: Evidence, exchanging: set[tuple[str, str]], notes: list[str]
) -> Finding | None:
    place = (match.file, evidence.snippet)
    if match.use == "url":
        host = url_host(match.value)
        return build.from_rule("http-client-plaintext", peer_exposure(host), [evidence], *place, title=host)
    if match.use == "groups":
        return _groups(match, evidence, notes)

    algorithm = classify(match.use, match.value)
    if algorithm is None:
        notes.append(f"{match.file}:{match.line}: unknown algorithm name, not classified.")
        return None
    why, fix = _WHY[algorithm.risk]
    if match.use in ("keygen", "keyfactory") and algorithm.family in ("rsa", "ec"):
        # The key type alone doesn't say what the key is for, so look at how the same file uses it.
        if (match.file, algorithm.family) in exchanging:
            algorithm = replace(algorithm, risk=Risk.HARVEST_NOW)
            why, fix = _WHY[Risk.HARVEST_NOW]
        elif algorithm.risk is Risk.FORGEABLE:
            why += (
                " No encryption with this key was found in the same file, so it is rated as a signing key. If it also "
                "encrypts data or agrees on keys, treat it as harvest-now."
            )
    elif match.use == "signature" and algorithm.risk is Risk.WEAK_CLASSICAL:
        fix = "Use SHA-256 or stronger now, and plan the move to ML-DSA (FIPS 204)."
    elif match.use == "tls":
        why, fix = _tls_text(algorithm, why, fix)

    rule = f"java-{algorithm.family}-{_USE_IDS.get(match.use, match.use)}"
    return Finding(
        id=Finding.make_id(rule, match.value, *place),
        rule=rule,
        title=f"{algorithm.name} {_USE_TITLES[match.use]} in {match.file.rsplit('/', 1)[-1]}",
        risk=algorithm.risk,
        # Code alone doesn't show who can reach it.
        severity=severity(algorithm.risk, Exposure.UNKNOWN),
        algorithm=algorithm.name,
        evidence=[evidence],
        why=why,
        recommendation=fix,
    )


def _tls_text(algorithm: Algorithm, why: str, fix: str) -> tuple[str, str]:
    if algorithm.family == "tls12":
        return (
            "TLS 1.2 has no hybrid key exchange, so connections made this way can be recorded now and decrypted later.",
            f"Allow TLS 1.3 with {HYBRID}.",
        )
    if algorithm.family == "tls":
        return (
            "Listed for the inventory. Whether the key exchange is hybrid depends on the JDK (27, or 25.0.5 and newer).",
            "Nothing to do in this line.",
        )
    return why, fix


def _groups(match: Match, evidence: Evidence, notes: list[str]) -> Finding | None:
    names = [name for quoted in re.findall(r'"([^"]*)"', match.value) for name in quoted.split(",")]
    if not names:
        # Semgrep gives the value of a string constant without quotes.
        names = [
            n
            for n in match.value.split(",")
            if re.fullmatch(r"\s*(x\d+\w*|secp\w+|ffdhe\d+)\s*", n, re.IGNORECASE)
        ]
    if not names:
        notes.append(
            f"{match.file}:{match.line}: key exchange group list is not a plain value, not classified."
        )
        return None
    rule = "tls-hybrid-groups" if any(map(is_hybrid_group, names)) else "tls-classical-groups"
    return build.from_rule(
        rule,
        Exposure.UNKNOWN,
        [evidence],
        match.file,
        evidence.snippet,
        algorithm=", ".join(n.strip() for n in names),
    )


def _family(match: Match) -> str:
    algorithm = classify(match.use, match.value)
    if algorithm is None:
        return ""
    # Java's key type for ECDH is "EC", so an ECDH agreement marks the EC keys of that file.
    return algorithm.family


def _is_key_exchange(match: Match) -> bool:
    if match.use not in ("keyagreement", "cipher", "jwt"):
        return False
    algorithm = classify(match.use, match.value)
    return algorithm is not None and algorithm.risk is Risk.HARVEST_NOW


def _evidence(tree: Tree, match: Match) -> Evidence:
    """Java lines can hold a key as plain text ("mykey".getBytes()), so only names we understand stay readable."""

    def keep(literal: re.Match[str]) -> str:
        text = literal[1]
        known = (
            text == match.value
            or text.startswith("http://")
            or any(classify(use, text) for use in _USE_TITLES)
            or re.fullmatch(r"(?i)x25519(mlkem768)?|x448|secp\w+|ffdhe\d+|jdk\.tls\.\w+|TLSv[\d.]+", text)
        )
        return literal[0] if known else '"***"'

    line = re.sub(r'"((?:\\.|[^"\\])*)"', keep, tree.line(match.file, match.line))
    return Evidence(file=match.file, line=match.line, snippet=mask(line))
