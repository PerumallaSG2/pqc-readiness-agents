"""Certificates and private keys among the project files. Only the algorithm is reported, never key material."""

from __future__ import annotations

import base64
import re

from ..models import Evidence, Exposure, Finding
from . import der
from . import findings as build
from .files import Tree, line_of

_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*([^-]*?)\s*-----END \1-----")
_KEYSTORE = r".*\.(p12|pfx|jks|keystore)"
_POST_QUANTUM = ("ML-DSA", "ML-KEM", "SLH-DSA")


def find(tree: Tree, notes: list[str]) -> list[Finding]:
    found: dict[str, Finding] = {}
    for rel in tree.files:
        text = tree.read(rel)
        if "-----BEGIN " not in text:
            continue
        for match in _BLOCK.finditer(text):
            label, line = match[1], line_of(text, match.start())
            # Only the header is quoted: in a one-line file the snippet would hold the key itself.
            evidence = Evidence(file=rel, line=line, snippet=f"-----BEGIN {label}-----")
            finding = _finding(label, match[2], evidence, tree.git_ignores(rel), notes)
            if finding and finding.id in found:
                found[finding.id].evidence.append(evidence)
            elif finding:
                found[finding.id] = finding
    for rel in tree.matching(_KEYSTORE):
        notes.append(f"{rel}: keystore contents were not read (a password is needed).")
    return list(found.values())


def _finding(label: str, body: str, evidence: Evidence, ignored: bool, notes: list[str]) -> Finding | None:
    if label.endswith("PRIVATE KEY"):
        algorithm = _algorithm(label, body)
        return build.from_rule(
            "private-key-ignored" if ignored else "private-key-in-repo",
            Exposure.LOCAL if ignored else Exposure.PUBLIC,
            [evidence],
            evidence.file,
            algorithm,
            title=evidence.file,
            algorithm=algorithm,
            local_note="",
        )
    if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
        algorithm = _algorithm("CERTIFICATE", body)
        if algorithm is None:
            notes.append(f"{evidence.file}:{evidence.line}: certificate could not be read.")
            return None
        rule = "certificate-pq" if algorithm.startswith(_POST_QUANTUM) else "certificate-classical"
        return build.from_rule(
            rule,
            Exposure.UNKNOWN,
            [evidence],
            evidence.file,
            algorithm,
            title=evidence.file,
            detail="This file is covered by a .gitignore rule, so git does not pick it up."
            if ignored
            else "",
            algorithm=algorithm,
        )
    return None


def _algorithm(label: str, body: str) -> str | None:
    if label in ("ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"):
        return None
    try:
        data = base64.b64decode("".join(body.split()), validate=True)
        return der.certificate_key(data) if label == "CERTIFICATE" else der.private_key(data, label)
    except (ValueError, IndexError):  # not real PEM, or encrypted the old way
        return None
