from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from pqc_agents.models import Finding, ScanReport
from pqc_agents.scanner import scan

Write = Callable[[dict[str, str]], Path]


@pytest.fixture
def project(tmp_path: Path) -> Write:
    """Writes files into a fresh folder and returns it."""

    def write(files: dict[str, str]) -> Path:
        root = tmp_path / "project"
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    return write


@pytest.fixture
def scanned(project: Write) -> Callable[[dict[str, str]], ScanReport]:
    return lambda files: scan(project(files))


@pytest.fixture(scope="session")
def make_cert(tmp_path_factory: pytest.TempPathFactory) -> Callable[[str], tuple[Path, Path]]:
    """Makes a self-signed test certificate. Returns the certificate and key files."""
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    folder = tmp_path_factory.mktemp("certs")
    options = {
        "rsa": ["rsa:2048"],
        "ec": ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "ed25519": ["ed25519"],
    }

    def make(kind: str) -> tuple[Path, Path]:
        cert, key = folder / f"{kind}.crt", folder / f"{kind}.key"
        if not cert.exists():
            subprocess.run(
                ["openssl", "req", "-x509", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-newkey", *options[kind],
                 "-keyout", str(key), "-out", str(cert)],
                check=True, capture_output=True,
            )  # fmt: skip
        return cert, key

    return make


@pytest.fixture
def rules() -> Callable[[ScanReport], set[str]]:
    return lambda report: {finding.rule for finding in report.findings}


@pytest.fixture
def one() -> Callable[[ScanReport, str], Finding]:
    """The only finding of a rule."""

    def pick(report: ScanReport, rule: str) -> Finding:
        found = [finding for finding in report.findings if finding.rule == rule]
        assert len(found) == 1, f"{rule}: {[f.title for f in report.findings]}"
        return found[0]

    return pick
