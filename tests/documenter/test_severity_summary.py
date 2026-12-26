from pathlib import Path

from pqc_agents import documenter
from pqc_agents.models import Finding, RemediationResult, Risk, ScanReport, Severity


def report(severity):
    finding = Finding(
        id="f1",
        rule="http-plaintext",
        title="t",
        risk=Risk.PLAINTEXT,
        severity=severity,
        why="w",
        recommendation="r",
    )
    return ScanReport(target="/x", findings=[finding], files_scanned=1)


def test_a_finding_that_got_less_severe_shows_up_in_the_summary(tmp_path: Path):
    result = RemediationResult(target="/x", workdir="/y")
    documenter.write(report(Severity.CRITICAL), result, report(Severity.LOW), tmp_path)
    text = (tmp_path / "CHANGES.md").read_text()
    assert "| critical | 1 | 0 |" in text
    assert "1 still open (1 of them less severe now)" in text
