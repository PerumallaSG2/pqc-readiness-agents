"""Compares the findings of two scans. A finding that is merely missing is not called fixed without a reason."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from pqc_agents.documenter.endpoints import CONFIGURED, NOT_CHECKED, EndpointChange
from pqc_agents.models import (
    ActionStatus,
    Finding,
    RemediationResult,
    Risk,
    ScanReport,
    Severity,
    TlsState,
)

_SEVERITY_ORDER = {severity: rank for rank, severity in enumerate(Severity)}


@dataclass
class Compared:
    finding: Finding
    note: str = ""


@dataclass
class Comparison:
    fixed: list[Compared] = field(default_factory=list)
    unconfirmed: list[Compared] = field(default_factory=list)  # gone from the rescan, but not proven fixed
    still_open: list[Compared] = field(default_factory=list)
    new: list[Compared] = field(default_factory=list)


def unique(findings: Iterable[Finding]) -> list[Finding]:
    """One entry per id, worst first, in an order that does not depend on the scan order."""
    by_id: dict[str, Finding] = {}
    for finding in findings:
        by_id.setdefault(finding.id, finding)
    return sorted(by_id.values(), key=lambda f: (_SEVERITY_ORDER[f.severity], f.id))


def compare_findings(
    before: ScanReport, result: RemediationResult, after: ScanReport, endpoints: list[EndpointChange]
) -> Comparison:
    status = {e.id: e.after for e in endpoints}
    old = {f.id: f for f in unique(before.findings)}
    current = {f.id: f for f in unique(after.findings)}
    added = [f for f in current.values() if f.id not in old]
    out = Comparison(still_open=[Compared(f) for i, f in current.items() if i in old])

    for finding in (f for i, f in old.items() if i not in current):
        # An edit can shift a finding to another line, which may give it another id.
        moved = next((f for f in added if _signature(f) == _signature(finding)), None)
        if moved:
            added.remove(moved)
            out.still_open.append(Compared(moved, f"Same problem at a new place (was `{finding.id}`)."))
            continue
        live = status.get(finding.endpoint_id or "", NOT_CHECKED)
        doubt = _doubt(finding, before, result, after, live)
        if doubt:
            out.unconfirmed.append(Compared(finding, doubt))
        else:
            out.fixed.append(Compared(finding, _fixed_note(finding, live)))

    out.new = [Compared(f) for f in added]
    return out


def _signature(finding: Finding) -> tuple[object, ...]:
    return finding.rule, finding.algorithm, finding.endpoint_id, tuple(sorted(_files(finding)))


def _files(finding: Finding) -> set[str]:
    return {e.file for e in finding.evidence}


def _doubt(
    finding: Finding, before: ScanReport, result: RemediationResult, after: ScanReport, live: str
) -> str:
    """Why a missing finding can't be called fixed. Empty when the rescan is good evidence."""
    files = _files(finding)

    # A note that was there before didn't stop the first scan from finding this.
    new_notes = [n for n in after.notes if n not in before.notes]
    skipped = sorted(f for f in files if any(_mentions(note, f) for note in new_notes))
    if skipped:
        return (
            f"The rescan has a note about {', '.join(skipped)}, so the file may not have been checked fully."
        )

    unseen = files - _files_seen(after)
    if unseen and after.files_scanned < before.files_scanned:
        return (
            f"The rescan read fewer files ({after.files_scanned}, before {before.files_scanned}) and nothing "
            f"shows that it read {', '.join(sorted(unseen))}."
        )

    if not files and live in (CONFIGURED, NOT_CHECKED, TlsState.DOWN):
        return "No file shows this problem, and the rescan has no answer from this endpoint."

    if live == TlsState.UNKNOWN:
        return "The endpoint accepts connections, but the live check could not prove its state."

    if finding.risk in (Risk.PLAINTEXT, Risk.HARVEST_NOW) and live in (
        TlsState.PLAINTEXT,
        TlsState.CLASSICAL,
    ):
        return f"The live check after the change still shows {live}."

    if not any(
        finding.id in a.action.finding_ids for a in result.actions if a.status is ActionStatus.APPLIED
    ):
        return "The rescan no longer reports it, but no applied change was meant to fix it."
    return ""


def _fixed_note(finding: Finding, live: str) -> str:
    if finding.endpoint_id is None:
        return "The rescan no longer reports it."
    if live in (CONFIGURED, NOT_CHECKED):
        return "The rescan no longer reports it. Based on files only, not verified live."
    return f"The rescan no longer reports it. The live check of the endpoint shows {live}."


def _files_seen(report: ScanReport) -> set[str]:
    """Files the scan surely read, because it quotes them. The report only has a count of the rest."""
    evidence = [e for f in report.findings for e in f.evidence] + [
        e for p in report.endpoints for e in p.evidence
    ]
    return {e.file for e in evidence}


def _mentions(note: str, file: str) -> bool:
    """True when a note names the file or one of its folders ("skipped src/legacy/")."""
    words = {w.strip("`'\"()[],:;").rstrip("./") for w in note.split()}
    parts = file.split("/")
    prefixes = {"/".join(parts[:i]) for i in range(2, len(parts) + 1)} | {file}
    folders = {w for w in note.split() if w.strip("`'\"()[],:;.").endswith("/")}
    top_folder_named = any(w.strip("`'\"()[],:;.").rstrip("/") == parts[0] for w in folders)
    return bool(words & prefixes) or top_folder_named


def count_by_risk(findings: Iterable[Finding]) -> dict[Risk, int]:
    counts = Counter(f.risk for f in unique(findings))
    return {risk: counts[risk] for risk in Risk}


def count_by_severity(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Problems only. Findings that are listed for information are left out."""
    counts = Counter(f.severity for f in unique(findings) if f.risk is not Risk.OK)
    return {severity: counts[severity] for severity in Severity if severity is not Severity.INFO}


def lowered(before: ScanReport, after: ScanReport) -> int:
    """Findings that are still there but matter less now, e.g. because the port was closed to other machines."""
    old = {f.id: f.severity for f in before.findings}
    return sum(
        f.id in old and _SEVERITY_ORDER[f.severity] > _SEVERITY_ORDER[old[f.id]]
        for f in unique(after.findings)
    )
