"""Writes CHANGES.md and changes.json. The same input always gives the same bytes."""

from __future__ import annotations

import json
from pathlib import Path

from pqc_agents.documenter.compare import Compared, compare_findings, count_by_risk
from pqc_agents.documenter.endpoints import STATUSES, EndpointChange, compare_endpoints
from pqc_agents.documenter.markdown import render
from pqc_agents.documenter.text import mask_secrets
from pqc_agents.models import AppliedAction, RemediationResult, ScanReport


def write(before: ScanReport, result: RemediationResult, after: ScanReport, out: Path) -> list[Path]:
    """Write the report for people and the same facts for programs into the folder `out`."""
    endpoints = compare_endpoints(before, result, after)
    findings = compare_findings(before, result, after, endpoints)

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    report, data = out / "CHANGES.md", out / "changes.json"
    report.write_text(render(before, result, after, endpoints, findings), encoding="utf-8")

    content = {
        "schema_version": 1,
        "target": result.target,
        "workdir": result.workdir,
        "scans": {name: _scan(scan) for name, scan in (("before", before), ("after", after))},
        "summary": {
            "endpoints": {
                "before": _count([e.before for e in endpoints]),
                "after": _count([e.after for e in endpoints]),
            },
            "findings_by_risk": {
                "before": count_by_risk(before.findings),
                "after": count_by_risk(after.findings),
            },
            "findings": {name: len(items) for name, items in vars(findings).items()},
        },
        "endpoints": [_endpoint(e) for e in endpoints],
        "findings": {name: [_finding(c) for c in items] for name, items in vars(findings).items()},
        "actions": [_action(a) for a in result.actions],
        "gateway_routes": [r.model_dump(mode="json") for r in result.routes],
        "not_checked": {"before": before.notes, "after": after.notes},
    }
    data.write_text(json.dumps(_masked(content), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return [report, data]


def _scan(scan: ScanReport) -> dict[str, object]:
    return {
        "target": scan.target,
        "started_at": scan.started_at.isoformat(),
        "files_scanned": scan.files_scanned,
        "live_checks": len(scan.probes),
    }


def _count(statuses: list[str]) -> dict[str, int]:
    return {status: statuses.count(status) for status in STATUSES}


def _endpoint(change: EndpointChange) -> dict[str, object]:
    return {
        "id": change.id,
        "exposure": change.exposure,
        "before": change.before,
        "after": change.after,
        "live_check": change.probe.model_dump(mode="json") if change.probe else None,
        "notes": change.notes,
    }


def _finding(item: Compared) -> dict[str, object]:
    return {**item.finding.model_dump(mode="json"), "note": item.note}


def _action(applied: AppliedAction) -> dict[str, object]:
    # `before` and `after` are left out: the diff shows what was really written.
    data = applied.model_dump(mode="json", exclude={"action": {"before", "after"}})
    data["diff_has_masked_secrets"] = mask_secrets(applied.diff) != applied.diff
    return data


def _masked(value: object) -> object:
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, dict):
        return {k: _masked(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_masked(v) for v in value]
    return value
