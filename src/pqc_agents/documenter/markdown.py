"""Turns the compared data into CHANGES.md."""

from __future__ import annotations

from pqc_agents.documenter.compare import Compared, Comparison, count_by_risk, count_by_severity, lowered
from pqc_agents.documenter.endpoints import CONFIGURED, STATUSES, EndpointChange
from pqc_agents.documenter.text import code, fence, inline, mask_secrets, table
from pqc_agents.models import (
    ActionKind,
    ActionStatus,
    AppliedAction,
    Finding,
    RemediationResult,
    Risk,
    ScanReport,
    TlsState,
)

_RISK_WORDS = {
    Risk.PLAINTEXT: "Plaintext: readable today",
    Risk.HARVEST_NOW: "Harvest now, decrypt later: classical key exchange",
    Risk.FORGEABLE: "Forgeable later: classical signature",
    Risk.WEAK_CLASSICAL: "Weak already, without a quantum computer",
    Risk.OK: "OK: listed for information",
}

_PROTECTION = """\
## What this does and doesn't protect

**It does:** traffic that goes through a gateway marked *protected* uses hybrid key exchange (X25519MLKEM768, which
combines a classical method with ML-KEM, FIPS 203) on TLS 1.3. Someone who records that traffic today can't decrypt
it later with a quantum computer, as far as is known today. Clients that can only do classical key exchange are refused.

**It doesn't:**

- Certificates are still classical (RSA or ECDSA) unless a line above says otherwise. A future quantum computer could
  forge them. Fixing that needs ML-DSA certificates (FIPS 204).
- Traffic that doesn't go through the gateway is not covered. The hop from the gateway to the service is plain HTTP on
  the same machine.
- Traffic recorded before this change stays at risk.
- Nobody can detect a quantum attacker, or see from the server that someone is recording traffic. What can be checked
  is which key exchange each connection used, and that classical-only clients are refused.

NIST IR 8547 deprecates RSA, elliptic-curve and Diffie-Hellman cryptography after 2030 and disallows it after 2035,
whatever the key size."""


def render(
    before: ScanReport,
    result: RemediationResult,
    after: ScanReport,
    endpoints: list[EndpointChange],
    findings: Comparison,
) -> str:
    def having(*statuses: ActionStatus) -> list[AppliedAction]:
        return [a for a in result.actions if a.status in statuses]

    titles = {f.id: f.title for f in [*after.findings, *before.findings]}
    sections = [
        _intro(before, result, after),
        _summary(before, after, endpoints, findings),
        _endpoints(endpoints),
        _section("What was changed", [_applied(a, titles, result) for a in having(ActionStatus.APPLIED)]),
        _section("What was rejected", [_short(a, titles) for a in having(ActionStatus.REJECTED)], tight=True),
        _section(
            "What failed or was undone",
            [_failed(a, titles) for a in having(ActionStatus.FAILED, ActionStatus.ROLLED_BACK)],
        ),
        _section("What still needs a person", [_manual(a, titles) for a in having(ActionStatus.MANUAL)]),
        _findings(findings, endpoints),
        _not_checked(before, after),
        _PROTECTION,
    ]
    return "\n\n".join(sections) + "\n"


def _section(title: str, items: list[str], tight: bool = False) -> str:
    return f"## {title}\n\n" + (("\n" if tight else "\n\n").join(items) or "Nothing.")


def _intro(before: ScanReport, result: RemediationResult, after: ScanReport) -> str:
    return "\n".join(
        [
            "# Post-quantum readiness: what changed",
            "",
            f"- Scanned project: {code(result.target)} (not edited)",
            f"- Changed copy: {code(result.workdir)}",
            (
                f"- First scan: {before.started_at.isoformat()}, {before.files_scanned} files, "
                f"{len(before.probes)} live checks"
            ),
            f"- Rescan: {after.started_at.isoformat()}, {after.files_scanned} files, {len(after.probes)} live checks",
        ]
    )


def _summary(
    before: ScanReport, after: ScanReport, endpoints: list[EndpointChange], findings: Comparison
) -> str:
    states = [
        [
            status,
            str(sum(e.before == status for e in endpoints)),
            str(sum(e.after == status for e in endpoints)),
        ]
        for status in STATUSES
    ]
    old, new = count_by_risk(before.findings), count_by_risk(after.findings)
    risks = [[_RISK_WORDS[risk], str(old[risk]), str(new[risk])] for risk in Risk]
    worst_old, worst_new = count_by_severity(before.findings), count_by_severity(after.findings)
    severities = [[s.value, str(worst_old[s]), str(worst_new[s])] for s in worst_old]
    lines = [
        "## Summary",
        table(["Problems by severity", "Before", "After"], severities),
        table(["Endpoints", "Before", "After"], states),
        table(["Findings by kind", "Before", "After"], risks),
        (
            f"Compared one by one: {len(findings.fixed)} fixed, {len(findings.still_open)} still open "
            f"({lowered(before, after)} of them less severe now), {len(findings.new)} new, {len(findings.unconfirmed)} missing from the rescan but not confirmed as fixed."
        ),
    ]
    if after.files_scanned < before.files_scanned:
        lines.append(
            f"**Careful:** the rescan read fewer files than the first scan ({after.files_scanned} instead of "
            f"{before.files_scanned}), so a lower number in the After column can be a gap and not an improvement."
        )
    return "\n\n".join(lines)


def _endpoints(endpoints: list[EndpointChange]) -> str:
    if not endpoints:
        return "## Endpoints\n\nNo endpoints were found."
    rows = [[code(e.id), e.exposure.value, e.before, e.after, _proof(e)] for e in endpoints]
    text = "## Endpoints\n\n" + table(["Endpoint", "Exposure", "Before", "After", "Evidence for After"], rows)
    text += (
        "\n\nProtected: hybrid key exchange is used and classical-only clients are refused. Fallback: hybrid works, but "
        "classical-only clients still get in. Classical: TLS without post-quantum key exchange. Plaintext: no "
        "encryption. Unknown: the port accepts connections, but the answers prove none of these, so it does not count as "
        "protected. Down: nothing accepts connections."
    )
    if any(e.after == CONFIGURED for e in endpoints):
        text += (
            f'\n\n"{CONFIGURED.capitalize()}" means the files are in place, but no live connection has shown '
            "that they work."
        )
    return text


def _proof(change: EndpointChange) -> str:
    parts = []
    if probe := change.probe:
        parts.append(f"Live check of {probe.host}:{probe.port} at {probe.checked_at.isoformat()}")
        if probe.group:
            parts[-1] += f", key exchange {inline(probe.group)}"
        if probe.state is TlsState.PROTECTED:
            parts[-1] += ", classical-only client refused"
        elif probe.state is TlsState.UNKNOWN:
            parts[-1] += f", nothing proven{f': {inline(probe.detail)}' if probe.detail else ''}"
        elif probe.classical_group:
            parts[-1] += f", classical-only client accepted with {inline(probe.classical_group)}"
        if probe.certificate_algorithm:
            parts[-1] += f", certificate {inline(probe.certificate_algorithm)}"
        parts[-1] += "."
    else:
        parts.append("No live check.")
    return " ".join([*parts, *map(inline, change.notes)])


def _applied(applied: AppliedAction, titles: dict[str, str], result: RemediationResult) -> str:
    action = applied.action
    diff = mask_secrets(applied.diff)
    masked = diff != applied.diff
    parts = [
        f"### {inline(action.title)}",
        "\n".join(
            [
                f"- Action: {code(action.id)} ({action.kind.value}), applied {applied.at.isoformat()}",
                *([f"- File: {code(action.path)}"] if action.path else []),
                f"- Why: {inline(action.reason)}",
                f"- Findings: {_finding_names(applied, titles)}",
                f"- What could break: {inline(action.risk_note) or 'Not stated.'}",
                *([f"- Note: {inline(applied.detail)}"] if applied.detail else []),
                f"- How to undo: {_undo(applied, result, masked)}",
            ]
        ),
        fence(diff, "diff") if diff.strip() else "No diff was recorded for this action.",
    ]
    if masked:
        parts.append(f"Secrets in this diff are shown as {code('****')}.")
    return "\n\n".join(parts)


def _undo(applied: AppliedAction, result: RemediationResult, masked: bool) -> str:
    action = applied.action
    if action.kind is ActionKind.GATEWAY:
        extra = ", and reverse the diff below" if applied.diff.strip() else ""
        return f"stop the gateway and send clients to the original port again{extra}."
    if action.kind is ActionKind.ADD_FILE and action.path:
        return f"delete {code(action.path)} in the changed copy."
    if masked or not applied.diff:
        return "copy the file back from the original project, which was not edited, or run the remediator's rollback."
    level = 1 if "--- a/" in applied.diff else 0
    return f"save the diff below as {code('change.diff')} and run {code(f'patch -R -p{level} < change.diff')} in the changed copy."


def _short(applied: AppliedAction, titles: dict[str, str]) -> str:
    text = (
        f"- **{inline(applied.action.title)}** ({code(applied.action.id)}). {inline(applied.action.reason)}"
    )
    if applied.detail:
        text += f" Note: {inline(applied.detail)}"
    return f"{text} Findings: {_finding_names(applied, titles)}"


def _failed(applied: AppliedAction, titles: dict[str, str]) -> str:
    word = "undone after it was applied" if applied.status is ActionStatus.ROLLED_BACK else "failed"
    text = f"### {inline(applied.action.title)}\n\n- Action: {code(applied.action.id)}, {word}\n"
    text += (
        f"- Reason: {inline(applied.detail) or 'Not stated.'}\n- Findings: {_finding_names(applied, titles)}"
    )
    if applied.diff.strip():
        text += "\n\n" + fence(mask_secrets(applied.diff), "diff")
    return text


def _manual(applied: AppliedAction, titles: dict[str, str]) -> str:
    action = applied.action
    steps = "\n".join(f"{n}. {inline(step)}" for n, step in enumerate(action.steps, 1))
    text = f"### {inline(action.title)}\n\n{inline(action.reason)}\n\nFindings: {_finding_names(applied, titles)}"
    if action.risk_note:
        text += f"\n\nWhat could break: {inline(action.risk_note)}"
    return f"{text}\n\n{steps or 'No steps were written for this one.'}"


def _finding_names(applied: AppliedAction, titles: dict[str, str]) -> str:
    names = [
        f"{inline(titles[i])} ({code(i)})" if i in titles else code(i) for i in applied.action.finding_ids
    ]
    return "; ".join(names) or "none"


def _findings(findings: Comparison, endpoints: list[EndpointChange]) -> str:
    protected = {e.id for e in endpoints if e.after == TlsState.PROTECTED}

    def note(item: Compared) -> str:
        about_traffic = item.finding.risk in (Risk.PLAINTEXT, Risk.HARVEST_NOW)
        if about_traffic and not item.note and item.finding.endpoint_id in protected:
            return "Still in the files. A live check shows this endpoint as protected."
        return item.note

    groups = [
        ("Still open", findings.still_open),
        ("New in the rescan", findings.new),
        ("Missing from the rescan, not confirmed as fixed", findings.unconfirmed),
        ("Fixed", findings.fixed),
    ]
    parts = ["## Findings one by one"]
    for title, items in groups:
        rows = [
            [
                f"{inline(c.finding.title)} ({code(c.finding.id)})",
                c.finding.severity.value,
                c.finding.risk.value,
                _where(c.finding),
                inline(note(c))
                if title == "Fixed"
                else f"{inline(note(c))} {inline(c.finding.recommendation)}".strip(),
            ]
            for c in items
        ]
        header = ["Finding", "Severity", "Risk", "Where", "Evidence" if title == "Fixed" else "What to do"]
        parts += [f"### {title}", table(header, rows) if rows else "None."]
    return "\n\n".join(parts)


def _where(finding: Finding) -> str:
    places = [code(f"{e.file}:{e.line}") for e in finding.evidence[:3]]
    if len(finding.evidence) > 3:
        places.append(f"and {len(finding.evidence) - 3} more")
    return ", ".join(places) or code(finding.endpoint_id or "") or "not stated"


def _not_checked(before: ScanReport, after: ScanReport) -> str:
    lines = [f"- {inline(note)}" for note in dict.fromkeys(after.notes)]
    lines += [f"- First scan only: {inline(n)}" for n in dict.fromkeys(before.notes) if n not in after.notes]
    if not after.probes:
        lines.append(
            "- No live checks were made after the change. Everything about the new state comes from files."
        )
    return "## What was not checked\n\n" + ("\n".join(lines) or "The scans reported no gaps.")
