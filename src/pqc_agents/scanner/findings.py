"""Builds findings, so severity, wording and ids are made in one place."""

from __future__ import annotations

from ..models import Evidence, Exposure, Finding, Risk
from .catalog import READABLE, RULES
from .severity import severity

LOOPBACK_NOTE = (
    " This address is only reachable on the same machine, which is why the severity is low. It becomes serious as "
    "soon as another host is used."
)


def from_rule(
    rule: str,
    exposure: Exposure,
    evidence: list[Evidence],
    *id_parts: object,
    title: str = "",
    detail: str = "",
    algorithm: str | None = None,
    endpoint_id: str | None = None,
    local_note: str = LOOPBACK_NOTE,
) -> Finding:
    """`title` is added after the rule's title, `detail` after its reason. `id_parts` must not hold line numbers."""
    entry = RULES[rule]
    why = entry.why + (f" {detail}" if detail else "")
    if exposure is Exposure.LOCAL and entry.risk is not Risk.OK:
        why = why.replace(READABLE, "This traffic isn't encrypted.") + local_note
    return Finding(
        id=Finding.make_id(rule, *id_parts),
        rule=rule,
        title=f"{entry.title}: {title}" if title else entry.title,
        risk=entry.risk,
        severity=severity(entry.risk, exposure),
        algorithm=algorithm,
        endpoint_id=endpoint_id,
        evidence=evidence,
        why=why,
        recommendation=entry.fix,
    )
