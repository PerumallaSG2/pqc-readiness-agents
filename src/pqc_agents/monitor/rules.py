"""Decides when a probe result deserves an alert. Pure logic: no network, no clock of its own."""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from datetime import datetime, timedelta

from pydantic import BaseModel

from pqc_agents.models import Alert, ProbeResult, Severity, TlsState

SEVERITY = {
    TlsState.PLAINTEXT: Severity.CRITICAL,
    TlsState.CLASSICAL: Severity.CRITICAL,
    TlsState.FALLBACK: Severity.HIGH,
    TlsState.DOWN: Severity.HIGH,
    TlsState.PROTECTED: Severity.MEDIUM,  # only a problem where the port should be closed
}

MEANING = {
    TlsState.PLAINTEXT: "answers without encryption; anyone on the path can read the traffic today",
    TlsState.CLASSICAL: "uses classical key exchange only; traffic recorded now could be decrypted later",
    TlsState.FALLBACK: "still accepts clients without quantum-safe key exchange",
    TlsState.DOWN: "does not answer",
    TlsState.PROTECTED: "uses hybrid key exchange and refuses classical-only clients",
}


class EndpointState(BaseModel):
    """What the monitor remembers about one endpoint between checks and restarts."""

    confirmed: TlsState | None = None
    failures: int = 0  # failed checks in a row
    alerted: bool = False  # there is an open problem that was already reported
    last_alert_at: datetime | None = None


def judge(
    state: EndpointState,
    result: ProbeResult,
    expected: AbstractSet[TlsState],
    at: datetime,
    *,
    failures_before_down: int,
    remind_after: timedelta,
    could_not_check: bool = False,
) -> Alert | None:
    """Update `state` with one result and return the alert it causes, if any."""
    current = result.state
    bad = could_not_check or current not in expected

    if current is TlsState.DOWN and bad:
        state.failures += 1
        if state.failures < failures_before_down:
            return None  # may be a blip; keep the last confirmed state
    else:
        state.failures = 0

    previous, state.confirmed = state.confirmed, current

    if not bad:
        if not state.alerted:
            return None
        state.alerted = False
        state.last_alert_at = None
        message = f"{result.endpoint_id} is back to an expected state: it {MEANING[current]}."
        return _alert(result, Severity.INFO, previous, message, at)

    if not state.alerted or previous is not current:
        message = _problem(result, expected, could_not_check)
    elif state.last_alert_at is None or at - state.last_alert_at >= remind_after:
        message = "Reminder, not fixed yet: " + _problem(result, expected, could_not_check)
    else:
        return None
    state.alerted = True
    state.last_alert_at = at
    return _alert(result, SEVERITY[current], previous, message, at)


def _problem(result: ProbeResult, expected: AbstractSet[TlsState], could_not_check: bool) -> str:
    where = f"{result.endpoint_id} ({result.host}:{result.port})"
    if could_not_check:
        text = f"{where} could not be checked, so its state is unknown"
    elif set(expected) == {TlsState.DOWN}:
        text = f"{where} should be closed from here, but it {MEANING[result.state]}"
    else:
        text = f"{where} {MEANING[result.state]}"
    return f"{text}. {result.detail}".rstrip()


def _alert(
    result: ProbeResult, severity: Severity, previous: TlsState | None, message: str, at: datetime
) -> Alert:
    return Alert(
        endpoint_id=result.endpoint_id,
        severity=severity,
        previous=previous,
        current=result.state,
        message=message,
        at=at,
    )
