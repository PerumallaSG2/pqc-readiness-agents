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
    TlsState.UNKNOWN: Severity.HIGH,
    TlsState.DOWN: Severity.HIGH,
    TlsState.PROTECTED: Severity.HIGH,  # only a problem where the port should be closed
}

CLOSED = frozenset({TlsState.DOWN})  # the expected states of a port that must not be reachable
UNPROVEN = (TlsState.UNKNOWN, TlsState.DOWN)  # may be a blip, so they have to repeat before they count

MEANING = {
    TlsState.PLAINTEXT: "answers without encryption; anyone on the path can read the traffic today",
    TlsState.CLASSICAL: "uses classical key exchange only; traffic recorded now could be decrypted later",
    TlsState.FALLBACK: "still accepts clients without quantum-safe key exchange",
    TlsState.UNKNOWN: "accepts connections, but its answers do not show whether it is protected",
    TlsState.DOWN: "does not accept connections",
    TlsState.PROTECTED: "uses hybrid key exchange and refuses classical-only clients",
}


class EndpointState(BaseModel):
    """What the monitor remembers about one endpoint between checks and restarts."""

    confirmed: TlsState | None = None
    failures: int = 0  # checks in a row without a usable answer
    unchecked: bool = False  # the last counted check broke, so `confirmed` was not really seen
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

    # An open port that should be closed is certain at first sight, whatever answers there.
    surely_open = expected == CLOSED and not could_not_check
    if bad and current in UNPROVEN and not surely_open:
        state.failures += 1
        if state.failures < failures_before_down:
            return None  # may be a blip; keep the last confirmed state
    else:
        state.failures = 0

    same = _same_problem(state, current, expected, could_not_check)
    previous, state.confirmed = state.confirmed, current
    state.unchecked = could_not_check

    if not bad:
        if not state.alerted:
            return None
        state.alerted = False
        state.last_alert_at = None
        message = f"{result.endpoint_id} is back to an expected state: it {MEANING[current]}."
        return _alert(result, Severity.INFO, previous, message, at)

    if not same:
        message = _problem(result, expected, could_not_check)
    elif state.last_alert_at is None or at - state.last_alert_at >= remind_after:
        message = "Reminder, not fixed yet: " + _problem(result, expected, could_not_check)
    else:
        return None
    state.alerted = True
    state.last_alert_at = at
    severity = Severity.HIGH if expected == CLOSED else SEVERITY[current]
    return _alert(result, severity, previous, message, at)


def _same_problem(
    state: EndpointState, current: TlsState, expected: AbstractSet[TlsState], could_not_check: bool
) -> bool:
    """Is this the problem that was already reported?"""
    if not state.alerted:
        return False
    if expected == CLOSED:  # "open" and "could not look" are two different problems
        return state.unchecked == could_not_check and state.confirmed is current
    # Going back and forth between "no answer" and "unclear answer" is one problem, not a new one each time.
    return state.confirmed is current or (state.confirmed in UNPROVEN and current in UNPROVEN)


def _problem(result: ProbeResult, expected: AbstractSet[TlsState], could_not_check: bool) -> str:
    where = f"{result.endpoint_id} ({result.host}:{result.port})"
    if could_not_check:
        text = f"{where} could not be checked, so its state is unknown"
    elif expected == CLOSED:
        text = f"{where}: this port should be closed to other machines but accepts connections"
        if result.state is TlsState.UNKNOWN:
            text += "; what answers there could not be recognised"
        else:
            text += f"; it {MEANING[result.state]}"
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
