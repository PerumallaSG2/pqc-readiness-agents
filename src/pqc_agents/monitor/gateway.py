"""Reads the gateway's handshake counters and spots clients that are refused or let in without hybrid key exchange."""

from __future__ import annotations

import re
import urllib.request
from collections.abc import Callable, Mapping
from collections.abc import Set as AbstractSet
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from pqc_agents.models import Alert, Severity, TlsState

SOURCE = "gateway-metrics"  # endpoint id used for alerts about the metrics page itself
HYBRID_GROUPS = {"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024"}
MAX_BYTES = 5_000_000

_SAMPLE = re.compile(r'^pqgate_handshakes_total\{((?:[^"}]|"(?:[^"\\]|\\.)*")*)\}\s+(\S+)')
_LABEL = re.compile(r'(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"')
_ESCAPED = {"\\n": "\n", '\\"': '"', "\\\\": "\\"}

Fetch = Callable[[str], str]


class Counter(BaseModel):
    endpoint: str
    group: str
    result: str
    value: float

    @property
    def key(self) -> tuple[str, str, str]:
        return self.endpoint, self.group, self.result


class GatewayState(BaseModel):
    """Last good reading plus when each problem was last reported."""

    counters: list[Counter] | None = None
    read_at: datetime | None = None
    unreadable: bool = False
    last_alert_at: dict[str, datetime] = Field(default_factory=dict)


class Traffic(BaseModel):
    """Handshakes at one endpoint since the previous reading."""

    accepted_hybrid: int = 0
    accepted_other: int = 0
    refused: int = 0  # the client offered no quantum-safe group
    refused_no_group: int = 0  # part of `refused`: named no group at all, so maybe not TLS
    broken_off: int = 0  # the client could do hybrid, but the handshake failed for another reason
    other_groups: list[str] = Field(default_factory=list)


def fetch(url: str, timeout: float = 3.0) -> str:
    # No proxy: this is normally a loopback address.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as response:
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("the metrics page is too large")
    return body.decode("utf-8", errors="replace")


def check_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("only http and https URLs are allowed")
    return url


def parse(text: str) -> list[Counter]:
    if "pqgate_" not in text:
        raise ValueError("this page has no gateway metrics")
    totals: dict[tuple[str, str, str], float] = {}
    for line in text.splitlines():
        if not (match := _SAMPLE.match(line.strip())):
            continue
        labels = {k: re.sub(r'\\[n"\\]', lambda m: _ESCAPED[m[0]], v) for k, v in _LABEL.findall(match[1])}
        value = float(match[2])
        if not 0 <= value < float("inf"):  # also drops NaN
            raise ValueError("a handshake counter is not a usable number")
        key = (labels.get("endpoint", ""), labels.get("group", ""), labels.get("result", ""))
        totals[key] = totals.get(key, 0) + value
    return [Counter(endpoint=e, group=g, result=r, value=v) for (e, g, r), v in totals.items()]


def difference(old: list[Counter], new: list[Counter]) -> dict[str, Traffic]:
    """Handshakes since `old`. If any counter went down the gateway was restarted, and all of them began at zero."""
    base = {c.key: c.value for c in old}
    now = {c.key: c.value for c in new}
    if any(now.get(key, 0) < value for key, value in base.items()):
        base = {}
    traffic: dict[str, Traffic] = {}
    for counter in new:
        item = traffic.setdefault(counter.endpoint, Traffic())
        added = int(counter.value - base.get(counter.key, 0))
        if counter.result == "refused" and "mlkem" in counter.group.lower():
            item.broken_off += added
        elif counter.result == "refused":
            item.refused += added
            if counter.group.lower() in ("", "none"):
                item.refused_no_group += added
        elif counter.result == "accepted" and counter.group.lower() in HYBRID_GROUPS:
            item.accepted_hybrid += added
        elif counter.result == "accepted" and added:
            item.accepted_other += added
            item.other_groups.append(counter.group or "unknown")
    return traffic


class GatewayWatch:
    def __init__(
        self, url: str, refused_threshold: int, remind_after: timedelta, fetch: Fetch = fetch
    ) -> None:
        if refused_threshold < 1:
            raise ValueError("refused_threshold must be at least 1")
        self.url = check_url(url)
        self.state = GatewayState()
        self.traffic: dict[str, Traffic] = {}
        self.error = ""
        self._threshold = refused_threshold
        self._remind_after = remind_after
        self._fetch = fetch

    def check(
        self, at: datetime, states: Mapping[str, TlsState], expected: Mapping[str, AbstractSet[TlsState]]
    ) -> list[Alert]:
        """`states` is what the probes just saw; it fills the state fields of the alerts."""
        try:
            counters = parse(self._fetch(self.url))
        except Exception as error:  # noqa: BLE001  # any failure to read is a finding of its own
            return self._unreadable(at, error)

        alerts = []
        self.error = ""
        if self.state.unreadable:
            self.state.unreadable = False
            self.state.last_alert_at.pop(SOURCE, None)
            alerts.append(
                _alert(
                    SOURCE,
                    Severity.INFO,
                    TlsState.UNKNOWN,
                    TlsState.UNKNOWN,
                    "Gateway metrics can be read again.",
                    at,
                )
            )

        first = self.state.counters is None
        since = "since the gateway started" if first else f"since {self.state.read_at:%Y-%m-%d %H:%M:%S %Z}"
        self.traffic = difference(self.state.counters or [], counters)
        self.state.counters, self.state.read_at = counters, at

        for endpoint, item in self.traffic.items():
            # The first reading holds old handshakes too, so it can't show a spike.
            if item.refused >= self._threshold and not first and self._due(f"refused:{endpoint}", at):
                alerts.append(self._refused(endpoint, item, since, states, at))
            if item.broken_off >= self._threshold and not first and self._due(f"broken:{endpoint}", at):
                alerts.append(self._broken_off(endpoint, item, since, states, at))
            fallback_allowed = expected.get(endpoint, set()) & {TlsState.FALLBACK, TlsState.CLASSICAL}
            if item.accepted_other and not fallback_allowed and self._due(f"accepted:{endpoint}", at):
                message = (
                    f"{endpoint} accepted {item.accepted_other} connections without hybrid key exchange {since} "
                    f"(groups: {', '.join(item.other_groups)}). That traffic could be decrypted later."
                )
                alerts.append(
                    _alert(endpoint, Severity.HIGH, states.get(endpoint), TlsState.FALLBACK, message, at)
                )
        return alerts

    def _refused(
        self, endpoint: str, item: Traffic, since: str, states: Mapping[str, TlsState], at: datetime
    ) -> Alert:
        message = (
            f"{endpoint} refused {item.refused} connections {since} from clients that can't do quantum-safe key "
            "exchange. These are most likely outdated clients, not attackers: check which of your clients need an update."
        )
        if item.refused_no_group:
            message += f" {item.refused_no_group} of them named no key exchange group, so they may not be TLS clients."
        return self._client_problem(endpoint, message, states, at)

    def _broken_off(
        self, endpoint: str, item: Traffic, since: str, states: Mapping[str, TlsState], at: datetime
    ) -> Alert:
        message = (
            f"{item.broken_off} connections to {endpoint} failed {since} although the clients support hybrid key "
            "exchange. Most often such a client doesn't trust the gateway's certificate."
        )
        return self._client_problem(endpoint, message, states, at)

    def _client_problem(
        self, endpoint: str, message: str, states: Mapping[str, TlsState], at: datetime
    ) -> Alert:
        state = states.get(endpoint)
        if state is None:
            message += " This monitor does not probe that endpoint, so its state is unknown."
        return _alert(endpoint, Severity.MEDIUM, state, state or TlsState.UNKNOWN, message, at)

    def _unreadable(self, at: datetime, error: Exception) -> list[Alert]:
        self.traffic = {}
        self.error = f"{type(error).__name__}: {error}"
        self.state.unreadable = True
        if not self._due(SOURCE, at):
            return []
        message = f"Gateway metrics can't be read ({self.error}). Refused and accepted clients are not being counted."
        return [_alert(SOURCE, Severity.MEDIUM, None, TlsState.UNKNOWN, message, at)]

    def _due(self, problem: str, at: datetime) -> bool:
        last = self.state.last_alert_at.get(problem)
        if last is not None and at - last < self._remind_after:
            return False
        self.state.last_alert_at[problem] = at
        return True


def _alert(
    endpoint: str,
    severity: Severity,
    previous: TlsState | None,
    current: TlsState,
    message: str,
    at: datetime,
) -> Alert:
    return Alert(
        endpoint_id=endpoint, severity=severity, previous=previous, current=current, message=message, at=at
    )
