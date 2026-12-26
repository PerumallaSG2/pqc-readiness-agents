"""Works out what can honestly be said about each endpoint before and after the change."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from pqc_agents.models import (
    ActionKind,
    ActionStatus,
    Endpoint,
    Exposure,
    GatewayRoute,
    ProbeResult,
    RemediationResult,
    Risk,
    ScanReport,
    TlsState,
)

CONFIGURED = "configured, not verified live"
NOT_CHECKED = "not checked live"
STATUSES = [*(s.value for s in TlsState), CONFIGURED, NOT_CHECKED]

# Least safe first. UNKNOWN comes before PROTECTED, so an unproven answer is never hidden by a good one. DOWN says nothing about safety, so it only counts when there is nothing else.
_WORST_FIRST = [
    TlsState.PLAINTEXT,
    TlsState.CLASSICAL,
    TlsState.FALLBACK,
    TlsState.UNKNOWN,
    TlsState.PROTECTED,
    TlsState.DOWN,
]


@dataclass
class EndpointChange:
    id: str
    exposure: Exposure
    before: str  # one of STATUSES
    after: str  # one of STATUSES
    probe: ProbeResult | None = None  # the live check behind `after`
    route: GatewayRoute | None = None
    notes: list[str] = field(default_factory=list)


def compare_endpoints(
    before: ScanReport, result: RemediationResult, after: ScanReport
) -> list[EndpointChange]:
    routes = {r.endpoint_id: r for r in result.routes if _is_active(r, result)}
    known = {e.id: e for e in before.endpoints}
    for endpoint in after.endpoints:
        if _owner(endpoint.id, endpoint.port, routes, known) == endpoint.id:
            known.setdefault(endpoint.id, endpoint)

    ids = list(known)
    for probe in [*before.probes, *after.probes]:
        ids.append(_owner(probe.endpoint_id, probe.port, routes, known))
    ids.extend(routes)
    return [_change(i, known.get(i), routes, known, before, result, after) for i in dict.fromkeys(ids)]


def _change(
    endpoint_id: str,
    endpoint: Endpoint | None,
    routes: dict[str, GatewayRoute],
    known: dict[str, Endpoint],
    before: ScanReport,
    result: RemediationResult,
    after: ScanReport,
) -> EndpointChange:
    old = _worst([p for p in before.probes if p.endpoint_id == endpoint_id])
    change = EndpointChange(
        id=endpoint_id,
        exposure=endpoint.exposure if endpoint else Exposure.UNKNOWN,
        before=old.state.value if old else NOT_CHECKED,
        after=NOT_CHECKED,
        route=routes.get(endpoint_id),
    )
    if not old:
        risks = {f.risk for f in before.findings if f.endpoint_id == endpoint_id}
        if Risk.PLAINTEXT in risks:
            change.notes.append("Before: the files point to plaintext.")
        elif Risk.HARVEST_NOW in risks:
            change.notes.append("Before: the files point to classical key exchange.")

    probes = [p for p in after.probes if _owner(p.endpoint_id, p.port, routes, known) == endpoint_id]
    if change.route:
        _judge_gateway(change, probes)
    elif probes:
        change.probe = _worst(probes)
        change.after = change.probe.state.value
    elif _was_changed(endpoint_id, result):
        change.after = CONFIGURED
    return change


def _judge_gateway(change: EndpointChange, probes: list[ProbeResult]) -> None:
    port = listen_port(change.route)
    through_gateway = _worst([p for p in probes if p.port == port])
    around = [p for p in probes if p.port != port and p.state not in (TlsState.PROTECTED, TlsState.DOWN)]
    exposed = _worst([p for p in around if not is_loopback(p.host)])

    change.probe = through_gateway
    change.after = through_gateway.state.value if through_gateway else CONFIGURED
    if exposed:
        change.probe = _worst([exposed, *([through_gateway] if through_gateway else [])])
        change.after = change.probe.state.value
        change.notes.append(
            f"The original port still accepts connections on {exposed.host}:{exposed.port}, so traffic can go around the gateway."
        )
    elif around:
        change.notes.append(
            f"The original port still accepts connections on loopback ({around[0].host}:{around[0].port}). That is how the "
            "gateway reaches it. This check does not show whether other machines can reach it too."
        )
    if change.route.allow_classical:
        change.notes.append("The gateway is set to accept classical clients too.")


def _owner(probe_id: str, port: int, routes: dict[str, GatewayRoute], known: dict[str, Endpoint]) -> str:
    """A rescan may list the gateway port as an endpoint of its own; count it with the service behind it."""
    if probe_id not in routes and probe_id not in known:
        for route in routes.values():
            if listen_port(route) == port:
                return route.endpoint_id
    return probe_id


def _is_active(route: GatewayRoute, result: RemediationResult) -> bool:
    statuses = [
        a.status
        for a in result.actions
        if a.action.kind is ActionKind.GATEWAY and a.action.endpoint_id == route.endpoint_id
    ]
    return not statuses or ActionStatus.APPLIED in statuses


def _was_changed(endpoint_id: str, result: RemediationResult) -> bool:
    return any(
        a.status is ActionStatus.APPLIED and a.action.endpoint_id == endpoint_id for a in result.actions
    )


def _worst(probes: list[ProbeResult]) -> ProbeResult | None:
    return min(probes, key=lambda p: _WORST_FIRST.index(p.state), default=None)


def listen_port(route: GatewayRoute) -> int | None:
    port = route.listen.rpartition(":")[2]
    return int(port) if port.isdecimal() else None


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False
