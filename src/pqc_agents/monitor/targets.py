"""Works out what to watch once a gateway stands in front of a service."""

from __future__ import annotations

from collections.abc import Iterable

from pqc_agents.models import Endpoint, GatewayRoute, TlsState


def after_conversion(
    endpoints: Iterable[Endpoint],
    routes: Iterable[GatewayRoute],
    host: str = "127.0.0.1",
    outside_host: str | None = None,
) -> tuple[list[Endpoint], dict[str, set[TlsState]]]:
    """Endpoints and expected states for Monitor.

    A service behind a gateway is probed at the gateway port on `host`. With `outside_host` (an address of this
    machine that others use) the original port is watched too, and is expected to be closed there.
    """
    by_id = {r.endpoint_id: r for r in routes}
    watched: list[Endpoint] = []
    expected: dict[str, set[TlsState]] = {}
    for endpoint in endpoints:
        route = by_id.get(endpoint.id)
        if route is None:
            watched.append(endpoint)
            continue
        port = int(route.listen.rpartition(":")[2])
        watched.append(endpoint.model_copy(update={"host": host, "port": port}))
        if route.allow_classical:
            expected[endpoint.id] = {TlsState.PROTECTED, TlsState.FALLBACK}
        if outside_host:
            direct = f"{endpoint.id} (original port)"
            watched.append(endpoint.model_copy(update={"id": direct, "host": outside_host}))
            expected[direct] = {TlsState.DOWN}
    return watched, expected
