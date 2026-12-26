"""Decides what the monitor watches for a finished run."""

from __future__ import annotations

from ..models import Endpoint, Exposure, TlsState
from ..monitor import ConsoleSink, JsonlSink, Monitor, WebhookSink, after_conversion
from .graph import RunView


def make_monitor(
    view: RunView, *, host: str | None = None, gateway_metrics: str | None = None, webhook: str | None = None
) -> Monitor:
    if view.result is None or view.after is None:
        raise ValueError(f"Run {view.run_id} has no applied changes yet, so there is nothing to monitor")
    endpoints, expected = _watched(view, host)
    if not endpoints:
        raise ValueError("Nothing in this run is reachable from other machines, so there is nothing to monitor")
    sinks = [ConsoleSink(), JsonlSink(view.folder / "alerts.jsonl")]
    if webhook:
        sinks.append(WebhookSink(webhook))
    return Monitor(
        endpoints,
        gateway_metrics_url=gateway_metrics,
        history=view.folder / "history.jsonl",
        sinks=sinks,
        expected=expected,
    )


def _watched(view: RunView, host: str | None) -> tuple[list[Endpoint], dict[str, set[TlsState]]]:
    """Gateways must be protected. With `host`, ports that were moved to loopback must be closed on that address.

    Endpoints that are still public without a gateway (e.g. Kafka) are watched too, and keep raising an alert until a
    person fixes them.
    """
    routes = view.result.routes
    gateway_ports = {int(r.listen.rpartition(":")[2]) for r in routes}
    behind_gateway = {r.endpoint_id for r in routes}
    if missing := behind_gateway - {e.id for e in view.after.endpoints}:
        raise ValueError(f"The rescan did not find {', '.join(sorted(missing))}, so its gateway can't be monitored")
    services = [e for e in view.after.endpoints if e.port not in gateway_ports]
    shown = [e for e in services if e.id in behind_gateway or e.exposure is not Exposure.LOCAL]
    watched, expected = after_conversion(shown, routes, host=host or "127.0.0.1", outside_host=host)
    if host:
        for e in services:
            if e not in shown:
                closed = f"{e.id} (closed from outside)"
                watched.append(e.model_copy(update={"id": closed, "host": host}))
                expected[closed] = {TlsState.DOWN}
    return watched, expected
