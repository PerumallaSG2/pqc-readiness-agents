"""Collects what the scan report says about each open port."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import Endpoint, Finding, Risk, ScanReport, TlsState
from . import compose_edits
from .compose_edits import PublishedPort
from .textedit import read_text


@dataclass
class Listener:
    """One open port, with everything the scan said about it."""

    endpoint: Endpoint
    findings: list[Finding] = field(default_factory=list)
    published: tuple[str, PublishedPort] | None = None  # compose file and entry
    probed: set[TlsState] = field(default_factory=set)

    @property
    def id(self) -> str:
        return self.endpoint.id

    @property
    def about_listener(self) -> list[Finding]:
        """Findings about this port's encryption, such as http-plaintext. Others, such as a certificate, stand apart."""
        return [f for f in self.findings if f.rule.startswith(f"{self.endpoint.protocol.value}-")]

    @property
    def is_plaintext(self) -> bool:
        return TlsState.PLAINTEXT in self.probed or any(f.risk is Risk.PLAINTEXT for f in self.about_listener)

    @property
    def is_classical(self) -> bool:
        """TLS without the hybrid group. A listener that also accepts classical clients is a different case."""
        return TlsState.CLASSICAL in self.probed or any(
            f.risk is Risk.HARVEST_NOW and "fallback" not in f.rule for f in self.about_listener
        )

    @property
    def finding_ids(self) -> list[str]:
        return sorted({f.id for f in self.about_listener})


def find(report: ScanReport, root: Path) -> list[Listener]:
    published = _published_ports(report, root)
    items: dict[str, Listener] = {}
    renamed: dict[str, str] = {}
    # Compose entries first: when a service runs in a container, the published port is what others can reach.
    for endpoint in sorted(report.endpoints, key=lambda e: (_from_compose(e) is None, e.port, e.id)):
        entry = published.get((_from_compose(endpoint), endpoint.port))
        same = endpoint.id if endpoint.id in items else _container_of(endpoint, items)
        if same:
            first = items[same].endpoint
            items[same].endpoint = first.model_copy(
                update={
                    "routes": sorted({*first.routes, *endpoint.routes}),
                    "evidence": [*first.evidence, *endpoint.evidence],
                }
            )
            renamed[endpoint.id] = same
        else:
            items[endpoint.id] = Listener(endpoint, published=entry)
            renamed[endpoint.id] = endpoint.id
    for finding in report.findings:
        if finding.risk is not Risk.OK and finding.endpoint_id in renamed:
            items[renamed[finding.endpoint_id]].findings.append(finding)
    for probe in report.probes:
        if probe.endpoint_id in renamed:
            items[renamed[probe.endpoint_id]].probed.add(probe.state)
    return sorted(items.values(), key=lambda i: (i.endpoint.port, i.id))


def _published_ports(
    report: ScanReport, root: Path
) -> dict[tuple[str | None, int], tuple[str, PublishedPort]]:
    files = sorted({file for e in report.endpoints if (file := _from_compose(e))})
    return {
        (file, port.published): (file, port)
        for file in files
        for port in compose_edits.published_ports(read_text(root, file) or "")
    }


def _from_compose(endpoint: Endpoint) -> str | None:
    return next((e.file for e in endpoint.evidence if compose_edits.COMPOSE_FILE.search(e.file)), None)


def _container_of(endpoint: Endpoint, items: dict[str, Listener]) -> str | None:
    """The compose port in front of this service, when the service runs as a container.

    Such a service must keep listening on all interfaces inside its container. Only the published port may move to
    loopback, so both are treated as one listener.
    """
    for key, item in items.items():
        if item.published and item.published[1].target == endpoint.port:
            port = item.published[1]
            if port.built_here or port.service == endpoint.service:
                return key
    return None
