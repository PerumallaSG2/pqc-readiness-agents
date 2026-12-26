"""Ties the parts together: read the files, find endpoints, find cryptography, and optionally probe."""

from __future__ import annotations

from pathlib import Path

from ..models import Endpoint, Exposure, Finding, ProbeResult, ScanReport, Severity
from . import (
    client_findings,
    compose,
    discovered,
    endpoint_findings,
    gateway_config,
    java_crypto,
    pem_files,
    runtime,
    server_files,
    services,
    spring_endpoints,
)
from . import findings as build
from .files import Tree
from .probe import probe as probe_endpoint

_SEVERITY_ORDER = list(Severity)


def scan(target: Path, probe: bool = False, hosts: dict[str, str] | None = None) -> ScanReport:
    """`hosts` maps an endpoint id to the host to probe, for services that run on another machine."""
    target = Path(target)
    if not target.is_dir():
        raise NotADirectoryError(f"scan target is not a folder: {target}")
    tree, notes = Tree(target), []

    java_versions = runtime.find(tree)
    spring = services.find(tree, java_versions, notes)
    containers = compose.read(tree, notes)
    direct = discovered.merge(
        spring_endpoints.find(tree, spring, notes) + compose.endpoints(tree, containers, notes)
    )
    everything = discovered.merge(direct + gateway_config.find(tree, direct, notes))

    java_files = [f for f in tree.files if f.endswith(".java")]
    findings = [
        *endpoint_findings.find(everything),
        *client_findings.find(tree, spring),
        *compose.http_clients(tree, containers),
        *_java_versions(tree, java_versions),
        *server_files.find(tree, notes),
        *pem_files.find(tree, notes),
        *java_crypto.find(tree, java_files, notes),
    ]
    endpoints = [item.endpoint for item in everything]
    probes = _probe_all(endpoints, hosts or {}, notes) if probe else []
    if not probe:
        notes.append("No live probe was made: TLS states come from configuration files only.")
    return ScanReport(
        target=str(target),
        endpoints=endpoints,
        findings=sorted(findings, key=_order),
        probes=probes,
        files_scanned=len(tree.files),
        notes=sorted(set(notes)) + _limits(tree),
    )


def _order(finding: Finding) -> tuple[int, str, str, int, str]:
    first = finding.evidence[0] if finding.evidence else None
    place = (first.file, first.line) if first else ("", 0)
    return (_SEVERITY_ORDER.index(finding.severity), finding.rule, *place, finding.id)


def _java_versions(tree: Tree, versions: list[runtime.JavaVersion]) -> list[Finding]:
    found = {}
    for java in versions:
        if java.hybrid_tls:
            continue
        depends = java.hybrid_tls is None
        finding = build.from_rule(
            "jdk-hybrid-depends-on-update" if depends else "jdk-no-hybrid-tls",
            Exposure.LOCAL if depends else Exposure.UNKNOWN,  # a question to check is rated low
            [tree.evidence(java.file, java.line)],
            java.file,
            java.version,
            title=f"Java {java} in {java.file}",
            detail=""
            if java.is_image
            else "This is the version the code is built for; the server may run a newer one.",
            algorithm=f"JDK {java} TLS",
            local_note="",
        )
        found.setdefault(finding.id, finding)
    return list(found.values())


def _probe_all(endpoints: list[Endpoint], hosts: dict[str, str], notes: list[str]) -> list[ProbeResult]:
    for unknown in sorted(set(hosts) - {e.id for e in endpoints}):
        notes.append(f"Host given for {unknown}, but the scan found no such endpoint.")
    return [probe_endpoint(e.id, hosts.get(e.id, e.host), e.port) for e in endpoints]


def _limits(tree: Tree) -> list[str]:
    skipped = ", ".join(f"{name} ({count})" for name, count in sorted(tree.skipped.items()))
    not_checked = (
        "Not checked: cryptography inside libraries, code that isn't Java, environment variables set at run time "
        "(only their defaults were used), and firewalls or load balancers in front of the services."
    )
    return [f"Skipped: {skipped or 'nothing'}.", not_checked]
