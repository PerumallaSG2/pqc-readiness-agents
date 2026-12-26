"""Writes the scan result as a CBOM: a CycloneDX 1.6 list of the cryptography that was found.

Only crypto goes into the components. An endpoint without TLS has none, so it shows up as a service with the property
"pqc:tls" set to "plaintext".
"""

from __future__ import annotations

import re
import uuid
from importlib import metadata
from pathlib import Path
from typing import Any

from ..models import Exposure, Finding, ProbeResult, Protocol, Risk, ScanReport, TlsState
from .algorithms import is_hybrid_group

_PRIMITIVES = {
    "signature": "signature",
    "key-agreement": "key-agree",
    "digest": "hash",
    "mac": "mac",
    "kem": "kem",
}
# Security categories defined by NIST for these parameter sets; 0 means none of them is reached.
_LEVELS = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "SHA-256": 2, "SHA3-256": 2, "SHA-384": 4, "SHA3-384": 4,
    "X25519MLKEM768": 3, "SECP256R1MLKEM768": 3, "SECP384R1MLKEM1024": 5,
    "SECP256R1MLKEM512": 1, "MLKEM512X25519": 1, "CURVESM2MLKEM768": 3, "MLKEM512": 1, "MLKEM768": 3, "MLKEM1024": 5,
}  # fmt: skip
_TLS_RULES = {
    "http-classical-tls": TlsState.CLASSICAL,
    "http-classical-fallback": TlsState.FALLBACK,
    "http-hybrid-tls": TlsState.PROTECTED,
    "kafka-classical-tls": TlsState.CLASSICAL,
    "postgres-classical-tls": TlsState.CLASSICAL,
}
_NOT_SEEN = (TlsState.DOWN, TlsState.UNKNOWN)  # the probe found nothing out, so the files have the last word
_SCHEMES = {
    Protocol.HTTP: "http",
    Protocol.KAFKA: "kafka",
    Protocol.POSTGRES: "postgresql",
    Protocol.TCP: "tcp",
}


def to_cyclonedx(report: ScanReport) -> dict[str, Any]:
    assets = _Assets()
    for finding in report.findings:
        _add(assets, finding)
    probes = {probe.endpoint_id: probe for probe in report.probes}
    services = _services(report, assets, probes)
    # The same scan result always gives the same document.
    identity = "|".join([report.target, report.started_at.isoformat(), *(f.id for f in report.findings)])
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, identity)}",
        "version": 1,
        "metadata": {
            "timestamp": report.started_at.isoformat(),
            "tools": {
                "components": [{"type": "application", "name": "pqc-readiness-agents", "version": _version()}]
            },
            # The folder name only: the full path would tell readers about the machine that ran the scan.
            "component": {
                "type": "application",
                "bom-ref": "target",
                "name": Path(report.target).name or "target",
            },
        },
        "components": assets.components(),
        "services": services,
        "dependencies": assets.dependencies(),
    }


def _version() -> str:
    try:
        return metadata.version("pqc-readiness-agents")
    except metadata.PackageNotFoundError:
        return "0"


class _Assets:
    """Collects components. The same algorithm found in many places is one component with many occurrences."""

    def __init__(self) -> None:
        self._components: dict[str, dict[str, Any]] = {}
        self._depends: dict[str, set[str]] = {}

    def add(self, ref: str, name: str, properties: dict[str, Any], finding: Finding | None = None) -> str:
        component = self._components.setdefault(
            ref,
            {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": properties},
        )
        if finding and finding.evidence:
            seen = component.setdefault("evidence", {"occurrences": []})["occurrences"]
            for evidence in finding.evidence:
                place = {"location": evidence.file, "line": evidence.line}
                if place not in seen:
                    seen.append(place)
        return ref

    def add_algorithm(self, name: str, primitive: str, risk: Risk, finding: Finding | None = None) -> str:
        properties: dict[str, Any] = {"primitive": primitive}
        mode = re.search(r"/(CBC|ECB|CCM|GCM|CFB|OFB|CTR)\b", name.upper())
        if mode and not name.upper().startswith("RSA"):
            properties["mode"] = mode[1].lower()
        level = _LEVELS.get(name.upper(), None if risk is Risk.OK else 0)
        if level is not None:  # for example AES, when the key size isn't visible in the code
            properties["nistQuantumSecurityLevel"] = level
        ref = f"crypto/algorithm/{_slug(name)}/{primitive}"
        return self.add(ref, name, {"assetType": "algorithm", "algorithmProperties": properties}, finding)

    def depend(self, ref: str, on: str) -> None:
        self._depends.setdefault(ref, set()).add(on)

    def components(self) -> list[dict[str, Any]]:
        return [self._components[ref] for ref in sorted(self._components)]

    def dependencies(self) -> list[dict[str, Any]]:
        return [{"ref": ref, "dependsOn": sorted(on)} for ref, on in sorted(self._depends.items())]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", text.lower()).strip("-")


def _add(assets: _Assets, finding: Finding) -> None:
    rule, name = finding.rule, finding.algorithm
    if not name or rule in _TLS_RULES or rule.startswith("jdk-"):
        return  # endpoints are added with their service; a Java version is not a crypto asset
    if rule.startswith("java-"):
        _, family, use = rule.split("-", 2)
        if use == "tls":
            _add_protocol(assets, "tls", name, finding)
        else:
            assets.add_algorithm(name, _primitive(family, use, finding), finding.risk, finding)
    elif rule in ("tls-classical-groups", "tls-hybrid-groups"):
        for group in name.split(", "):
            hybrid = is_hybrid_group(group)
            assets.add_algorithm(
                group, "kem" if hybrid else "key-agree", Risk.OK if hybrid else Risk.HARVEST_NOW, finding
            )
    elif rule in ("tls-legacy-protocol", "tls13-disabled"):
        for version in name.split(", "):
            _add_protocol(assets, "tls", version, finding)
    elif rule == "ssh-classical-kex":
        ref = assets.add("crypto/protocol/ssh", "SSH", _protocol("ssh"), finding)
        for method in name.lstrip("-").split(","):
            assets.depend(ref, assets.add_algorithm(method, "key-agree", Risk.HARVEST_NOW, finding))
    elif rule == "jwt-config-classical":
        for algorithm in name.split(","):
            assets.add_algorithm(algorithm.strip(), "signature", finding.risk, finding)
    elif rule.startswith("certificate-"):
        _add_key(assets, finding, name, {"assetType": "certificate", "certificateProperties": {}})
    elif rule in ("private-key-in-repo", "private-key-ignored"):
        _add_key(
            assets, finding, name,
            {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "private-key"},
            },
        )  # fmt: skip


def _primitive(family: str, use: str, finding: Finding) -> str:
    if use in _PRIMITIVES:
        return _PRIMITIVES[use]
    if use in ("cipher", "secret-key") or (use == "jwt" and family == "hmac"):
        if family in ("rsa", "ec"):
            return "pke"
        if family in ("md5", "sha1", "hmac"):
            return "mac"
        if family == "rc4":
            return "stream-cipher"
        if family == "chacha20" or re.search(r"/(GCM|CCM)\b", (finding.algorithm or "").upper()):
            return "ae"
        return "block-cipher"
    # Keys and tokens: the risk already says whether they sign or protect a secret.
    if family == "mlkem":
        return "kem"
    if finding.risk is Risk.HARVEST_NOW:
        return "pke" if family == "rsa" else "key-agree"
    return "signature"


def _protocol(kind: str, version: str | None = None) -> dict[str, Any]:
    properties = {"type": kind} | ({"version": version} if version else {})
    return {"assetType": "protocol", "protocolProperties": properties}


def _add_protocol(assets: _Assets, kind: str, version: str, finding: Finding) -> None:
    match = re.search(r"V?(\d(?:\.\d)?)$", version.upper())
    number = match[1] if match else None
    if number == "1":
        number = "1.0"
    assets.add(f"crypto/protocol/{_slug(version)}", version, _protocol(kind, number), finding)


def _add_key(assets: _Assets, finding: Finding, algorithm: str, properties: dict[str, Any]) -> None:
    file = finding.evidence[0].file
    primitive = "kem" if algorithm.startswith("ML-KEM") else "signature"
    if algorithm in ("X25519", "X448", "DH"):
        primitive = "key-agree"
    # The finding's risk is about where the key lies. Whether the algorithm is post-quantum is a separate fact.
    risk = Risk.OK if algorithm.startswith(("ML-", "SLH-")) else Risk.FORGEABLE
    key = assets.add_algorithm(algorithm, primitive, risk, finding)
    kind = properties["assetType"]
    if kind == "certificate":
        properties["certificateProperties"]["certificateFormat"] = "X.509"
    else:
        properties["relatedCryptoMaterialProperties"]["algorithmRef"] = key
    ref = assets.add(f"crypto/{kind}/{file}/{_slug(algorithm)}", file, properties, finding)
    assets.depend(ref, key)


def _services(report: ScanReport, assets: _Assets, probes: dict[str, ProbeResult]) -> list[dict[str, Any]]:
    by_endpoint = {f.endpoint_id: f for f in report.findings if f.endpoint_id}
    services = []
    for endpoint in report.endpoints:
        finding, probe = by_endpoint.get(endpoint.id), probes.get(endpoint.id)
        # What the server really did beats what the files promise.
        if probe and probe.state not in _NOT_SEEN:
            state, source = probe.state, "live probe"
        elif finding:
            state, source = _TLS_RULES.get(finding.rule, TlsState.PLAINTEXT), "configuration"
        else:
            state, source = None, "unknown"
        encrypted = state in (TlsState.PROTECTED, TlsState.FALLBACK, TlsState.CLASSICAL)

        ref = f"service/{endpoint.id}"
        properties = {
            "pqc:protocol": [endpoint.protocol.value],
            "pqc:exposure": [endpoint.exposure.value],
            "pqc:tls": [state.value if state else "unknown"],
            "pqc:tls-source": [source],
            "pqc:route": endpoint.routes,
        }
        scheme = _SCHEMES[endpoint.protocol]
        if encrypted and endpoint.protocol is Protocol.HTTP:
            scheme = "https"
        services.append(
            {
                "bom-ref": ref,
                "name": endpoint.service,
                "endpoints": [f"{scheme}://{endpoint.host}:{endpoint.port}"],
                "x-trust-boundary": endpoint.exposure is Exposure.PUBLIC,
                "properties": [{"name": k, "value": v} for k, values in properties.items() for v in values],
            }
        )
        if encrypted and state:
            assets.depend(ref, _endpoint_tls(assets, endpoint.id, state, finding, probe))
    return services


def _endpoint_tls(
    assets: _Assets, endpoint_id: str, state: TlsState, finding: Finding | None, probe: ProbeResult | None
) -> str:
    seen = probe if probe and probe.state not in _NOT_SEEN else None
    version = (seen.tls_version or "").removeprefix("TLSv") if seen else ""
    if not version and state is not TlsState.CLASSICAL:
        version = "1.3"  # hybrid groups exist only there
    ref = assets.add(
        f"crypto/protocol/tls/{endpoint_id}",
        f"TLS on {endpoint_id}",
        _protocol("tls", version or None),
        finding,
    )
    groups = {seen.group, seen.classical_group} if seen else set()
    if not seen and state is not TlsState.CLASSICAL:
        groups = {"X25519MLKEM768"}
    for group in sorted(g for g in groups if g):
        hybrid = is_hybrid_group(group)
        primitive = "kem" if hybrid else "pke" if group.startswith("RSA") else "key-agree"
        assets.depend(ref, assets.add_algorithm(group, primitive, Risk.OK if hybrid else Risk.HARVEST_NOW))
    if seen and seen.certificate_algorithm:
        risk = Risk.OK if seen.certificate_algorithm.startswith(("ML-", "SLH-")) else Risk.FORGEABLE
        assets.depend(ref, assets.add_algorithm(seen.certificate_algorithm, "signature", risk))
    return ref
