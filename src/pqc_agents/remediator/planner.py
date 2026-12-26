"""Turns a scan report into a list of actions. The same report and files always give the same plan."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import (
    Action,
    ActionKind,
    Endpoint,
    Exposure,
    Finding,
    Plan,
    Protocol,
    Risk,
    ScanReport,
)
from . import compose_edits, ids, listeners, manual, nginx_edits, ports, spring_edits
from .listeners import Listener
from .textedit import Edit, read_text

GATEWAY_FILE = "pqc/gateway.json"
# Admin tools often have no login at all. A gateway would publish them to the network, only encrypted.
_ADMIN_TOOLS = re.compile(
    r"kafka-ui|kafdrop|akhq|adminer|pgadmin|phpmyadmin|mongo-express|redis-commander|redisinsight|portainer"
)
_NOT_FOR_OUTSIDERS = re.compile(r"((?:/[^/{}*]+)*?/(?:internal|actuator))(?:/|$)", re.IGNORECASE)


def plan(report: ScanReport) -> Plan:
    root = Path(report.target)
    open_findings = [f for f in report.findings if f.risk is not Risk.OK]
    found = listeners.find(report, root)

    nginx, done = _nginx(root, open_findings)
    actions: list[Action] = []
    by_hand: list[Finding] = []
    behind_gateway: dict[str, Listener] = {}

    for item in found:
        by_hand += [f for f in item.findings if f not in item.about_listener]
        if not (item.is_plaintext or item.is_classical):
            # Nothing found, or only "classical clients still get in", which a person has to decide.
            by_hand += item.about_listener
        elif item.endpoint.exposure is Exposure.LOCAL and item.endpoint.protocol is Protocol.HTTP:
            pass  # only reachable on the same machine, for example behind the gateway
        elif item.endpoint.protocol is not Protocol.HTTP:
            by_hand += item.about_listener
            if item.endpoint.exposure is Exposure.PUBLIC and (edit := _loopback(root, item, None)):
                actions.append(edit)
        elif item.endpoint.exposure is not Exposure.PUBLIC:
            by_hand += item.about_listener
        elif nginx and item.published and "nginx" in item.published[1].image:
            pass  # the nginx edit fixes it at the source
        elif (why := _stays_private(item)) is not None:
            if edit := _loopback(root, item, why):
                actions.append(edit)
            else:
                by_hand += item.about_listener
        else:
            behind_gateway[item.id] = item

    known_ports = {e.port for e in report.endpoints}
    chosen = ports.assign({i: item.endpoint.port for i, item in behind_gateway.items()}, known_ports)
    units: list[Action] = []
    for endpoint_id, item in behind_gateway.items():
        edit = _loopback(root, item, None)
        units += [_gateway(item, chosen[endpoint_id], bool(edit)), edit or _close_by_hand(item)]

    listed = {f.id for item in found for f in item.findings}
    by_hand += [f for f in open_findings if f.id not in listed]
    by_hand = [f for f in by_hand if f.id not in done]
    everything = [*units, *actions, *nginx, *manual.actions(by_hand)]
    return Plan(target=report.target, actions=list({a.id: a for a in everything}.values()))


def _stays_private(item: Listener) -> str | None:
    """Why this port should not be published at all, or None when it should get a gateway."""
    image = item.published[1].image if item.published else ""
    if _ADMIN_TOOLS.search(f"{item.endpoint.service} {image}".lower()):
        return (
            "This is an admin tool. Behind a public gateway it would be encrypted, but still open to everyone who can "
            "reach it. It only needs to be reachable on this machine (from elsewhere, use an SSH tunnel)."
        )
    routes = item.endpoint.routes
    if routes and all(_NOT_FOR_OUTSIDERS.match(_path(r)) for r in routes):
        return "Every route here is internal, so no gateway should publish it. Other machines don't need the port."
    return None


def _gateway(item: Listener, port: int, has_edit: bool) -> Action:
    endpoint = item.endpoint
    scheme = "https" if item.is_classical and not item.is_plaintext else "http"
    blocked = sorted({m[1] + "/" for r in endpoint.routes if (m := _NOT_FOR_OUTSIDERS.match(_path(r)))})
    route = {
        "endpoint_id": endpoint.id,
        "listen": f"0.0.0.0:{port}",
        "upstream": f"{scheme}://127.0.0.1:{endpoint.port}",
        "allow_classical": False,
        "block_paths": blocked,
    }
    content = json.dumps(route, indent=2)
    state = "has no encryption" if scheme == "http" else "uses a classical key exchange"
    risk = [
        (
            f"Clients must use https:// on port {port} and support TLS 1.3 with X25519MLKEM768. Java before JDK 27, older "
            "browsers and OpenSSL before 3.5 are refused."
        )
    ]
    if blocked:
        risk.append(f"Requests to {', '.join(blocked)} get 404 at the gateway.")
    risk.append("The gateway encrypts; it does not check who the caller is.")
    if has_edit:
        risk.append(
            "Works only together with the change that moves the service to loopback; both are applied or neither."
        )
    return Action(
        id=ids.make(ActionKind.GATEWAY, endpoint.id, route=route),
        kind=ActionKind.GATEWAY,
        title=f"Put a quantum-safe TLS gateway in front of {endpoint.id} (port {port})",
        reason=f"{endpoint.id} {state} and other machines can reach it. The gateway accepts only TLS 1.3 with "
        "X25519MLKEM768 and passes requests to the service on this machine.",
        finding_ids=item.finding_ids,
        path=GATEWAY_FILE,
        after=content,
        endpoint_id=endpoint.id,
        risk_note=" ".join(risk),
    )


def _loopback(root: Path, item: Listener, why: str | None) -> Action | None:
    """An edit after which only this machine can reach the port."""
    found = _published_edit(root, item) if item.published else _spring_edit(root, item.endpoint)
    if not found:
        return None
    path, change = found
    if item.published:
        title = f"Publish port {item.endpoint.port} of {item.published[1].service} on 127.0.0.1 only"
        risk = (
            "Other machines can't connect to this port directly any more. Containers in the same compose network are not "
            "affected."
        )
    else:
        title = f"Let {item.endpoint.service} listen on 127.0.0.1 only (port {item.endpoint.port})"
        risk = (
            "Services on other machines that call this port directly stop working. In a container, loopback is only the "
            "container itself: set SERVER_ADDRESS=0.0.0.0 there and publish the port on 127.0.0.1 only."
        )
    http = item.endpoint.protocol is Protocol.HTTP
    default = (
        "Without this, clients could still use the open port and go around the gateway."
        if http
        else "This does not encrypt anything, but other machines can no longer reach the unprotected port."
    )
    return ids.edit(
        path,
        change.before,
        change.after,
        title=title,
        reason=why or default,
        finding_ids=item.finding_ids,
        endpoint_id=item.id,
        risk_note=risk,
    )


def _published_edit(root: Path, item: Listener) -> tuple[str, Edit] | None:
    path, port = item.published
    change = compose_edits.loopback(read_text(root, path) or "", port)
    return (path, change) if change else None


def _spring_edit(root: Path, endpoint: Endpoint) -> tuple[str, Edit] | None:
    management = any(re.search(r"\bmanagement\b", e.snippet) for e in endpoint.evidence)
    files = [e.file for e in endpoint.evidence]
    candidates = [f for f in files if spring_edits.CONFIG_FILE.search(f)]
    # A service on the default port has no server.port line. Its configuration is still next to its code.
    for module in dict.fromkeys(f.split("/src/main/")[0] for f in files if "/src/main/" in f):
        candidates += [f"{module}/src/main/resources/{name}" for name in spring_edits.NAMES]
    for path in dict.fromkeys(candidates):
        text = read_text(root, path)
        if text is not None:
            overridden = any(
                spring_edits.sets_address(read_text(root, other) or "", other, management)
                for other in _profile_files(root, path)
            )
            change = None if overridden else spring_edits.loopback(text, path, management)
            return (path, change) if change else None
    return None


def _profile_files(root: Path, path: str) -> list[str]:
    folder = (root / path).parent
    return [f"{path.rpartition('/')[0]}/{p.name}".lstrip("/") for p in sorted(folder.glob("application-*"))
            if spring_edits.CONFIG_FILE.search(p.name)]  # fmt: skip


def _close_by_hand(item: Listener) -> Action:
    endpoint = item.endpoint
    return Action(
        id=ids.make(ActionKind.MANUAL, "loopback", endpoint=endpoint.id),
        kind=ActionKind.MANUAL,
        title=f"Close the open port of {endpoint.id} by hand",
        reason="The place where this port is opened was not found or can't be changed safely. Until it is closed, "
        "clients can go around the gateway.",
        finding_ids=item.finding_ids,
        endpoint_id=endpoint.id,
        risk_note="Services on other machines that call this port directly stop working.",
        steps=[
            (
                f"Make the service listen on 127.0.0.1:{endpoint.port} only (Spring Boot: server.address=127.0.0.1; compose: "
                f'"127.0.0.1:{endpoint.port}:...").'
            ),
            "If that is not possible, block the port in the firewall for everyone except the gateway.",
            "Check from another machine that the port no longer answers.",
        ],
    )


def _nginx(root: Path, findings: list[Finding]) -> tuple[list[Action], set[str]]:
    """Edits for ssl_ecdh_curve lines, and the ids of the findings they fix."""
    lines: dict[tuple[str, int], set[str]] = {}
    for finding in findings:
        for e in finding.evidence:
            if "ssl_ecdh_curve" in e.snippet:
                lines.setdefault((e.file, e.line), set()).add(finding.id)
    actions, done = [], set()
    for (path, line), finding_ids in sorted(lines.items()):
        change = nginx_edits.add_hybrid_group(read_text(root, path) or "", line)
        if not change:
            continue
        done |= finding_ids
        actions.append(
            ids.edit(
                path,
                change.before,
                change.after,
                title=f"Add X25519MLKEM768 to ssl_ecdh_curve in {path}",
                reason="This list replaces nginx's defaults, so hybrid key exchange is off. The hybrid group goes first; "
                "the old groups stay, so classical clients still work and stay recordable.",
                finding_ids=sorted(finding_ids),
                risk_note="nginx must be built with OpenSSL 3.5 or newer (see nginx -V). With an older one it does not "
                "start: run nginx -t first. TLSv1.3 must be in ssl_protocols.",
            )
        )
    return actions, done


def _path(route: str) -> str:
    return route.rpartition(" ")[2]
