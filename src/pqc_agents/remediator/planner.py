"""Turns a scan report into a list of actions. The same report and files always give the same plan."""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import (
    Action,
    ActionKind,
    Exposure,
    Finding,
    Plan,
    Protocol,
    Risk,
    ScanReport,
)
from ..scanner.files import Tree
from . import (
    compose_edits,
    gateway_files,
    ids,
    internal_paths,
    listeners,
    manual,
    nginx_edits,
    ports,
    spring_module,
)
from .internal_paths import InternalPaths
from .listeners import Listener
from .spring_module import SpringModule
from .textedit import Edit, read_text

# Admin tools often have no login at all. A gateway would publish them to the network, only encrypted.
_ADMIN_TOOLS = re.compile(
    r"kafka-ui|kafdrop|akhq|adminer|pgadmin|phpmyadmin|mongo-express|redis-commander|redisinsight|portainer"
)


def plan(report: ScanReport) -> Plan:
    root = Path(report.target)
    open_findings = [f for f in report.findings if f.risk is not Risk.OK]
    found = listeners.find(report, root)
    tree = Tree(root)
    modules = {item.id: spring_module.find(root, tree, item.endpoint) for item in found}
    paths = {item.id: _internal(item, modules[item.id]) for item in found}

    def loopback(item: Listener, why: str | None) -> Action | None:
        return _loopback(root, item, modules[item.id], why)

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
            if item.endpoint.exposure is Exposure.PUBLIC and (edit := loopback(item, None)):
                actions.append(edit)
        elif item.endpoint.exposure is not Exposure.PUBLIC:
            by_hand += item.about_listener
        elif nginx and item.published and "nginx" in item.published[1].image:
            pass  # the nginx edit fixes it at the source
        elif (why := _stays_private(item, paths[item.id])) is not None:
            if edit := loopback(item, why):
                actions.append(edit)
            else:
                by_hand += item.about_listener
        else:
            behind_gateway[item.id] = item

    known_ports = {e.port for e in report.endpoints}
    chosen = ports.assign({i: item.endpoint.port for i, item in behind_gateway.items()}, known_ports)
    units: list[Action] = []
    for endpoint_id, item in behind_gateway.items():
        port, internal = chosen[endpoint_id], paths[endpoint_id]
        if edit := loopback(item, None):
            units += [_gateway(item, port, internal, edit), edit]
        else:
            units.append(_by_hand(item, port, internal))

    listed = {f.id for item in found for f in item.findings}
    by_hand += [f for f in open_findings if f.id not in listed]
    by_hand = [f for f in by_hand if f.id not in done]
    everything = [*units, *actions, *nginx, *manual.actions(by_hand)]
    return Plan(target=report.target, actions=_merge_same(everything))


def _merge_same(actions: list[Action]) -> list[Action]:
    """One edit can close several ports. It is listed once, with the findings of all of them."""
    merged: dict[str, Action] = {}
    for action in actions:
        if first := merged.get(action.id):
            finding_ids = sorted({*first.finding_ids, *action.finding_ids})
            merged[action.id] = first.model_copy(update={"finding_ids": finding_ids})
        else:
            merged[action.id] = action
    return list(merged.values())


def _internal(item: Listener, module: SpringModule | None) -> InternalPaths:
    return internal_paths.sort_out(item.endpoint.routes, module.actuator_paths if module else {"/actuator"})


def _stays_private(item: Listener, internal: InternalPaths) -> str | None:
    """Why this port should not be published at all, or None when it should get a gateway."""
    image = item.published[1].image if item.published else ""
    if _ADMIN_TOOLS.search(f"{item.endpoint.service} {image}".lower()):
        return (
            "This is an admin tool. Behind a public gateway it would be encrypted, but still open to everyone who can "
            "reach it. It only needs to be reachable on this machine (from elsewhere, use an SSH tunnel)."
        )
    if internal.only_internal:
        return "Every route here is internal, so no gateway should publish it. Other machines don't need the port."
    return None


def _route(item: Listener, port: int, internal: InternalPaths) -> dict[str, object]:
    return {
        "endpoint_id": item.id,
        "listen": f"0.0.0.0:{port}",
        "upstream": f"{_scheme(item)}://127.0.0.1:{item.endpoint.port}",
        "allow_classical": False,
        "block_paths": internal.blocked,
    }


def _scheme(item: Listener) -> str:
    return "https" if item.is_classical and not item.is_plaintext else "http"


def _gateway_risk(port: int, internal: InternalPaths) -> str:
    risk = [
        (
            f"Clients must use https:// on port {port} and support TLS 1.3 with X25519MLKEM768. Older browsers, OpenSSL "
            f"before 3.5 and older Java versions are refused (Java needs {manual.HYBRID_JAVA})."
        )
    ]
    if internal.blocked:
        risk.append(f"Requests to {', '.join(internal.blocked)} get 404 at the gateway.")
    if internal.not_blockable:
        risk.append(
            f"WARNING: these internal routes can't be blocked by a path prefix and will be reachable through the "
            f"gateway: {', '.join(internal.not_blockable)}. Protect them in the service."
        )
    if internal.unreadable:
        risk.append(
            f"The scan could not read the path of {', '.join(internal.unreadable)}. Check that it is not internal."
        )
    risk.append("The gateway encrypts; it does not check who the caller is.")
    return " ".join(risk)


def _gateway(item: Listener, port: int, internal: InternalPaths, edit: Action) -> Action:
    endpoint = item.endpoint
    # The edit can be shared with another port, so its endpoint_id is not enough to find it again.
    content = _route(item, port, internal) | {gateway_files.REQUIRES: [edit.id]}
    state = "has no encryption" if _scheme(item) == "http" else "uses a classical key exchange"
    return Action(
        id=ids.make(ActionKind.GATEWAY, endpoint.id, route=content),
        kind=ActionKind.GATEWAY,
        title=f"Put a quantum-safe TLS gateway in front of {endpoint.id} (port {port})",
        reason=f"{endpoint.id} {state} and other machines can reach it. The gateway accepts only TLS 1.3 with "
        "X25519MLKEM768 and passes requests to the service on this machine.",
        finding_ids=item.finding_ids,
        path=gateway_files.CONFIG,
        after=json.dumps(content, indent=2),
        endpoint_id=endpoint.id,
        risk_note=_gateway_risk(port, internal)
        + " Works only together with the change that moves the service to loopback; both are applied or neither.",
    )


def _loopback(root: Path, item: Listener, module: SpringModule | None, why: str | None) -> Action | None:
    """An edit after which only this machine can reach the port."""
    if item.published:
        found = _published_edit(root, item)
    else:
        found = module.loopback(module.is_management(item.endpoint)) if module else None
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


def _by_hand(item: Listener, port: int, internal: InternalPaths) -> Action:
    """No gateway is set up here: with the old port still open it would only look like protection."""
    endpoint = item.endpoint
    return Action(
        id=ids.make(ActionKind.MANUAL, "loopback", endpoint=endpoint.id),
        kind=ActionKind.MANUAL,
        title=f"Close the open port of {endpoint.id} and put a gateway in front by hand",
        reason="The place where this port is opened was not found or can't be changed safely, for example because a "
        "profile sets its own address. While the port is open, clients can go around a gateway.",
        finding_ids=item.finding_ids,
        endpoint_id=endpoint.id,
        risk_note="Services on other machines that call this port directly stop working. "
        + _gateway_risk(port, internal),
        steps=[
            (
                f"Make the service listen on 127.0.0.1:{endpoint.port} only (Spring Boot: server.address=127.0.0.1 in "
                f'every profile you use; compose: "127.0.0.1:{endpoint.port}:...").'
            ),
            "If that is not possible, block the port in the firewall for everyone except the gateway.",
            "Check from another machine that the port no longer answers.",
            f"Then add this route to pqgate's configuration: {json.dumps(_route(item, port, internal))}",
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
