"""Reads pqc/gateway.json, the TLS gateway that the remediator puts in front of HTTP services."""

from __future__ import annotations

import json
import re

from ..models import Endpoint, Exposure, Protocol, TlsState
from . import placeholders
from .discovered import Discovered
from .files import Tree, line_of
from .severity import bind_exposure
from .spring_endpoints import connect_host
from .tls_config import TlsConfig

FILE = "pqc/gateway.json"


def find(tree: Tree, upstreams: list[Discovered], notes: list[str]) -> list[Discovered]:
    if FILE not in tree.files:
        return []
    text = tree.read(FILE)
    try:
        listed = json.loads(text)["routes"]
        routes = [
            (r["endpoint_id"], placeholders.compose(r["listen"]), r.get("allow_classical", False))
            for r in listed
        ]
        parsed = [(e, *split_address(listen), classical) for e, listen, classical in routes]
    except (ValueError, KeyError, TypeError, AttributeError):
        notes.append(f"{FILE}: not a valid gateway configuration, so the gateway is not listed.")
        return []

    behind = {item.endpoint.id: item.endpoint for item in upstreams}
    found = []
    for upstream_id, host, port, allow_classical in parsed:
        name = f"{upstream_id.rpartition(':')[0] or upstream_id}-gateway"
        upstream = behind.get(upstream_id)
        place = re.search(rf'"listen"\s*:\s*"[^"]*:{port}"', text)
        endpoint = Endpoint(
            id=f"{name}:{port}",
            service=name,
            host=connect_host(host),
            port=port,
            protocol=Protocol.HTTP,
            exposure=bind_exposure(host),
            routes=upstream.routes if upstream else [],
            evidence=[tree.evidence(FILE, line_of(text, place.start()) if place else 1)],
        )
        # Only an explicit false counts as "hybrid only".
        state = TlsState.PROTECTED if allow_classical is False else TlsState.FALLBACK
        found.append(Discovered(endpoint, TlsConfig(state, f"It forwards to {upstream_id}.")))
        if upstream and upstream.exposure is not Exposure.LOCAL:
            notes.append(
                f"{upstream_id} can still be reached directly, so clients can go around the gateway."
            )
    return found


def split_address(listen: str) -> tuple[str, int]:
    host, _, port = listen.rpartition(":")
    return host, int(port)
