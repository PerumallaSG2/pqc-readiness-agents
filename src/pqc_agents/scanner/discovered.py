"""An endpoint together with what the configuration says about its TLS."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Endpoint, Exposure
from .tls_config import TlsConfig


@dataclass
class Discovered:
    endpoint: Endpoint
    tls: TlsConfig


def merge(found: list[Discovered]) -> list[Discovered]:
    """One entry per id, for a service that is described twice (Spring settings and compose).

    The more exposed answer wins. For TLS the first file that knows wins: Spring's own settings come first, and
    compose can only guess from a port number.
    """
    by_id: dict[str, Discovered] = {}
    for item in found:
        known = by_id.get(item.endpoint.id)
        if known is None:
            by_id[item.endpoint.id] = item
            continue
        old, new = known.endpoint, item.endpoint
        by_id[old.id] = Discovered(
            old.model_copy(
                update={
                    "exposure": Exposure.PUBLIC
                    if Exposure.PUBLIC in (old.exposure, new.exposure)
                    else old.exposure,
                    "routes": old.routes or new.routes,
                    "evidence": old.evidence + [e for e in new.evidence if e not in old.evidence],
                }
            ),
            known.tls if known.tls.state else item.tls,
        )
    return [by_id[key] for key in sorted(by_id)]
