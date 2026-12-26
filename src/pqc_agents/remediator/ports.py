"""Chooses the gateway port for each service."""

from __future__ import annotations

FIRST, LAST = 8400, 8499


def assign(service_ports: dict[str, int], taken: set[int]) -> dict[str, int]:
    """8081 becomes 8481, 8082 becomes 8482: the last two digits stay.

    Adding a service later does not move the others, unless both end in the same digits. Then the next free port is
    used.
    """
    used = set(taken) | set(service_ports.values())
    chosen = {}
    for name, port in sorted(service_ports.items(), key=lambda item: (item[1], item[0])):
        size = LAST - FIRST + 1
        candidates = (FIRST + (port + step) % size for step in range(size))
        free = next((c for c in candidates if c not in used), None)
        if free is None:
            raise ValueError(f"No free gateway port between {FIRST} and {LAST}")
        used.add(free)
        chosen[name] = free
    return chosen
