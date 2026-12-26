"""One JSON line per check. The last good line is also what a restarted monitor continues from."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ValidationError

from pqc_agents.models import Alert, ProbeResult
from pqc_agents.monitor.gateway import GatewayState
from pqc_agents.monitor.rules import EndpointState


class Entry(BaseModel):
    at: datetime
    results: list[ProbeResult]
    alerts: list[Alert]
    endpoints: dict[str, EndpointState]
    gateway: GatewayState | None = None
    gateway_error: str = ""


class History:
    def __init__(self, path: Path, max_bytes: int = 5_000_000, keep: int = 3) -> None:
        if max_bytes < 1 or keep < 1:
            raise ValueError("max_bytes and keep must be above zero")
        self.path = Path(path)
        self._max_bytes = max_bytes
        self._keep = keep

    def last(self) -> Entry | None:
        for path in (self.path, self._old(1)):
            try:
                lines = path.read_bytes().splitlines()
            except FileNotFoundError:
                continue
            for line in reversed(lines):
                try:
                    return Entry.model_validate(json.loads(line))
                except (ValueError, ValidationError):
                    continue  # cut off by a crash, or not ours
        return None

    def append(self, entry: Entry) -> None:
        line = entry.model_dump_json().encode() + b"\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        size = self.path.stat().st_size if self.path.exists() else 0
        if size and size + len(line) > self._max_bytes:
            self._rotate()
        with self.path.open("ab+") as file:
            if file.tell():
                file.seek(-1, os.SEEK_END)
                if file.read(1) != b"\n":  # a crash cut the last line; don't glue the new one to it
                    line = b"\n" + line
            file.write(line)

    def _rotate(self) -> None:
        for number in range(self._keep - 1, 0, -1):
            if self._old(number).exists():
                self._old(number).replace(self._old(number + 1))
        self.path.replace(self._old(1))

    def _old(self, number: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{number}")
