"""Runs the probes side by side with a limit on threads and on time."""

from __future__ import annotations

import math
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from pqc_agents.models import Endpoint, ProbeResult, TlsState

Probe = Callable[[str, str, int], ProbeResult]


class Stopped(Exception):
    """The person asked the monitor to stop while a check was running."""


@dataclass
class Checked:
    result: ProbeResult
    seconds: float
    failed: bool = False  # the check itself broke, so the state is not really known


class ProbePool:
    """Threads are daemons and are never waited for past the deadline, so a stuck probe can't freeze the monitor.

    An endpoint whose last probe is still stuck is not probed again until it returns. That keeps the number of
    threads bounded.
    """

    def __init__(self, max_workers: int, deadline_s: float) -> None:
        if max_workers < 1 or deadline_s <= 0:
            raise ValueError("max_workers and probe_deadline_s must be above zero")
        self._max_workers = max_workers
        self._deadline_s = deadline_s
        self._running: set[str] = set()
        self._lock = threading.Lock()

    def run(
        self, probe: Probe, endpoints: list[Endpoint], stop: threading.Event | None = None
    ) -> dict[str, Checked]:
        todo: queue.SimpleQueue[Endpoint] = queue.SimpleQueue()
        done: queue.SimpleQueue[tuple[str, Checked]] = queue.SimpleQueue()
        cancelled = threading.Event()
        waiting: dict[str, Endpoint] = {}
        checked: dict[str, Checked] = {}
        with self._lock:
            for endpoint in endpoints:
                if endpoint.id in self._running:
                    checked[endpoint.id] = _broken(
                        endpoint, "The previous check of this endpoint is still stuck."
                    )
                else:
                    waiting[endpoint.id] = endpoint
                    todo.put(endpoint)

        def work() -> None:
            while not cancelled.is_set():
                try:
                    endpoint = todo.get_nowait()
                except queue.Empty:
                    return
                with self._lock:
                    self._running.add(endpoint.id)
                try:
                    answer = _probe_one(probe, endpoint)
                finally:
                    with self._lock:
                        self._running.discard(endpoint.id)
                done.put((endpoint.id, answer))

        workers = min(self._max_workers, len(waiting))
        for _ in range(workers):
            threading.Thread(target=work, name="pqc-probe", daemon=True).start()

        rounds = math.ceil(len(waiting) / workers) if workers else 0
        end = time.monotonic() + self._deadline_s * rounds
        try:
            while waiting and (left := end - time.monotonic()) > 0:
                if stop is not None and stop.is_set():
                    raise Stopped
                try:
                    endpoint_id, answer = done.get(timeout=min(left, 0.1))
                except queue.Empty:
                    continue
                checked[endpoint_id] = answer
                del waiting[endpoint_id]
        finally:
            cancelled.set()
        for endpoint in waiting.values():
            checked[endpoint.id] = _broken(endpoint, "The check took too long and was given up.")
        return checked


def _probe_one(probe: Probe, endpoint: Endpoint) -> Checked:
    start = time.perf_counter()
    try:
        result = probe(endpoint.id, endpoint.host, endpoint.port)
        if not isinstance(result, ProbeResult):
            raise TypeError(f"probe returned {type(result).__name__}")
        checked = Checked(result.model_copy(update={"endpoint_id": endpoint.id}), 0.0)
    except Exception as error:  # noqa: BLE001  # a broken probe must not hide the other endpoints
        checked = _broken(endpoint, f"The check failed: {type(error).__name__}: {error}")
    checked.seconds = time.perf_counter() - start
    return checked


def _broken(endpoint: Endpoint, detail: str) -> Checked:
    # Not DOWN: that would be good news for a port that should be closed.
    result = ProbeResult(
        endpoint_id=endpoint.id, host=endpoint.host, port=endpoint.port, state=TlsState.UNKNOWN, detail=detail
    )
    return Checked(result, 0.0, failed=True)
