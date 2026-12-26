"""The monitor itself: check, compare with last time, alert, remember."""

from __future__ import annotations

import importlib
import logging
import math
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import replace
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path

from pqc_agents.models import Alert, Endpoint, ProbeResult, Severity, TlsState, now
from pqc_agents.monitor import gateway
from pqc_agents.monitor.history import Entry, History
from pqc_agents.monitor.probing import Checked, Probe, ProbePool, Stopped
from pqc_agents.monitor.rules import EndpointState, judge
from pqc_agents.monitor.server import start_server
from pqc_agents.monitor.sinks import Sink
from pqc_agents.monitor.status import EndpointStatus, Status

log = logging.getLogger(__name__)


class Monitor:
    def __init__(
        self,
        endpoints: Iterable[Endpoint],
        probe: Probe | None = None,
        gateway_metrics_url: str | None = None,
        history: Path | None = None,
        sinks: Iterable[Sink] = (),
        *,
        expected: Mapping[str, AbstractSet[TlsState]] | None = None,
        failures_before_down: int = 2,
        remind_after: timedelta = timedelta(hours=6),
        refused_threshold: int = 20,
        max_workers: int = 8,
        probe_deadline_s: float = 15.0,
        history_max_bytes: int = 5_000_000,
        clock: Callable[[], datetime] = now,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """`expected` lists the acceptable states per endpoint id; anything not listed must be PROTECTED.

        `refused_threshold` is the number of refused handshakes between two checks that counts as a spike.
        """
        self._endpoints = list(endpoints)
        ids = [e.id for e in self._endpoints]
        if len(set(ids)) != len(ids):
            raise ValueError("every endpoint needs its own id")
        if unknown := set(expected or {}) - set(ids):
            raise ValueError(f"expected states for unknown endpoints: {', '.join(sorted(unknown))}")
        if failures_before_down < 1:
            raise ValueError("failures_before_down must be at least 1")
        if any(TlsState.UNKNOWN in states for states in (expected or {}).values()):
            raise ValueError("unknown can't be an expected state, because it proves nothing")
        self._expected = {i: frozenset((expected or {}).get(i, {TlsState.PROTECTED})) for i in ids}
        self._probe = probe
        self._sinks = list(sinks)
        self._failures_before_down = failures_before_down
        self._remind_after = remind_after
        self._clock = clock
        self._monotonic = monotonic
        self._pool = ProbePool(max_workers, probe_deadline_s)
        self._gateway = (
            gateway.GatewayWatch(gateway_metrics_url, refused_threshold, remind_after)
            if gateway_metrics_url
            else None
        )
        self._history = History(history, history_max_bytes) if history else None
        self._states = {i: EndpointState() for i in ids}
        self._restore()

        self._check_lock = threading.Lock()  # one check at a time
        self._status_lock = threading.Lock()  # guards what the web page reads
        self._status = Status()
        self._interval_s: float | None = None
        self._alert_counts: Counter[Severity] = Counter()
        self._recent: deque[Alert] = deque(maxlen=50)

    def check_once(self) -> tuple[list[ProbeResult], list[Alert]]:
        """Probe everything once. Results keep the order of the endpoints."""
        return self._check(None)

    def run(self, interval_s: float, stop_event: threading.Event) -> None:
        """Check now and then every `interval_s` seconds. Checks missed during a slow one are skipped, not queued."""
        if interval_s <= 0:
            raise ValueError("interval_s must be above zero")
        self._load_probe()  # a wrong setup should fail here and not once per cycle
        self._interval_s = interval_s
        start = self._monotonic()
        while not stop_event.is_set():
            try:
                self._check(stop_event)
            except Stopped:
                return
            except Exception:
                log.exception("A check failed; trying again at the next one")
            passed = self._monotonic() - start
            next_at = (math.floor(passed / interval_s) + 1) * interval_s
            stop_event.wait(next_at - passed)

    def serve_metrics(self, host: str = "127.0.0.1", port: int = 9465) -> ThreadingHTTPServer:
        """Start the status page in the background. Call shutdown() and server_close() on the result to end it."""
        return start_server(self.status, host, port)

    def status(self) -> Status:
        """A snapshot of the last check for the web page."""
        with self._status_lock:
            return replace(self._status, interval_s=self._interval_s, now=self._clock())

    def _check(self, stop: threading.Event | None) -> tuple[list[ProbeResult], list[Alert]]:
        with self._check_lock:
            at = self._clock()
            checked = self._pool.run(self._load_probe(), self._endpoints, stop)
            alerts: list[Alert] = []
            for endpoint in self._endpoints:
                item = checked[endpoint.id]
                alert = judge(
                    self._states[endpoint.id],
                    item.result,
                    self._expected[endpoint.id],
                    at,
                    failures_before_down=self._failures_before_down,
                    remind_after=self._remind_after,
                    could_not_check=item.failed,
                )
                if alert:
                    alerts.append(alert)
            if self._gateway:
                seen = {i: c.result.state for i, c in checked.items()}
                alerts += self._gateway.check(at, seen, self._expected)

            results = [checked[e.id].result for e in self._endpoints]
            # Sinks go first: after a crash in between, a repeated alert is better than a lost one.
            problems = self._send(alerts) + self._remember(at, results, alerts)
            self._publish(at, checked, alerts, problems)
            return results, alerts

    def _load_probe(self) -> Probe:
        if self._probe is None:
            self._probe = importlib.import_module("pqc_agents.scanner.probe").probe
        return self._probe

    def _send(self, alerts: list[Alert]) -> list[str]:
        problems = []
        for sink in self._sinks:
            try:
                sink.send(alerts)
            except Exception as error:
                log.exception("Alert sink %s failed", type(sink).__name__)
                problems.append(
                    f"Alerts could not be sent to {type(sink).__name__} ({type(error).__name__})."
                )
        return problems

    def _remember(self, at: datetime, results: list[ProbeResult], alerts: list[Alert]) -> list[str]:
        if not self._history:
            return []
        entry = Entry(
            at=at,
            results=results,
            alerts=alerts,
            endpoints=self._states,
            gateway=self._gateway.state if self._gateway else None,
            gateway_error=self._gateway.error if self._gateway else "",
        )
        try:
            self._history.append(entry)
        except OSError as error:
            log.exception("The history file could not be written")
            return [
                f"The history file could not be written ({type(error).__name__}). A restart may repeat alerts."
            ]
        return []

    def _restore(self) -> None:
        entry = self._history.last() if self._history else None
        if entry is None:
            return
        self._states.update({i: s for i, s in entry.endpoints.items() if i in self._states})
        if self._gateway and entry.gateway:
            self._gateway.state = entry.gateway

    def _publish(
        self, at: datetime, checked: Mapping[str, Checked], alerts: list[Alert], problems: list[str]
    ) -> None:
        self._alert_counts.update(a.severity for a in alerts)
        self._recent.extendleft(alerts)
        endpoints = [
            EndpointStatus(
                result=checked[e.id].result,
                expected=self._expected[e.id],
                ok=not checked[e.id].failed and checked[e.id].result.state in self._expected[e.id],
                known=not checked[e.id].failed,
                failures=self._states[e.id].failures,
                seconds=checked[e.id].seconds,
            )
            for e in self._endpoints
        ]
        with self._status_lock:
            self._status = Status(
                last_check=at,
                endpoints=endpoints,
                alert_counts=dict(self._alert_counts),
                recent_alerts=list(self._recent),
                watches_gateway=self._gateway is not None,
                gateway_error=self._gateway.error if self._gateway else "",
                gateway_traffic=dict(self._gateway.traffic) if self._gateway else {},
                problems=problems,
            )
