"""Places an alert can go to. The monitor calls send() after every check, also with an empty list."""

from __future__ import annotations

import json
import logging
import sys
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Protocol, TextIO
from urllib.parse import urlsplit

from pqc_agents.models import Alert
from pqc_agents.monitor.gateway import check_url

log = logging.getLogger(__name__)


class Sink(Protocol):
    def send(self, alerts: list[Alert]) -> None: ...


def one_line(alert: Alert) -> str:
    text = f"{alert.at.isoformat()} [{alert.severity.value.upper()}] {alert.message}"
    # Probe details can hold bytes from the other side; don't let them control the terminal.
    return "".join(c if c.isprintable() else " " for c in text)


class ConsoleSink:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream

    def send(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            print(one_line(alert), file=self._stream or sys.stdout, flush=True)


class JsonlSink:
    def __init__(self, path: Path) -> None:
        self._path = Path(path)

    def send(self, alerts: list[Alert]) -> None:
        if not alerts:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as file:
            file.writelines(alert.model_dump_json() + "\n" for alert in alerts)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Following a redirect would turn the POST into a GET and lose the alert without an error."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class WebhookSink:
    """Sends one POST with all new alerts. What could not be sent is tried again after the next check."""

    def __init__(self, url: str, timeout: float = 5.0, max_waiting: int = 100) -> None:
        self._url = check_url(url)
        self._host = urlsplit(url).hostname  # the full URL often holds a token, so it is never logged
        self._timeout = timeout
        self._waiting: deque[Alert] = deque(maxlen=max_waiting)
        self._opener = urllib.request.build_opener(_NoRedirect)

    def send(self, alerts: list[Alert]) -> None:
        self._waiting.extend(alerts)
        if not self._waiting:
            return
        body = {
            "text": "\n".join(map(one_line, self._waiting)),
            "alerts": [a.model_dump(mode="json") for a in self._waiting],
        }
        request = urllib.request.Request(
            self._url, json.dumps(body).encode(), {"Content-Type": "application/json"}, method="POST"
        )
        try:
            with self._opener.open(request, timeout=self._timeout):
                self._waiting.clear()
        except Exception as error:  # noqa: BLE001  # the monitor goes on whatever the other side does
            reason = (
                f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__
            )
            log.warning(
                "Webhook at %s failed (%s); %d alerts waiting", self._host, reason, len(self._waiting)
            )
