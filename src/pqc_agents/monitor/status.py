"""What the last check found, and how to show it: as Prometheus text and as a small web page."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from html import escape

from pqc_agents.models import Alert, ProbeResult, Severity, TlsState
from pqc_agents.monitor.gateway import Traffic


@dataclass(frozen=True)
class EndpointStatus:
    result: ProbeResult
    expected: frozenset[TlsState]
    ok: bool
    known: bool  # False when the check itself broke
    failures: int
    seconds: float


@dataclass
class Status:
    last_check: datetime | None = None
    now: datetime | None = None
    interval_s: float | None = None
    endpoints: list[EndpointStatus] = field(default_factory=list)
    alert_counts: dict[Severity, int] = field(default_factory=dict)
    recent_alerts: list[Alert] = field(default_factory=list)  # newest first
    watches_gateway: bool = False
    gateway_error: str = ""
    gateway_traffic: dict[str, Traffic] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def health(self) -> tuple[bool, str]:
        """Is the monitor itself working? This says nothing about the endpoints."""
        if self.last_check is None:
            return False, "no check has finished yet"
        age = (self.now - self.last_check).total_seconds()
        if self.interval_s is not None and age > 3 * self.interval_s:
            return False, f"the last check was {age:.0f} s ago, but one is due every {self.interval_s:g} s"
        return True, f"the last check was {age:.0f} s ago"


def prometheus(status: Status) -> str:
    lines: list[str] = []

    def metric(name: str, kind: str, text: str, samples: list[tuple[dict[str, str], float]]) -> None:
        lines.extend([f"# HELP {name} {text}", f"# TYPE {name} {kind}"])
        for labels, value in samples:
            inside = ",".join(f'{k}="{_label(v)}"' for k, v in labels.items())
            lines.append(f"{name}{{{inside}}} {value!r}" if inside else f"{name} {value!r}")

    ends = status.endpoints
    metric(
        "pqc_endpoint_state",
        "gauge",
        "1 for the state seen in the last check, 0 for the others. Unknown: open or not checkable, nothing proven.",
        [
            ({"endpoint": e.result.endpoint_id, "state": s.value}, int(e.result.state is s))
            for e in ends
            for s in TlsState
        ],
    )
    metric(
        "pqc_endpoint_expected",
        "gauge",
        "1 when the state is one the endpoint should have.",
        [({"endpoint": e.result.endpoint_id}, int(e.ok)) for e in ends],
    )
    metric(
        "pqc_probe_duration_seconds",
        "gauge",
        "How long the last probe took.",
        [({"endpoint": e.result.endpoint_id}, round(e.seconds, 6)) for e in ends],
    )
    if status.last_check:
        metric(
            "pqc_last_check_timestamp_seconds",
            "gauge",
            "When the last check started.",
            [({}, status.last_check.timestamp())],
        )
    metric(
        "pqc_alerts_total",
        "counter",
        "Alerts since the monitor started.",
        [({"severity": s.value}, status.alert_counts.get(s, 0)) for s in Severity],
    )
    if status.watches_gateway:
        readable = int(not status.gateway_error)
        metric(
            "pqc_gateway_metrics_readable",
            "gauge",
            "1 when the gateway counters were read.",
            [({}, readable)],
        )
    return "\n".join(lines) + "\n"


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


_STYLE = """
:root { color-scheme: light dark; --ok: #0a6b2d; --bad: #b00020; --line: #8888; }
@media (prefers-color-scheme: dark) { :root { --ok: #7ddc9a; --bad: #ff9aa5; } }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 70rem; margin: 2rem auto; padding: 0 1rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; vertical-align: top; padding: .4rem .6rem; border-bottom: 1px solid var(--line); }
.ok { color: var(--ok); font-weight: 600; } .bad { color: var(--bad); font-weight: 600; }
"""


def html(status: Status) -> str:
    healthy, health = status.health()
    wrong = sum(not e.ok for e in status.endpoints)
    if status.last_check is None:
        headline = "No check has finished yet."
    elif wrong:
        headline = f"{wrong} of {len(status.endpoints)} endpoints need attention."
    else:
        headline = f"All {len(status.endpoints)} endpoints are in an expected state."
    parts = [
        f"<h1>Post-quantum monitor</h1><p><strong>{headline}</strong></p>",
        f"<p>Monitor: {_mark(healthy, 'working', 'not working')}, {escape(health)}.</p>",
        *(f"<p>{_mark(False, '', 'Problem')}: {escape(p)}</p>" for p in status.problems),
        "<h2>Endpoints</h2>",
        _table(
            ["Endpoint", "Address", "Verdict", "State", "Expected", "Key exchange", "Certificate", "Detail"],
            [_endpoint_row(e) for e in status.endpoints],
        ),
        _gateway(status),
        "<h2>Recent alerts</h2>",
        _table(
            ["Time", "Severity", "Message"],
            [
                [escape(f"{a.at:%Y-%m-%d %H:%M:%S %Z}"), a.severity.value, escape(a.message)]
                for a in status.recent_alerts
            ],
        ),
        (
            "<p>Protected means that hybrid key exchange was used and a classical-only client was refused. It does not "
            "cover certificates, which are still classical if they show RSA or ECDSA. No tool can see whether someone "
            "is recording traffic.</p>"
            "<p>Unknown means that the port accepts connections, but the answers prove nothing. Down means that nothing "
            "accepts connections there.</p>"
        ),
    ]
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta http-equiv="refresh" content="30">'
        f"<title>Post-quantum monitor</title><style>{_STYLE}</style></head><body>{''.join(parts)}</body></html>"
    )


def _endpoint_row(item: EndpointStatus) -> list[str]:
    result = item.result
    detail = result.detail
    if item.failures:
        detail = f"{detail} Checks in a row without a usable answer: {item.failures}.".strip()
    return [
        escape(result.endpoint_id),
        escape(f"{result.host}:{result.port}"),
        _mark(item.ok, "OK", "Problem"),
        result.state.value if item.known else "not checked",
        escape(" or ".join(sorted(s.value for s in item.expected))),
        escape(result.group or "none seen"),
        escape(result.certificate_algorithm or "none seen"),
        escape(detail),
    ]


def _gateway(status: Status) -> str:
    if not status.watches_gateway or status.last_check is None:
        return ""
    if status.gateway_error:
        body = f"<p>{_mark(False, '', 'Not readable')}: {escape(status.gateway_error)}</p>"
    else:
        rows = [
            [escape(name), str(t.accepted_hybrid), str(t.accepted_other), str(t.refused), str(t.broken_off)]
            for name, t in status.gateway_traffic.items()
        ]
        body = _table(
            [
                "Endpoint",
                "Accepted, hybrid",
                "Accepted, not hybrid",
                "Refused, client too old",
                "Failed for another reason",
            ],
            rows,
        )
        body += "<p>These numbers include the test connections of this monitor.</p>"
    return "<h2>Gateway connections since the previous reading</h2>" + body


def _mark(good: bool, yes: str, no: str) -> str:
    return f'<span class="ok">{yes}</span>' if good else f'<span class="bad">{no}</span>'


def _table(header: list[str], rows: list[list[str]]) -> str:
    """Cells must already be escaped."""
    if not rows:
        return "<p>None.</p>"
    head = "".join(f'<th scope="col">{h}</th>' for h in header)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'
