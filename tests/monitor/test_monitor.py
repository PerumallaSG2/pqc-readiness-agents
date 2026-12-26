import io
import json
import logging
import socket
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pqc_agents.models import Endpoint, Exposure, GatewayRoute, ProbeResult, Protocol, Severity, TlsState
from pqc_agents.monitor import ConsoleSink, JsonlSink, Monitor, WebhookSink, after_conversion

P, F, C, T, D = TlsState.PROTECTED, TlsState.FALLBACK, TlsState.CLASSICAL, TlsState.PLAINTEXT, TlsState.DOWN
U = TlsState.UNKNOWN


class World:
    """Fake probe and fake clock."""

    def __init__(self, **states):
        self.states = states
        self.time = datetime(2026, 12, 1, tzinfo=UTC)

    def clock(self):
        return self.time

    def probe(self, endpoint_id, host, port):
        state = self.states[endpoint_id]
        if isinstance(state, Exception):
            raise state
        return ProbeResult(endpoint_id=endpoint_id, host=host, port=port, state=state, checked_at=self.time)

    def monitor(self, **options):
        ends = [endpoint(name) for name in self.states]
        return Monitor(ends, self.probe, clock=self.clock, **options)

    def check(self, monitor, minutes=1, **states):
        self.states.update(states)
        self.time += timedelta(minutes=minutes)
        return monitor.check_once()[1]


def endpoint(name, port=8443):
    return Endpoint(id=name, service=name, port=port, protocol=Protocol.HTTP, exposure=Exposure.PUBLIC)


def brief(alerts):
    return [(a.severity, a.previous, a.current) for a in alerts]


@contextmanager
def http_server(answer):
    """`answer(method, body)` returns (status, text)."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            status, text = answer(self.command, body)
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/elsewhere")
            self.end_headers()
            self.wfile.write(text.encode())

        do_POST = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


# --- rules


@pytest.mark.parametrize(
    ("state", "severity"), [(F, Severity.HIGH), (C, Severity.CRITICAL), (T, Severity.CRITICAL)]
)
def test_getting_worse_alerts_once_then_recovers(state, severity):
    world = World(a=P)
    monitor = world.monitor()
    assert world.check(monitor) == []
    assert brief(world.check(monitor, a=state)) == [(severity, P, state)]
    assert world.check(monitor) == []
    assert brief(world.check(monitor, a=P)) == [(Severity.INFO, state, P)]
    assert world.check(monitor) == []


def test_bad_state_at_first_sight_alerts():
    world = World(a=T)
    assert brief(world.check(world.monitor())) == [(Severity.CRITICAL, None, T)]


def test_down_needs_failures_in_a_row():
    world = World(a=P)
    monitor = world.monitor(failures_before_down=3)
    world.check(monitor)
    assert [world.check(monitor, a=s) for s in (D, D, P, D, D)] == [[]] * 5
    assert brief(world.check(monitor)) == [(Severity.HIGH, P, D)]


def test_blip_during_an_open_problem_is_quiet():
    world = World(a=C)
    monitor = world.monitor()
    world.check(monitor)
    assert world.check(monitor, a=D) == []
    assert world.check(monitor, a=C) == []


def test_reminder():
    world = World(a=C)
    monitor = world.monitor(remind_after=timedelta(hours=1))
    world.check(monitor)
    assert world.check(monitor, minutes=59) == []
    (alert,) = world.check(monitor, minutes=1)
    assert alert.message.startswith("Reminder")
    assert world.check(monitor, minutes=59) == []


@pytest.mark.parametrize("state", [U, T, C, F, P])
def test_open_port_that_should_be_closed(state):
    world = World(a=D)
    monitor = world.monitor(expected={"a": {D}}, failures_before_down=5)
    assert world.check(monitor) == world.check(monitor) == []
    assert monitor.status().endpoints[0].ok
    (alert,) = world.check(monitor, a=state)  # at once, also for UNKNOWN
    assert (alert.severity, alert.previous, alert.current) == (Severity.HIGH, D, state)
    assert "this port should be closed to other machines but accepts connections" in alert.message
    assert not monitor.status().endpoints[0].ok
    assert "1 of 1 endpoints need attention" in get_page(monitor)
    assert world.check(monitor) == []
    assert brief(world.check(monitor, a=D)) == [(Severity.INFO, state, D)]


def test_real_open_port_with_an_unrecognised_answer():
    def probe(endpoint_id, host, port):
        socket.create_connection((host, port), timeout=1).close()
        return ProbeResult(
            endpoint_id=endpoint_id, host=host, port=port, state=U, detail="open, no known protocol"
        )

    with socket.create_server(("127.0.0.1", 0)) as server:
        end = endpoint("redis", server.getsockname()[1])
        monitor = Monitor([end], probe, expected={"redis": {D}})
        (alert,) = monitor.check_once()[1]
    assert alert.severity is Severity.HIGH
    assert "could not be recognised" in alert.message


def test_unknown_on_a_gateway_needs_repeats_and_is_never_ok():
    world = World(a=P)
    monitor = world.monitor(failures_before_down=3)
    world.check(monitor)
    assert world.check(monitor, a=U) == []
    assert not monitor.status().endpoints[0].ok  # no alert yet, but not shown as fine either
    assert world.check(monitor) == []
    assert brief(world.check(monitor)) == [(Severity.HIGH, P, U)]
    assert [world.check(monitor, a=s) for s in (D, U, D)] == [[]] * 3  # still the same problem
    assert brief(world.check(monitor, a=C)) == [(Severity.CRITICAL, D, C)]


def test_unknown_and_down_count_together():
    world = World(a=P)
    monitor = world.monitor()
    world.check(monitor)
    assert world.check(monitor, a=D) == []
    assert brief(world.check(monitor, a=U)) == [(Severity.HIGH, P, U)]


def test_failed_check_does_not_hide_a_port_that_opens():
    world = World(a=D)
    monitor = world.monitor(expected={"a": {D}})
    world.check(monitor)
    assert world.check(monitor, a=OSError("boom")) == []
    assert "could not be checked" in world.check(monitor)[0].message
    assert "accepts connections" in world.check(monitor, a=U)[0].message


def test_broken_probe_is_never_good_news():
    world = World(a=OSError("boom"), b=P)
    monitor = world.monitor(expected={"a": {D}})
    results, _ = monitor.check_once()
    assert [r.state for r in results] == [U, P]
    (alert,) = world.check(monitor)
    assert "could not be checked" in alert.message
    assert "boom" in alert.message
    assert "<td>not checked</td>" in get_page(monitor)
    assert not monitor.status().endpoints[0].ok


def test_stuck_probe_does_not_freeze_the_check():
    release = threading.Event()
    calls = []

    def probe(endpoint_id, host, port):
        calls.append(endpoint_id)
        if endpoint_id == "stuck":
            release.wait(5)
        return ProbeResult(endpoint_id=endpoint_id, host=host, port=port, state=P)

    monitor = Monitor([endpoint("stuck"), endpoint("fine")], probe, probe_deadline_s=0.1, max_workers=2)
    start = time.monotonic()
    first, _ = monitor.check_once()
    second, alerts = monitor.check_once()
    assert time.monotonic() - start < 2
    assert [r.state for r in first] == [r.state for r in second] == [U, P]
    assert calls.count("stuck") == 1  # not started again while it hangs
    assert [a.endpoint_id for a in alerts] == ["stuck"]
    release.set()


def test_probes_run_side_by_side_with_a_limit():
    active, peak, lock = 0, 0, threading.Lock()

    def probe(endpoint_id, host, port):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return ProbeResult(endpoint_id=endpoint_id, host=host, port=port, state=P)

    names = [f"e{i}" for i in range(12)]
    results, _ = Monitor([endpoint(n) for n in names], probe, max_workers=3).check_once()
    assert [r.endpoint_id for r in results] == names
    assert 1 < peak <= 3


def test_wrong_setup_is_refused():
    with pytest.raises(ValueError, match="own id"):
        Monitor([endpoint("a"), endpoint("a")])
    with pytest.raises(ValueError, match="unknown endpoints"):
        Monitor([endpoint("a")], expected={"b": {D}})
    with pytest.raises(ValueError, match="proves nothing"):
        Monitor([endpoint("a")], expected={"a": {P, U}})
    for url in ("file:///etc/passwd", "ftp://x/y", "nonsense"):
        with pytest.raises(ValueError, match="http"):
            WebhookSink(url)
        with pytest.raises(ValueError, match="http"):
            Monitor([], gateway_metrics_url=url)


def test_targets_after_conversion():
    route = GatewayRoute(endpoint_id="a", listen="0.0.0.0:8443", upstream="http://127.0.0.1:8081")
    ends, expected = after_conversion(
        [endpoint("a", 8081), endpoint("b", 9)], [route], outside_host="10.0.0.5"
    )
    assert [(e.id, e.host, e.port) for e in ends] == [
        ("a", "127.0.0.1", 8443),
        ("a (original port)", "10.0.0.5", 8081),
        ("b", "127.0.0.1", 9),
    ]
    assert expected == {"a (original port)": {D}}


# --- history


def test_restart_does_not_repeat_or_miss(tmp_path):
    path = tmp_path / "history.jsonl"
    world = World(a=C, b=P, c=D)
    world.check(world.monitor(history=path))
    with path.open("a") as file:
        file.write('{"at": "2026-12-01T00:0')  # crash while writing
    alerts = world.check(world.monitor(history=path), b=T)
    # a: already reported. b: changed while the monitor was off. c: second failure in a row.
    assert {(a.endpoint_id, a.previous, a.current) for a in alerts} == {("b", P, T), ("c", None, D)}
    lines = path.read_text().splitlines()
    assert len(lines) == 3
    assert json.loads(lines[2])["results"][0]["state"] == "classical"
    assert world.check(world.monitor(history=path)) == []


def test_history_is_rotated_and_still_restores(tmp_path):
    path = tmp_path / "history.jsonl"
    world = World(a=C)
    monitor = world.monitor(history=path, history_max_bytes=2000)
    world.check(monitor)
    for _ in range(30):
        assert world.check(monitor) == []
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["history.jsonl", "history.jsonl.1", "history.jsonl.2", "history.jsonl.3"]
    assert all(p.stat().st_size <= 2000 for p in tmp_path.iterdir())
    path.write_text("")  # crash right after a rotation
    assert world.check(world.monitor(history=path)) == []


def test_unwritable_history_is_reported_and_survived(tmp_path):
    (tmp_path / "file").write_text("")
    world = World(a=C)
    monitor = world.monitor()
    monitor._history = type("Broken", (), {"append": lambda *_: (_ for _ in ()).throw(OSError("full"))})()
    assert len(world.check(monitor)) == 1
    assert "history file could not be written" in get_page(monitor)


# --- gateway metrics


def counters(**values):
    lines = ["# TYPE pqgate_handshakes_total counter", 'pqgate_info{endpoint="a",listen=":8443"} 1']
    for name, value in values.items():
        result, group = name.split("_", 1)
        labels = f'endpoint="a",group="{group}",result="{result}"'
        lines.append(f"pqgate_handshakes_total{{{labels}}} {value}")
    return "\n".join(lines)


@pytest.fixture
def gateway():
    page = {"status": 200, "text": counters()}
    with http_server(lambda *_: (page["status"], page["text"])) as url:
        page["url"] = url + "/metrics"
        yield page


def test_refused_spike(gateway, tmp_path):
    world = World(a=P)
    options = {"gateway_metrics_url": gateway["url"], "refused_threshold": 10, "history": tmp_path / "h"}
    monitor = world.monitor(**options)
    gateway["text"] = counters(refused_none=500, accepted_X25519MLKEM768=5)
    assert world.check(monitor) == []  # old handshakes are no spike
    gateway["text"] = counters(refused_none=509, accepted_X25519MLKEM768=9)
    assert world.check(monitor) == []
    gateway["text"] = counters(refused_none=520, accepted_X25519MLKEM768=9)
    monitor = world.monitor(**options)  # the baseline survives a restart
    (alert,) = world.check(monitor)
    assert (alert.severity, alert.current) == (Severity.MEDIUM, P)
    assert "refused 11 connections" in alert.message
    assert "clients that can't do quantum-safe key exchange" in alert.message
    assert "not attackers" in alert.message
    assert "11 of them named no key exchange group" in alert.message
    gateway["text"] = counters(refused_none=560, accepted_X25519MLKEM768=9)
    assert world.check(monitor) == []  # same problem, no repeat


def test_failures_of_modern_clients_are_not_called_outdated(gateway):
    world = World(a=P)
    monitor = world.monitor(gateway_metrics_url=gateway["url"], refused_threshold=10)
    world.check(monitor)
    gateway["text"] = counters(refused_X25519MLKEM768=30, refused_X25519=9)
    (alert,) = world.check(monitor)
    assert "30 connections" in alert.message
    assert "certificate" in alert.message
    assert "outdated" not in alert.message


def test_counter_reset(gateway):
    world = World(a=P)
    monitor = world.monitor(gateway_metrics_url=gateway["url"], refused_threshold=10)
    gateway["text"] = counters(refused_none=5, accepted_X25519MLKEM768=900)
    world.check(monitor)
    # `refused` went up, but `accepted` went down: a restart, so all 12 are new.
    gateway["text"] = counters(refused_none=12, accepted_X25519MLKEM768=1)
    (alert,) = world.check(monitor)
    assert "refused 12 connections" in alert.message
    traffic = monitor.status().gateway_traffic["a"]
    assert (traffic.refused, traffic.accepted_hybrid) == (12, 1)


def test_accepted_without_hybrid(gateway):
    world = World(a=P)
    gateway["text"] = counters(accepted_X25519=3, accepted_SecP256r1MLKEM768=1)
    (alert,) = world.check(world.monitor(gateway_metrics_url=gateway["url"]))
    assert (alert.severity, alert.current) == (Severity.HIGH, F)
    assert "accepted 3 connections without hybrid" in alert.message
    assert "X25519)" in alert.message
    allowed = world.monitor(gateway_metrics_url=gateway["url"], expected={"a": {P, F}})
    assert world.check(allowed) == []


def test_unreadable_metrics_are_reported_once(gateway):
    world = World(a=P)
    monitor = world.monitor(gateway_metrics_url=gateway["url"])
    gateway["status"] = 500
    (alert,) = world.check(monitor)
    assert "can't be read" in alert.message
    assert "Not readable" in get_page(monitor)
    gateway.update(status=200, text="<html>something else</html>")
    assert world.check(monitor) == []
    assert "no gateway metrics" in monitor.status().gateway_error
    gateway["text"] = counters()
    assert [a.severity for a in world.check(monitor)] == [Severity.INFO]


# --- sinks


def test_webhook_posts_and_retries(caplog):
    received, answers = [], [500, 302, 200]

    def answer(method, body):
        received.append((method, json.loads(body)))
        return answers.pop(0), ""

    world = World(a=T)
    with http_server(answer) as url:
        monitor = world.monitor(sinks=[WebhookSink(url + "/secret-token")])
        for _ in range(4):
            world.check(monitor)
    # Failed, redirected (not followed), delivered, then nothing left to send.
    assert [m for m, _ in received] == ["POST"] * 3
    assert received[-1][1]["alerts"][0]["current"] == "plaintext"
    assert "CRITICAL" in received[-1][1]["text"]
    assert "HTTP 500" in caplog.text
    assert "HTTP 302" in caplog.text
    assert "secret-token" not in caplog.text


def test_webhook_nobody_listens(caplog):
    with http_server(lambda *_: (200, "")) as url:
        pass
    world = World(a=T)
    assert len(world.check(world.monitor(sinks=[WebhookSink(url, timeout=1)]))) == 1
    assert "failed" in caplog.text


def test_one_broken_sink_does_not_stop_the_others(tmp_path, caplog):
    class Broken:
        def send(self, alerts):
            raise RuntimeError("no")

    out, path = io.StringIO(), tmp_path / "alerts.jsonl"
    world = World(a=T)
    monitor = world.monitor(sinks=[Broken(), ConsoleSink(out), JsonlSink(path)])
    with caplog.at_level(logging.ERROR):
        world.check(monitor)
    assert "[CRITICAL] a (127.0.0.1:8443) answers without encryption" in out.getvalue()
    assert json.loads(path.read_text())["endpoint_id"] == "a"
    assert "could not be sent to Broken" in get_page(monitor)


def test_console_drops_control_characters():
    out = io.StringIO()
    world = World(a=OSError("\x1b[2Jgone"))
    world.check(world.monitor(sinks=[ConsoleSink(out)], failures_before_down=1))
    assert "gone" in out.getvalue()
    assert "\x1b" not in out.getvalue()


# --- loop


class FakeStop:
    """Stands in for the stop event and moves the fake time instead of waiting."""

    def __init__(self, rounds):
        self.time, self.waits, self.rounds = 0.0, [], rounds

    def is_set(self):
        return len(self.waits) >= self.rounds

    def wait(self, seconds):
        self.waits.append(seconds)
        self.time += seconds


def test_loop_keeps_its_rhythm_and_skips_missed_checks():
    stop = FakeStop(rounds=3)
    durations = [1.0, 25.0, 0.0]
    started = []

    class Sink:
        def send(self, alerts):
            started.append(stop.time)
            stop.time += durations.pop(0)

    monitor = Monitor([], lambda *_: None, sinks=[Sink()], monotonic=lambda: stop.time)
    monitor.run(10, stop)
    assert started == [0, 10, 40]  # the checks due at 20 and 30 fell into the slow one
    assert stop.waits == [9, 5, 10]


def test_failing_check_does_not_end_the_loop(caplog):
    stop, calls = FakeStop(rounds=3), []

    def clock():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("broken clock")
        return datetime(2026, 12, 1, tzinfo=UTC)

    monitor = Monitor([], lambda *_: None, clock=clock, monotonic=lambda: stop.time)
    monitor.run(10, stop)
    assert len(calls) == 3
    assert "A check failed" in caplog.text


@pytest.mark.parametrize("during_check", [True, False])
def test_loop_stops_promptly(during_check):
    entered, release, stop = threading.Event(), threading.Event(), threading.Event()

    def probe(endpoint_id, host, port):
        entered.set()
        if during_check:
            release.wait(5)
        return ProbeResult(endpoint_id=endpoint_id, host=host, port=port, state=P)

    thread = threading.Thread(target=Monitor([endpoint("a")], probe).run, args=(60, stop))
    thread.start()
    assert entered.wait(2)
    stop.set()
    thread.join(1)
    assert not thread.is_alive()
    release.set()


# --- status page


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


@contextmanager
def served(monitor):
    server = monitor.serve_metrics(port=0)
    try:
        assert server.server_address[0] == "127.0.0.1"
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def get_page(monitor):
    with served(monitor) as url:
        status, text = get(url + "/")
    assert status == 200
    return text


def test_metrics_and_health():
    world = World(**{'a"\\': T, "b": P, "c": U})
    monitor = world.monitor()
    with served(monitor) as url:
        assert get(url + "/healthz")[0] == 503
        world.check(monitor)
        monitor._interval_s = 60
        text = get(url + "/metrics")[1]
        assert 'pqc_endpoint_state{endpoint="a\\"\\\\",state="plaintext"} 1' in text
        assert 'pqc_endpoint_state{endpoint="b",state="protected"} 1' in text
        assert 'pqc_endpoint_state{endpoint="b",state="down"} 0' in text
        assert 'pqc_endpoint_state{endpoint="c",state="unknown"} 1' in text
        assert 'pqc_endpoint_expected{endpoint="c"} 0' in text
        assert 'pqc_alerts_total{severity="critical"} 1' in text
        assert f"pqc_last_check_timestamp_seconds {world.time.timestamp()!r}" in text
        assert 'pqc_probe_duration_seconds{endpoint="b"} ' in text
        world.time += timedelta(seconds=180)
        assert get(url + "/healthz")[0] == 200
        world.time += timedelta(seconds=1)
        status, reason = get(url + "/healthz")
        assert (status, "181 s ago" in reason) == (503, True)
        assert get(url + "/nope")[0] == 404


def test_page_is_escaped_and_uses_words():
    world = World(**{"<b>x</b>": T, "y": P})
    monitor = world.monitor()
    assert "No check has finished yet" in get_page(monitor)
    world.check(monitor)
    page = get_page(monitor)
    assert "<b>x" not in page
    assert "&lt;b&gt;x" in page
    assert "1 of 2 endpoints need attention" in page
    for word in ("Problem", "OK", "plaintext", "protected", "prefers-color-scheme: dark"):
        assert word in page
    assert "<script" not in page
