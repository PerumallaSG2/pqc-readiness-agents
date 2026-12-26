"""Command line for the agents."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from collections import Counter
from pathlib import Path

from .models import Action, ActionKind, ActionStatus, ProbeResult, Risk, ScanReport, Severity, TlsState
from .orchestrator import Runner, RunView
from .orchestrator.explain import make_model


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (ValueError, OverflowError, OSError, ImportError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-agents", description="Find, fix, document and monitor quantum-vulnerable TLS.")
    p.add_argument("--runs", type=Path, default=Path("runs"), help="where runs are stored (default: ./runs)")
    sub = p.add_subparsers(required=True, metavar="command")

    def command(name: str, function, text: str) -> argparse.ArgumentParser:
        c = sub.add_parser(name, help=text, description=text)
        c.set_defaults(run=function)
        return c

    c = command("run", _run, "Scan a project and make a plan. Stops for your approval before changing a copy.")
    c.add_argument("target", type=Path)
    c.add_argument("--live", action="store_true", help="also check the running services over the network")
    c.add_argument("--host", help="address to check live (default: the address found in the config)")
    c.add_argument("--model", default="none", help="none (default), ollama:<model> or bedrock:<model id>")

    c = command("show", _show, "Show a run and its plan.")
    c.add_argument("run_id")

    c = command("approve", _approve, "Apply the approved fixes to a copy, scan it again and write the report.")
    c.add_argument("run_id")
    pick = c.add_mutually_exclusive_group(required=True)
    pick.add_argument("--all", action="store_true", help="approve every automatic fix")
    pick.add_argument("--none", action="store_true", help="approve nothing, only write the report")
    pick.add_argument("--ids", nargs="+", metavar="ID", help="approve only these fixes")

    c = command("resume", _resume, "Continue a run that was interrupted.")
    c.add_argument("run_id")

    c = command("verify", _verify, "Check the running, fixed services live and update the report.")
    c.add_argument("run_id")
    c.add_argument("--host", help="check from this address, e.g. this machine's LAN address")

    c = command("rollback", _rollback, "Undo the fixes in the copy.")
    c.add_argument("run_id")

    c = command("monitor", _monitor, "Keep checking the endpoints of a run until stopped.")
    c.add_argument("run_id")
    c.add_argument("--host", help="check from this address, e.g. this machine's LAN address")
    c.add_argument("--interval", type=float, default=60, help="seconds between checks (default: 60)")
    c.add_argument("--gateway-metrics", metavar="URL", help="e.g. http://127.0.0.1:9464/metrics")
    c.add_argument("--webhook", metavar="URL", help="send alerts here as JSON")
    c.add_argument("--port", type=int, default=9465, help="status page and metrics on 127.0.0.1 (default: 9465)")
    c.add_argument("--once", action="store_true", help="check once; exit code 1 if something is wrong")
    return p


def _run(args: argparse.Namespace) -> int:
    runner = Runner(args.runs, make_model(args.model))
    view = runner.start(args.target, live=args.live, host=args.host)
    _print_scan("Found", view.before)
    _print_plan(view)
    return 0


def _show(args: argparse.Namespace) -> int:
    view = Runner(args.runs).view(args.run_id)
    _print_scan("Before", view.before)
    if view.after:
        _print_scan("After", view.after)
    _print_plan(view)
    return 0


def _approve(args: argparse.Namespace) -> int:
    runner = Runner(args.runs)
    automatic = {a.id for a in runner.view(args.run_id).plan.actions if a.kind is not ActionKind.MANUAL}
    approved = automatic if args.all else set(args.ids or [])
    return _print_result(runner.approve(args.run_id, approved))


def _resume(args: argparse.Namespace) -> int:
    view = Runner(args.runs).resume(args.run_id)
    if view.waiting:
        _print_plan(view)
        return 0
    return _print_result(view)


def _verify(args: argparse.Namespace) -> int:
    view = Runner(args.runs).recheck(args.run_id, args.host)
    _print_probes(view.after.probes)
    print(f"\nReport updated: {view.folder / 'report' / 'CHANGES.md'}")
    return 0


def _rollback(args: argparse.Namespace) -> int:
    view = Runner(args.runs).rollback(args.run_id)
    _print_result(view)
    return 1 if any(a.status is ActionStatus.APPLIED for a in view.result.actions) else 0


def _monitor(args: argparse.Namespace) -> int:
    from .orchestrator.watch import make_monitor

    view = Runner(args.runs).view(args.run_id)
    monitor = make_monitor(view, host=args.host, gateway_metrics=args.gateway_metrics, webhook=args.webhook)
    if args.once:
        probes, alerts = monitor.check_once()
        _print_probes(probes)
        worse = any(a.severity is not Severity.INFO for a in alerts)
        return 1 if worse or not all(e.ok for e in monitor.status().endpoints) else 0
    stop = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stop.set())
    monitor.serve_metrics("127.0.0.1", args.port)
    print(f"Checking every {args.interval:g} s. Status page: http://127.0.0.1:{args.port}/  (Ctrl+C stops)")
    monitor.run(args.interval, stop)
    return 0


# --- printing ---------------------------------------------------------------------------------------------------------


def _print_scan(title: str, report: ScanReport) -> None:
    print(f"{title}: {len(report.endpoints)} endpoints, {report.files_scanned} files scanned")
    for e in report.endpoints:
        routes = f", {len(e.routes)} routes" if e.routes else ""
        print(f"  {e.id:<34} {e.protocol:<9} {e.exposure}{routes}")
    counts = Counter(f.severity for f in report.findings if f.risk is not Risk.OK)
    print("  Findings: " + (", ".join(f"{counts[s]} {s}" for s in Severity if counts[s]) or "none"))
    if report.probes:
        _print_probes(report.probes)
    print()


def _print_probes(probes: list[ProbeResult]) -> None:
    for p in probes:
        group = f" ({p.group})" if p.group else ""
        print(f"  {p.endpoint_id:<34} {_STATE_TEXT[p.state]}{group}")


_STATE_TEXT = {
    TlsState.PROTECTED: "protected: quantum-safe only",
    TlsState.FALLBACK: "partly: also accepts classical clients",
    TlsState.CLASSICAL: "not quantum-safe: classical TLS",
    TlsState.PLAINTEXT: "not encrypted",
    TlsState.UNKNOWN: "could not be judged",
    TlsState.DOWN: "not reachable",
}


def _print_plan(view: RunView) -> None:
    notes = view.state.get("notes", {})
    print(f"Plan for run {view.run_id}:")
    for a in view.plan.actions:
        by_hand = a.kind is ActionKind.MANUAL
        print(f"\n  [{'by hand' if by_hand else a.id}] {a.title}\n      Why: {a.reason}")
        if a.risk_note:
            print(f"      Could break: {a.risk_note}")
        for note in dict.fromkeys(notes[i] for i in a.finding_ids if i in notes):
            print(f"      Model note: {note}")
        for step in a.steps:
            print(f"      - {step}")
    if view.state.get("model_warning"):
        print(f"\n{view.state['model_warning']}")
    print()
    if view.waiting:
        print(f"Nothing has been changed. To go on:\n  pqc-agents approve {view.run_id} --all\n"
              f"  pqc-agents approve {view.run_id} --ids <id> <id>")
    else:
        print("This run is not waiting for approval.")


def _print_result(view: RunView) -> int:
    def line(a: Action, status: ActionStatus, detail: str) -> str:
        return f"  {status.replace('_', ' '):<12} {a.title}" + (f" ({detail})" if detail else "")

    for done in view.result.actions:
        print(line(done.action, done.status, done.detail))
    print(f"\nChanged copy: {view.result.workdir}\nReport:       {view.folder / 'report' / 'CHANGES.md'}")
    if view.result.routes and any(a.status is ActionStatus.APPLIED for a in view.result.actions):
        print(f"\nStart the fixed services and the gateway, then check them live:\n  pqc-agents verify {view.run_id}")
    return 1 if any(a.status is ActionStatus.FAILED for a in view.result.actions) else 0


if __name__ == "__main__":
    sys.exit(main())
