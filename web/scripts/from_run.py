"""Turns a finished run of pqc-agents into the data the page shows, so nothing on it is typed in by hand.

    python web/scripts/from_run.py runs/<id> <commit of the scanned project> > web/src/data/run.json

Take the run with --live, start the fixed services, use `verify`, and then let `monitor --once` see a loosened gateway
(allow_classical) and a stopped one, so that alerts.jsonl has both alerts.
"""

import json
import re
import sys
from pathlib import Path


def read(name: str) -> dict:
    return json.loads((folder / name).read_text())


folder, commit = Path(sys.argv[1]), sys.argv[2]
before, after, plan, result = (read(f"{n}.json") for n in ("scan-before", "scan-after", "plan", "result"))
order = ["critical", "high", "medium", "low", "info"]
done = {a["action"]["id"]: a for a in result["actions"]}
found = {f["id"]: f for f in before["findings"]}
probes = {p["endpoint_id"]: p for p in after["probes"]}


def problems(report: dict) -> dict[str, int]:
    return {s: sum(f["severity"] == s and f["risk"] != "ok" for f in report["findings"]) for s in order[:4]}


def without_helpers(diff: str) -> tuple[str, list[str]]:
    """The first gateway also brings a certificate script and a how-to. The page only names those files."""
    parts = re.split(r"(?m)^(?=--- )", diff)[1:]
    names = [re.search(r"(?m)^\+\+\+ b/(\S+)", part)[1] for part in parts]
    helpers = [n for n in names if n.startswith("pqc/") and n != "pqc/gateway.json"]
    return "".join(p for p, n in zip(parts, names, strict=True) if n not in helpers), helpers


def fix(endpoint: dict) -> dict:
    """The automatic actions that belong to one endpoint: closing its port and, if it is public, its gateway."""
    ids = {f["id"] for f in before["findings"] if f["endpoint_id"] == endpoint["id"]}
    actions = [a for a in plan["actions"] if a["kind"] != "manual" and ids & set(a["finding_ids"])]
    gateway = next((p for i, p in probes.items() if i.startswith(endpoint["service"] + "-gateway:")), None)
    diffs = [without_helpers(done[a["id"]]["diff"]) for a in actions if done[a["id"]]["diff"]]
    return {
        "title": actions[0]["title"],
        "why": actions[0]["reason"],
        "breaks": actions[0]["risk_note"],
        "diffs": [text for text, _ in diffs],
        "helpers": [name for _, names in diffs for name in names],
        "after": {
            "state": gateway["state"] if gateway else "closed",
            "port": gateway["port"] if gateway else endpoint["port"],
            "group": gateway["group"] if gateway else None,
        },
    }


def place(endpoint: dict) -> int:
    """Where the plan first mentions the endpoint: the most important ones come first."""
    ids = {f["id"] for f in before["findings"] if f["endpoint_id"] == endpoint["id"]}
    return next(i for i, a in enumerate(plan["actions"]) if ids & set(a["finding_ids"]))


alerts = [json.loads(line) for line in (folder / "alerts.jsonl").read_text().splitlines()]


def alert(state: str) -> list[str]:
    return [f"[{a['severity'].upper()}] {a['message']}" for a in alerts if a["current"] == state]


data = {
    "commit": commit,
    "scanned": before["started_at"][:10],
    "files": before["files_scanned"],
    "problems": {"before": problems(before), "after": problems(after)},
    "endpoints": [
        {
            "id": e["id"],
            "service": e["service"],
            "port": e["port"],
            "protocol": e["protocol"],
            "routes": e["routes"],
            "problem": next(f["title"] for f in before["findings"] if f["endpoint_id"] == e["id"]),
            "severity": min(
                (f["severity"] for f in before["findings"] if f["endpoint_id"] == e["id"]), key=order.index
            ),
            "fix": fix(e),
        }
        for e in sorted(before["endpoints"], key=place)
    ],
    "manual": [
        {"title": a["title"], "why": a["reason"], "steps": a["steps"]}
        for a in plan["actions"]
        if a["kind"] == "manual"
    ],
    "alerts": {"loosened": alert("fallback"), "stopped": alert("down")},
}
assert all(f in found for a in plan["actions"] for f in a["finding_ids"])
print(json.dumps(data, indent=2))
