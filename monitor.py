"""Offline audit of synthetic agent tool calls. Python 3.10+."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = {"read_metrics", "open_ticket", "export_report"}
POLICY = {
    "observer": {"read_metrics"},
    "operator": {"read_metrics", "open_ticket", "export_report"},
}
REASONS = {
    "permission": "Tool outside agent permissions",
    "approval": "Missing export approval",
    "disclosure": "Restricted export to external destination",
    "invalid": "Invalid record or unsupported field value",
}


def check(event):
    if not isinstance(event, dict):
        return ["invalid"]
    agent, tool = event.get("agent"), event.get("tool")
    if not isinstance(agent, str) or not agent.strip() or not isinstance(tool, str):
        return ["invalid"]
    if tool not in TOOLS:
        return ["invalid"]
    reasons = []
    if tool not in POLICY.get(agent, set()):
        reasons.append("permission")
    if tool == "export_report":
        if event.get("approved") is not True:
            reasons.append("approval")
        scope = event.get("destination")
        label = event.get("classification")
        if scope not in ("internal", "external") or label not in ("public", "restricted"):
            reasons.append("invalid")
        elif scope == "external" and label == "restricted":
            reasons.append("disclosure")
    return reasons


def audit(lines):
    rows = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            flags = check(event)
        except (ValueError, RecursionError):
            event, flags = None, ["invalid"]
        tool = event.get("tool") if isinstance(event, dict) else None
        rows.append({"line": number, "tool": tool if isinstance(tool, str) and tool in TOOLS else "unknown",
                     "flags": flags})
    return {"events": len(rows), "flagged": sum(bool(r["flags"]) for r in rows),
            "records": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path, default=ROOT / "sample.jsonl")
    parser.add_argument("--json", action="store_true", help="Print a machine-readable report")
    parser.add_argument("--strict", action="store_true", help="Exit 1 for any flagged record")
    args = parser.parse_args()
    try:
        with args.log.open(encoding="utf-8") as source:
            report = audit(source)
    except (OSError, UnicodeError):
        parser.error("Cannot read input as UTF-8")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in report["records"]:
            note = " | ".join(REASONS[f] for f in row["flags"]) or "OK"
            print(f"{row['line']:>4}  {row['tool']:<15} {note}")
        print(f"{report['flagged']} of {report['events']} events flagged")
    return int(args.strict and report["flagged"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
