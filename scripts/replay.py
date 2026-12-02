"""Replay JSONL logs through the rules.

Usage: python scripts/replay.py tests/logs/attack/simulated_attacks.jsonl
Prints which rules fired. Exit 1 if an attack log has an expected_rule that did not fire.
Use with --expect-none on benign logs: exit 1 if ANY alert fires (false-positive check).
"""
import json
import sys
sys.path.insert(0, ".")
from detections.engine import evaluate, load_rules

path = sys.argv[1]
expect_none = "--expect-none" in sys.argv
events = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
alerts = evaluate(load_rules("rules"), events)
fired = {a["rule"] for a in alerts}
print(f"{len(events)} events, {len(alerts)} alerts, rules fired: {sorted(fired)}")
if expect_none:
    sys.exit(1 if alerts else 0)
expected = {e["expected_rule"] for e in events if "expected_rule" in e}
missing = expected - fired
if missing:
    print("MISSING:", sorted(missing))
    sys.exit(1)
