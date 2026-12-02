import json
from pathlib import Path

from detections.engine import evaluate, load_rules

RULES = load_rules("rules")


def _load(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def test_attack_logs_fire_every_rule():
    ev = _load("tests/logs/attack/simulated_attacks.jsonl")
    fired = {a["rule"] for a in evaluate(RULES, ev)}
    expected = {e["expected_rule"] for e in ev}
    assert expected <= fired, f"missing: {expected - fired}"


def test_normal_activity_raises_no_alerts():
    ev = _load("tests/logs/benign/normal_activity.jsonl")
    assert evaluate(RULES, ev) == []
