import json
from pathlib import Path

import pytest

from detections.engine import evaluate, load_rules, validate_rule

RULES = load_rules("rules")
CASES = json.loads(Path("tests/logs/cases.json").read_text())


def test_twelve_rules_present():
    assert len(RULES) == 12


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["id"])
def test_rule_is_valid(rule):
    assert validate_rule(rule) == []


@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c['rule']}-{c['source']}")
def test_detection_cases(case):
    events = [{"ts": i, "source": case["source"], "line": case["line"]} for i in range(case["repeat"])]
    alerts = evaluate(RULES, events)
    if case["expect_alert"]:
        assert any(a["rule"] == case["rule"] for a in alerts), f"{case['rule']} did not fire"
    else:
        assert alerts == []
