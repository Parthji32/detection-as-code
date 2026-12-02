"""Tiny detection engine: loads YAML rules and evaluates them against log lines."""
import re
from collections import defaultdict, deque
from pathlib import Path

import yaml

REQUIRED = ["id", "title", "severity", "logsource", "mitre_attack", "detection"]
SEVERITIES = {"low", "medium", "high", "critical"}


def load_rules(path="rules"):
    rules = []
    for f in sorted(Path(path).glob("*.yml")):
        rule = yaml.safe_load(f.read_text(encoding="utf-8"))
        rule["_file"] = f.name
        rules.append(rule)
    return rules


def validate_rule(rule):
    errors = []
    for k in REQUIRED:
        if k not in rule:
            errors.append(f"missing field: {k}")
    if rule.get("severity") not in SEVERITIES:
        errors.append(f"bad severity: {rule.get('severity')}")
    det = rule.get("detection", {})
    try:
        re.compile(det.get("pattern", ""))
    except re.error as e:
        errors.append(f"invalid regex: {e}")
    if det.get("mode") not in ("single", "threshold"):
        errors.append("detection.mode must be single or threshold")
    if det.get("mode") == "threshold" and not (det.get("count", 0) > 1 and det.get("window_seconds", 0) > 0):
        errors.append("threshold rules need count>1 and window_seconds>0")
    return errors


def evaluate(rules, events):
    """events: list of dicts {ts:int seconds, source:str, line:str}. Returns alerts."""
    alerts = []
    windows = defaultdict(deque)
    for ev in events:
        for r in rules:
            d = r["detection"]
            if ev.get("source") != r["logsource"]:
                continue
            if not re.search(d["pattern"], ev["line"]):
                continue
            if d["mode"] == "single":
                alerts.append({"rule": r["id"], "title": r["title"], "severity": r["severity"], "ts": ev["ts"], "line": ev["line"]})
            else:
                q = windows[r["id"]]
                q.append(ev["ts"])
                while q and ev["ts"] - q[0] > d["window_seconds"]:
                    q.popleft()
                if len(q) >= d["count"]:
                    alerts.append({"rule": r["id"], "title": r["title"], "severity": r["severity"], "ts": ev["ts"], "line": f"{len(q)} matches in {d['window_seconds']}s"})
                    q.clear()
    return alerts
