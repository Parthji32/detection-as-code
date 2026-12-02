"""Lint all rules. Exit 1 on any error (used by CI and the pre-commit hook)."""
import sys
sys.path.insert(0, ".")
from detections.engine import load_rules, validate_rule

bad = 0
ids = set()
for r in load_rules("rules"):
    errs = validate_rule(r)
    if r.get("id") in ids:
        errs.append("duplicate id")
    ids.add(r.get("id"))
    if errs:
        bad += 1
        print(f"FAIL {r['_file']}: {'; '.join(errs)}")
    else:
        print(f"OK   {r['_file']} ({r['severity']}, {r['mitre_attack']})")
print(f"{len(ids)} rules, {bad} failing")
sys.exit(1 if bad else 0)
