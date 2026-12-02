# Detection-as-Code Pipeline

12 detection rules written as version-controlled YAML, validated and unit-tested automatically on every commit (Git hook) and push (GitHub Actions).

## Layout
- `rules/` - 12 YAML rules, each mapped to a MITRE ATT&CK technique
- `detections/engine.py` - loads, validates and evaluates rules (single-match and threshold/window)
- `scripts/validate_rules.py` - rule linter (schema, severity, regex, duplicate IDs)
- `scripts/replay.py` - replays JSONL logs through the rules and reports which fired
- `tests/logs/attack/` - simulated attack logs (one or more events per rule)
- `tests/logs/benign/` - normal-activity log; must raise zero alerts (false-positive check)
- `.githooks/pre-commit`, `.github/workflows/ci.yml` - pipeline gates

## Use
```
pip install -r requirements.txt
python scripts/validate_rules.py
pytest
python scripts/replay.py tests/logs/attack/simulated_attacks.jsonl
python scripts/replay.py tests/logs/benign/normal_activity.jsonl --expect-none
git config core.hooksPath .githooks   # enable pre-commit gate
```

## Add a rule
Copy any file in `rules/`, give it a new `id`, add a case to `tests/logs/cases.json`, commit. The pipeline rejects invalid rules and failing tests.
