"""Compare two local evaluation summaries against a trusted release policy."""

import argparse
import json
import re
from pathlib import Path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", value):
        raise ValueError("invalid identifier")
    return value


def read(path, fields):
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("input exceeds 64 KiB")
    obj = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(obj, dict) or set(obj) != fields:
        raise ValueError("unexpected or missing fields")
    identifier(obj["suite"])
    return obj


def evaluate(policy, baseline, candidate):
    required = policy["required"]
    if not isinstance(required, list) or not required:
        raise ValueError("expected required checks")
    checks = {identifier(item) for item in required}
    if len(checks) != len(required):
        raise ValueError("duplicate required check")
    for report in (baseline, candidate):
        identifier(report["target"])
        if report["suite"] != policy["suite"]:
            raise ValueError("suite mismatch")
        results = report["results"]
        if not isinstance(results, dict) or results.keys() - checks:
            raise ValueError("unexpected results")
        if any(value not in ("pass", "fail", "skip", "error") for value in results.values()):
            raise ValueError("invalid outcome")

    changes = []
    blocked = False
    for check in sorted(checks):
        before = baseline["results"].get(check, "missing")
        after = candidate["results"].get(check, "missing")
        blocked |= after != "pass"
        if before != after or after != "pass":
            changes.append({"check": check, "before": before, "after": after})
    return {
        "suite": policy["suite"],
        "baseline": baseline["target"],
        "candidate": candidate["target"],
        "decision": "block" if blocked else "pass",
        "changes_or_failures": changes,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "baseline", "candidate"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    fields = {"suite", "target", "results"}
    try:
        result = evaluate(
            read(args.policy, {"suite", "required"}),
            read(args.baseline, fields),
            read(args.candidate, fields),
        )
    except (ValueError, OSError, RecursionError):
        print(
            json.dumps({"decision": "error", "reason": "invalid, incompatible or unreadable input"})
        )
        return 2
    print(json.dumps(result, indent=2))
    return int(result["decision"] == "block")


if __name__ == "__main__":
    raise SystemExit(main())
