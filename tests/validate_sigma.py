#!/usr/bin/env python3
"""
SOC Detection Rules — Sigma Rule Validator & Tester
Author: Lookup World SOC Lab
Usage:
    python tests/validate_sigma.py              # Validate all sigma rules
    python tests/validate_sigma.py --rule <path> # Validate single rule
"""

import os
import sys
import yaml
import argparse
import json
from pathlib import Path
from datetime import datetime

REQUIRED_FIELDS = ["title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "level"]
VALID_LEVELS = ["informational", "low", "medium", "high", "critical"]
VALID_STATUSES = ["stable", "test", "experimental", "deprecated"]
VALID_TACTICS = [
    "attack.initial_access", "attack.execution", "attack.persistence",
    "attack.privilege_escalation", "attack.defense_evasion", "attack.credential_access",
    "attack.discovery", "attack.lateral_movement", "attack.collection",
    "attack.command_and_control", "attack.exfiltration", "attack.impact"
]


def validate_rule(filepath: str) -> dict:
    """Validate a single Sigma rule YAML file."""
    result = {
        "file": filepath,
        "valid": True,
        "errors": [],
        "warnings": [],
        "info": {}
    }

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
    except yaml.YAMLError as e:
        result["valid"] = False
        result["errors"].append(f"YAML parse error: {e}")
        return result
    except Exception as e:
        result["valid"] = False
        result["errors"].append(f"File read error: {e}")
        return result

    if not isinstance(rule, dict):
        result["valid"] = False
        result["errors"].append("Rule must be a YAML dictionary")
        return result

    # Check required fields
    for field in REQUIRED_FIELDS:
        if field not in rule:
            result["valid"] = False
            result["errors"].append(f"Missing required field: '{field}'")

    # Validate level
    if "level" in rule and rule["level"] not in VALID_LEVELS:
        result["valid"] = False
        result["errors"].append(f"Invalid level '{rule['level']}'. Must be one of: {VALID_LEVELS}")

    # Validate status
    if "status" in rule and rule["status"] not in VALID_STATUSES:
        result["warnings"].append(f"Unusual status '{rule['status']}'. Common values: {VALID_STATUSES}")

    # Validate tags (ATT&CK mapping)
    if "tags" in rule:
        has_tactic = any(tag in VALID_TACTICS for tag in rule["tags"])
        has_technique = any(tag.startswith("attack.t") and len(tag) > 9 for tag in rule["tags"])
        if not has_tactic:
            result["warnings"].append("No ATT&CK tactic tag found (e.g. attack.execution)")
        if not has_technique:
            result["warnings"].append("No ATT&CK technique tag found (e.g. attack.t1059)")

    # Check detection logic
    if "detection" in rule:
        detection = rule["detection"]
        if "condition" not in detection:
            result["valid"] = False
            result["errors"].append("Detection block missing 'condition' field")

    # Check falsepositives
    if "falsepositives" not in rule:
        result["warnings"].append("No falsepositives documented")

    # Collect info
    if result["valid"]:
        result["info"] = {
            "title": rule.get("title", "N/A"),
            "id": rule.get("id", "N/A"),
            "level": rule.get("level", "N/A"),
            "status": rule.get("status", "N/A"),
            "tactics": [t for t in rule.get("tags", []) if not t.startswith("attack.t") or len(t) <= 9],
            "techniques": [t for t in rule.get("tags", []) if t.startswith("attack.t") and len(t) > 9]
        }

    return result


def validate_all_rules(rules_dir: str) -> list:
    """Validate all Sigma YAML rules in directory tree."""
    results = []
    rules_path = Path(rules_dir)

    if not rules_path.exists():
        print(f"[ERROR] Directory not found: {rules_dir}")
        return results

    yaml_files = list(rules_path.rglob("*.yml")) + list(rules_path.rglob("*.yaml"))

    if not yaml_files:
        print(f"[WARN] No YAML files found in {rules_dir}")
        return results

    for filepath in sorted(yaml_files):
        result = validate_rule(str(filepath))
        results.append(result)

    return results


def print_report(results: list):
    """Print validation report to console."""
    total = len(results)
    passed = sum(1 for r in results if r["valid"])
    failed = total - passed

    print("\n" + "=" * 60)
    print("  SIGMA RULE VALIDATION REPORT")
    print(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    for result in results:
        status = "✅ PASS" if result["valid"] else "❌ FAIL"
        filename = Path(result["file"]).name
        print(f"\n{status}  {filename}")

        if result["info"]:
            print(f"       Title   : {result['info'].get('title', 'N/A')}")
            print(f"       Level   : {result['info'].get('level', 'N/A').upper()}")
            print(f"       Tactics : {', '.join(result['info'].get('tactics', []))}")
            print(f"       Techniques: {', '.join(result['info'].get('techniques', []))}")

        for err in result["errors"]:
            print(f"       [ERROR]   {err}")

        for warn in result["warnings"]:
            print(f"       [WARN]    {warn}")

    print("\n" + "=" * 60)
    print(f"  Total: {total} | Passed: {passed} | Failed: {failed}")
    print("=" * 60 + "\n")

    return failed == 0


def save_json_report(results: list, output_path: str):
    """Save results as JSON for CI/CD pipelines."""
    report = {
        "generated": datetime.now().isoformat(),
        "summary": {
            "total": len(results),
            "passed": sum(1 for r in results if r["valid"]),
            "failed": sum(1 for r in results if not r["valid"])
        },
        "results": results
    }
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[INFO] JSON report saved: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Sigma Rule Validator — SOC Detection Rules Library")
    parser.add_argument("--rule", help="Path to single Sigma rule YAML file")
    parser.add_argument("--dir", default="sigma/rules", help="Directory to scan (default: sigma/rules)")
    parser.add_argument("--json", help="Output path for JSON report")
    args = parser.parse_args()

    if args.rule:
        result = validate_rule(args.rule)
        results = [result]
    else:
        results = validate_all_rules(args.dir)

    success = print_report(results)

    if args.json:
        save_json_report(results, args.json)

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
