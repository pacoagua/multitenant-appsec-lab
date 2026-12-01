#!/usr/bin/env python3
"""Normalize severity in a SARIF file and fail the build on high-severity results.

Scanners disagree on severity: Semgrep emits ERROR/WARNING/INFO, gitleaks emits no
level at all, and GitHub code scanning only shows Critical/High/Medium/Low when a rule
carries a numeric `security-severity` property. This script makes one policy the
single source of truth for both the code-scanning UI and the build gate:

  * SARIF level error -> 8.0 (High), warning -> 5.0 (Medium), note -> 2.0 (Low)
  * --floor N raises every rule to at least N (used for gitleaks: every secret is >= High)
  * rules tagged with a CWE in ELEVATED_CWES are raised to at least 8.0 (High), because
    vendor severity for these classes is often "medium/audit" while the impact in a
    multi-tenant SaaS is cross-tenant data exposure
  * exit 1 if any result scores >= --threshold (default 7.0, i.e. High or Critical)

Usage: sarif_gate.py IN.sarif [--out OUT.sarif] [--threshold 7.0] [--floor 0] [--report-only]
"""
import argparse
import json
import re
import sys

LEVEL_SCORES = {"error": 8.0, "warning": 5.0, "note": 2.0, "none": 0.0}

# Classes that are always release-blocking for this service.
ELEVATED_CWES = {
    "CWE-89",   # SQL injection
    "CWE-78",   # OS command injection
    "CWE-502",  # unsafe deserialization
    "CWE-639",  # authorization bypass through user-controlled key (IDOR)
    "CWE-798",  # hard-coded credentials
    "CWE-918",  # SSRF
}

CWE_RE = re.compile(r"CWE-\d+")


def label(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def rule_score(rule: dict, floor: float) -> float:
    level = rule.get("defaultConfiguration", {}).get("level", "warning")
    score = LEVEL_SCORES.get(level, 5.0)
    props = rule.get("properties", {})
    existing = props.get("security-severity")
    if existing is not None:
        score = max(score, float(existing))
    cwes = set(CWE_RE.findall(" ".join(map(str, props.get("tags", [])))))
    if cwes & ELEVATED_CWES:
        score = max(score, 8.0)
    return max(score, floor)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sarif")
    ap.add_argument("--out", help="write the annotated SARIF here (default: overwrite input)")
    ap.add_argument("--threshold", type=float, default=7.0)
    ap.add_argument("--floor", type=float, default=0.0)
    ap.add_argument("--report-only", action="store_true", help="annotate and print, but never fail")
    args = ap.parse_args()

    with open(args.sarif, encoding="utf-8") as fh:
        sarif = json.load(fh)

    blocking = []
    total = 0
    for run in sarif.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool = driver.get("name", "scanner")
        scores = {}
        for rule in driver.get("rules", []):
            score = rule_score(rule, args.floor)
            scores[rule["id"]] = score
            rule.setdefault("properties", {})["security-severity"] = f"{score:.1f}"
        for result in run.get("results", []):
            total += 1
            score = scores.get(result.get("ruleId"), max(args.floor, 5.0))
            if score >= args.threshold:
                loc = result.get("locations", [{}])[0].get("physicalLocation", {})
                path = loc.get("artifactLocation", {}).get("uri", "?")
                line = loc.get("region", {}).get("startLine", "?")
                blocking.append((label(score), score, tool, result.get("ruleId"), f"{path}:{line}"))

    with open(args.out or args.sarif, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh)

    print(f"{total} finding(s); {len(blocking)} at or above {args.threshold} ({label(args.threshold)}).")
    kind = "warning" if args.report_only else "error"
    for sev, score, tool, rule_id, where in sorted(blocking, key=lambda b: -b[1]):
        path, _, line = where.rpartition(":")
        print(f"::{kind} file={path},line={line}::[{sev} {score:.1f}] {tool} {rule_id}")
    return 1 if blocking and not args.report_only else 0


if __name__ == "__main__":
    sys.exit(main())
