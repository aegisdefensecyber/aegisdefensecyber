#!/usr/bin/env python3
"""Run offline release checks; a green run is necessary, not sufficient for P0 closure."""
import json
import subprocess
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def main():
    checks = [
        ("regression", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]),
        ("data_validation", [sys.executable, "scripts/validate_data.py", "--strict"]),
        ("p0_05_publication_controls", [sys.executable, "-m", "unittest", "tests.test_p0_certification", "-k", "P0_05", "-v"]),
    ]
    results = {}
    for name, cmd in checks:
        results[name] = subprocess.run(cmd, cwd=ROOT).returncode
    print(json.dumps({"checks": results, "technical_checks_pass": all(v == 0 for v in results.values()),
                      "release_certified": False,
                      "required_manual_evidence": ["original CVE source verification",
                                                   "'Records pass validation' is a required check on main",
                                                   "one 7:00 AM and one 7:00 PM ET scheduled run with logs",
                                                   "owner release approval"],
                      "p0_05": "Automated Editorial Quality Assurance and Publication Controls (docs/PUBLISHING.md)",
                      "deferred": ["business mailing address", "Zoho operational testing"]}, indent=2))
    return int(any(results.values()))

if __name__ == "__main__":
    sys.exit(main())
