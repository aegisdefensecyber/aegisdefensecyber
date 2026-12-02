#!/usr/bin/env python3
"""Build the public Global Threat Intelligence data from the editorial records.

    python scripts/build_global.py                    # validate + write global-intelligence/data/*.json
    python scripts/build_global.py --check            # validate only
    python scripts/build_global.py --check --strict   # also fail on any quarantined record (pull requests)

A record that fails validation is quarantined (left out, or its last good public version kept) and
reported as a warning with the reason; every other record still publishes. Only a repository-wide error
(invalid source registry, demo records mixed with live ones) blocks the build and leaves the previously
published data untouched.
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw.global_intel import build  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="validate only; do not write")
    ap.add_argument("--strict", action="store_true", help="treat quarantined records as errors")
    args = ap.parse_args()
    quarantine: list[dict] = []
    outputs, errs = build(ROOT, write=not args.check, strict=args.strict, quarantine=quarantine)
    lines = []
    for q in quarantine:
        what = "kept its last good public version" if q["kept_last_good"] else "left out of the public data"
        msg = "; ".join(q["errors"])
        if not args.strict:
            print(f"::warning file=global-intelligence/editorial/records/{q['file']}::Quarantined {q['id']} "
                  f"({what}; other records published): {msg}")
        lines.append(f"- `{q['id']}` {what}: {msg}")
    if lines and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write("### Global Intelligence quarantine\n\nFix each record file and push; it is retried on the "
                     "next build.\n\n" + "\n".join(lines) + "\n\n")
    if errs:
        print("GLOBAL INTELLIGENCE BUILD BLOCKED (published data unchanged):", file=sys.stderr)
        for e in errs:
            print("  -", e, file=sys.stderr)
        return 1
    s = outputs["executive-summary.json"]
    print(f"OK: {s['counts']['active']} active, {s['counts']['historical']} historical, "
          f"{s['counts']['signals']} signals; summary {s['word_count']} words"
          + (f"; {len(quarantine)} quarantined" if quarantine else "")
          + (" [DEMONSTRATION DATA]" if outputs["last-updated.json"]["demo"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
