#!/usr/bin/env python3
"""Publish Global Intelligence drafts automatically once they pass automated quality validation.

    python scripts/autopublish_global.py            # publish every draft that passes; quarantine the rest
    python scripts/autopublish_global.py --dry-run  # report only, change nothing
    python scripts/autopublish_global.py --dry-run --strict   # pull requests: fail if any draft would be quarantined

Runs in the Global Intelligence workflow before the public build (docs/PUBLISHING.md). For each draft
(publication_status collected / analyzed / verification_pending / approved) it:
  1. sets it to published with the publication time, a fresh update history and an automated_validation
     stamp (human editorial approval stays optional; a recorded approval is kept);
  2. validates it with every editorial rule, including the automated checks for AI-generated records
     (ai_generated disclosure, two independent sources per confirmed fact, attributed claims) and the
     commentary-source rule;
  3. keeps it only if it passes. A draft that fails is left untouched as a draft (quarantined) and listed
     with the reason, so it can be fixed and is retried on the next run. It never blocks other records.
Finally the whole build is run; if it reports a repository-wide error, every change is rolled back.
Exit code is 0 even when drafts are quarantined (the workflow reports them); 1 only on a repository-wide
error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from tw.global_intel import (RecordError, build, load_source_registry, perspective_violations,  # noqa: E402
                             validate_record)

PENDING = {"collected", "analyzed", "verification_pending", "approved"}


def promote(raw: dict, now: str) -> dict:
    r = dict(raw)
    human = bool(r.get("approved_by") and r.get("approved_at"))
    summary = (f"Published after editorial review by {r['approved_by']}." if human else
               "Published automatically after passing automated quality validation "
               "(AI-generated; not reviewed by a person).")
    r.update(publication_status="published", published_at=now, last_verified=now, last_substantive_update=now,
             update_history=[{"date": now, "type": "published", "summary": summary}],
             automated_validation={"passed_at": now, "checks": "global-intel-v1"})
    return r


def run(root: Path, now: datetime | None = None, dry_run: bool = False) -> tuple[list[str], list[dict], list[str]]:
    """Returns (published ids, quarantined [{id, file, errors}], repository-wide errors)."""
    now_s = (now or datetime.now(timezone.utc)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    rec_dir = root / "global-intelligence" / "editorial" / "records"
    registry, reg_errs = load_source_registry(root)
    if reg_errs:
        return [], [], reg_errs
    published, quarantined, backup = [], [], {}
    for p in sorted(rec_dir.glob("*.json")):
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except ValueError as exc:
            quarantined.append({"id": p.stem, "file": p.name, "errors": [f"not valid JSON: {exc}"]})
            continue
        if not isinstance(raw, dict) or raw.get("publication_status") not in PENDING or raw.get("demo"):
            continue
        cand = promote(raw, now_s)
        try:
            rec = validate_record(cand)
            problems = perspective_violations(rec, registry)
            if p.stem != rec["id"]:
                problems.append(f"file name must be {rec['id']}.json")
        except RecordError as exc:
            problems = [str(exc)]
        if problems:
            quarantined.append({"id": raw.get("id") or p.stem, "file": p.name, "errors": problems})
            continue
        published.append(rec["id"])
        if not dry_run:
            backup[p] = p.read_text(encoding="utf-8")
            p.write_text(json.dumps(cand, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if published and not dry_run:
        _, errs = build(root, now, write=False)
        if errs:
            for p, text in backup.items():
                p.write_text(text, encoding="utf-8")
            return [], quarantined, errs
    return published, quarantined, []


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any draft fails validation")
    a = ap.parse_args(argv)
    published, quarantined, errs = run(ROOT, dry_run=a.dry_run)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    lines = []
    for rid in published:
        print(f"{'Would publish' if a.dry_run else 'Published'} {rid}")
        lines.append(f"- Published `{rid}` (automated validation passed)")
    for q in quarantined:
        msg = "; ".join(q["errors"])
        # ::warning:: makes the reason visible on the run page without failing the workflow.
        print(f"::warning file=global-intelligence/editorial/records/{q['file']}::Quarantined draft {q['id']} "
              f"(not published, other records unaffected): {msg}")
        lines.append(f"- Quarantined `{q['id']}`: {msg}  \n  Fix the record file and push; it is retried on the next run.")
    for e in errs:
        print(f"::error::Auto-publish rolled back (repository-wide problem): {e}")
        lines.append(f"- **Rolled back:** {e}")
    print(f"{len(published)} published, {len(quarantined)} quarantined.")
    if summary and lines:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### Global Intelligence auto-publish\n\n" + "\n".join(lines) + "\n\n")
    return 1 if errs or (a.strict and quarantined) else 0


if __name__ == "__main__":
    sys.exit(main())
