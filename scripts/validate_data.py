#!/usr/bin/env python3
"""Validate committed public data (CI gate).

    python scripts/validate_data.py                     # everything (pull requests, local checks)
    python scripts/validate_data.py --scope threatwatch # ThreatWatch + advisories data only
    python scripts/validate_data.py --scope global      # Global Intelligence only
    python scripts/validate_data.py --strict            # also fail on records the build would quarantine
                                                        # and on briefing problems

Without --strict (scheduled runs), a problem with an individual briefing is reported as a warning and
does not stop ThreatWatch from publishing (docs/PUBLISHING.md §3). Pull requests run with --strict.

Each scheduled workflow validates only the data it publishes, so a problem in one product (for
example an unapproved Global Intelligence draft on main) cannot stop the others from running.
Pull requests run the full check, so nothing invalid should reach main in the first place.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tw.common import DATA_DIR, REPO_ROOT, safe_url  # noqa: E402
from tw.validate import validate_brief, validate_month, validate_relationships  # noqa: E402
from tw.catalog import validate_record  # noqa: E402
from tw.detections import load_reviews  # noqa: E402
from tw.playbooks import load_playbooks, load_products  # noqa: E402
from tw import scoring  # noqa: E402

SIGNIFICANCE_PROBLEMS: list[str] = []  # filled by threatwatch_errors(); strict or active => errors
SCORING_ACTIVE = False


def threatwatch_errors() -> list[str]:
    errs = []
    rel = DATA_DIR / "relationships.json"
    errs += [f"relationships: {e}" for e in validate_relationships(json.loads(rel.read_text()))]
    latest = DATA_DIR / "latest.json"
    if latest.exists():
        lb = json.loads(latest.read_text())
        errs += [f"latest: {e}" for e in validate_brief(lb)]
        if "report" in lb:
            from tw.report import validate_report
            errs += [f"latest report: {e}" for e in validate_report(lb["report"])]
    from tw.report import M_SECTION_IDS, validate_report as _vr
    for p in sorted((DATA_DIR / "monthly").glob("20*.json")):
        md = json.loads(p.read_text())
        if "report" in md:
            errs += [f"monthly/{p.name} report: {e}" for e in _vr(md["report"], M_SECTION_IDS)]
    from tw.brief import safe_editorial
    for p in sorted((DATA_DIR / "editorial").glob("*.json")):
        try:
            if p.name.startswith("monthly-"):
                from tw.report import safe_report_editorial
                safe_report_editorial(json.loads(p.read_text()).get("report"), M_SECTION_IDS)
                continue
            safe_editorial(json.loads(p.read_text()))
        except (ValueError, TypeError, AttributeError) as exc:
            errs.append(f"editorial/{p.name}: {exc}")
    for p in sorted((DATA_DIR / "monthly").glob("????-??.json")):
        errs += [f"{p.name}: {e}" for e in validate_month(json.loads(p.read_text()))]
    global SCORING_ACTIVE
    SIGNIFICANCE_PROBLEMS.clear()
    scfg = None
    try:
        scfg = json.loads((DATA_DIR / "validation" / "scoring.json").read_text())
        cfg_errs = scoring.validate_config(scfg)
        errs += [f"scoring.json: {e}" for e in cfg_errs]
        if cfg_errs:
            scfg = None
    except (ValueError, FileNotFoundError) as exc:
        errs.append(f"scoring.json: {exc}")
    SCORING_ACTIVE = bool(scfg and scfg.get("status") == "active")
    tier_names = [t["name"] for t in (scfg or {}).get("tiers", [])]
    idx = DATA_DIR / "cves" / "index.json"
    if idx.exists():
        index = json.loads(idx.read_text())
        ids = {row[0] for row in index["items"]}
        files = {p.stem: p for p in (DATA_DIR / "cves").glob("[0-9][0-9][0-9][0-9]/CVE-*.json")}
        if ids != set(files):
            errs.append(f"cves: index has {len(ids)} ids but {len(files)} record files")
        from tw.catalog import findability_problems
        canaries = json.loads((DATA_DIR / "validation" / "search-canaries.json").read_text()).get("canaries") or []
        f_errs, f_warns = findability_problems(index["items"], index["fields"], canaries)
        errs += [f"cves: {e}" for e in f_errs]
        for w in f_warns:
            print(f"::warning::{w}")
        for p in files.values():
            rec = json.loads(p.read_text())
            errs += [f"cves: {e}" for e in validate_record(rec)]
            sig = rec.get("significance")
            if sig is not None and scfg:
                if sig.get("tier") not in tier_names:
                    SIGNIFICANCE_PROBLEMS.append(f"cves: {rec.get('cve')}: unknown significance tier {sig.get('tier')!r}")
                else:
                    SIGNIFICANCE_PROBLEMS.extend(f"cves: {e}" for e in scoring.invariant_errors(rec, sig, scfg))
    try:
        load_reviews(json.loads((DATA_DIR / "validation" / "reviews.json").read_text()))
    except (ValueError, FileNotFoundError) as exc:
        errs.append(f"reviews.json: {exc}")
    for name, loader, key in (("products.json", load_products, "products"), ("playbooks.json", load_playbooks, "playbooks")):
        try:
            loader(json.loads((DATA_DIR / "validation" / name).read_text()))
        except (ValueError, FileNotFoundError) as exc:
            errs.append(f"{name}: {exc}")
    cfg = json.loads((REPO_ROOT / "threatwatch" / "subscription-config.json").read_text())
    if set(cfg) - {"enabled", "signupUrl", "provider", "note", "emailField", "hiddenFields", "fromEmail", "fromName", "alertsOptIn",
                   "legalName", "postalAddress", "privacyUrl"}:
        errs.append("subscription-config.json contains unexpected keys (no secrets allowed)")
    import re as _re
    if cfg.get("emailField") is not None and not _re.fullmatch(r"[A-Za-z0-9_]{1,40}", str(cfg["emailField"])):
        errs.append("subscription-config.json: emailField must be a plain field name")
    if cfg.get("fromEmail") is not None and not _re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", str(cfg["fromEmail"])):
        errs.append("subscription-config.json: fromEmail is not a valid address")
    ao = cfg.get("alertsOptIn") or {}
    if set(ao) - {"field", "value", "note"} or not re.fullmatch(r"[A-Za-z0-9_]{0,40}", str(ao.get("field") or "")) \
            or not re.fullmatch(r"[A-Za-z0-9 _.-]{0,40}", str(ao.get("value") or "")):
        errs.append("subscription-config.json alertsOptIn must be {field, value, note} with safe names")
    for k, v in (cfg.get("hiddenFields") or {}).items():
        if not _re.fullmatch(r"[A-Za-z0-9_]{1,40}", k) or not isinstance(v, str) \
                or not _re.fullmatch(r"[A-Za-z0-9_.:\-]{0,200}", v):
            errs.append(f"subscription-config.json: hidden field {k!r} has an unsafe name or value")
    if cfg.get("enabled") and not safe_url(cfg.get("signupUrl")):
        errs.append("subscription enabled without an https signupUrl")
    if safe_url(cfg.get("signupUrl")):
        from urllib.parse import urlsplit
        host = urlsplit(cfg["signupUrl"]).netloc
        pages = [REPO_ROOT / "index.html", *sorted(REPO_ROOT.glob("*/index.html")), *sorted(REPO_ROOT.glob("*/*.html"))]
        for page in dict.fromkeys(pages):
            if not page.exists() or "/data/" in str(page) or "/email/" in str(page):
                continue
            txt = page.read_text()
            if 'id="subscribe-form"' in txt and f"https://{host}" not in txt.split("form-action", 1)[-1].split(">", 1)[0]:
                errs.append(f"{page.relative_to(REPO_ROOT)}: CSP form-action does not allow the signup host {host}")
    return errs


def briefing_problems(briefings_dir: Path | None = None) -> list[str]:
    """Per-briefing problems. Every briefing says who drafted it; from the gate date onward none reaches main
    still pending (it must be published after automated validation, or human-reviewed).

    These concern one briefing each, so scheduled runs report them as warnings and keep publishing; pull
    requests (--strict) treat them as errors so they are fixed before merge.
    """
    from publish_briefing import REVIEW_GATE_FROM, REVIEW_STATUSES
    out = []
    for p in sorted((briefings_dir or DATA_DIR / "briefings").glob("20*.json")):
        try:
            bf = json.loads(p.read_text())
        except ValueError as exc:
            out.append(f"briefings/{p.name}: not valid JSON ({exc})")
            continue
        rv = bf.get("review") or {}
        if not str(bf.get("draftedBy") or "").strip():
            out.append(f"briefings/{p.name}: draftedBy is required (disclose who or what drafted it)")
        if rv.get("status") not in REVIEW_STATUSES:
            out.append(f"briefings/{p.name}: review.status must be one of {REVIEW_STATUSES}")
        elif str(bf.get("date") or "") >= REVIEW_GATE_FROM and not (
                (rv.get("status") == "reviewed" and rv.get("by") and rv.get("at"))
                or (rv.get("status") == "automated" and rv.get("at"))):
            out.append(f"briefings/{p.name}: still pending; publish it with scripts/publish_briefing.py --auto "
                       "(automated validation) or record a review with scripts/approve_briefing.py")
    return out


def global_errors(strict: bool = False) -> list[str]:
    """Repository-wide Global Intelligence errors; with strict, also every record that would be quarantined."""
    from tw.global_intel import build as build_global
    return [f"global-intelligence: {e}" for e in build_global(REPO_ROOT, write=False, strict=strict)[1]]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate committed public data.")
    ap.add_argument("--scope", choices=("all", "threatwatch", "global"), default="all")
    ap.add_argument("--strict", action="store_true")
    args = ap.parse_args(argv)
    scope = args.scope
    errs = []
    if scope in ("all", "threatwatch"):
        errs += threatwatch_errors()
        for w in SIGNIFICANCE_PROBLEMS:
            if args.strict or SCORING_ACTIVE:
                errs.append(w)
            else:
                print(f"::warning::{w} (significance in shadow mode: not blocking)")
        for w in briefing_problems():
            if args.strict:
                errs.append(w)
            else:
                print(f"::warning::{w} (not blocking: other ThreatWatch data still publishes)")
    if scope in ("all", "global"):
        errs += global_errors(args.strict)
    for e in errs:
        print("ERROR:", e)
    print("OK" if not errs else f"{len(errs)} error(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
