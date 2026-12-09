#!/usr/bin/env python3
"""Build the cyber incident history and its CVE / weakness-type / product correlation.

    python scripts/build_incidents.py                 # fetch every source (GitHub Actions)
    python scripts/build_incidents.py --src DIR       # read source files from DIR instead of fetching
    python scripts/build_incidents.py --only vcdb,news

Writes threatwatch/data/incidents/ (see docs/INCIDENT_HISTORY.md). A failing source keeps its last good records
and is reported in index.json → sources; it never blocks the others. Files are rewritten only when their content
changes. Exit code 1 only on a repository-wide fault (nothing could be loaded at all).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tw import incidents as I  # noqa: E402
from tw.common import REPO_ROOT, SourceError, fetch_json, fetch_text, iso, now_utc, read_json  # noqa: E402
from tw.report import CWE_KIND  # noqa: E402

OUT = Path(os.environ.get("TW_INCIDENTS_DIR") or REPO_ROOT / "threatwatch" / "data" / "incidents")
DATA = REPO_ROOT / "threatwatch" / "data"
ACCUMULATE = {"news", "ransomware_live"}          # keep earlier records; feeds only show recent items
ALL_SOURCES = ["vcdb", "ransomwatch", "ransomware_live", "eurepoc", "csis", "attack", "news", "imports"]
RL_BACKFILL_FROM = os.environ.get("TW_RL_BACKFILL_FROM", "2025-01")
RL_MONTHS_PER_RUN = int(os.environ.get("TW_RL_MONTHS_PER_RUN", "6"))
NEWS_DAYS = 30

CWE_EXTRA = {
    "CWE-20": "improper input validation", "CWE-74": "injection", "CWE-88": "argument injection",
    "CWE-98": "PHP file inclusion", "CWE-134": "format string", "CWE-191": "integer underflow",
    "CWE-193": "off-by-one", "CWE-250": "unnecessary privileges", "CWE-276": "incorrect default permissions",
    "CWE-281": "permission preservation", "CWE-294": "authentication bypass by capture-replay",
    "CWE-307": "excessive authentication attempts", "CWE-312": "cleartext storage of sensitive data",
    "CWE-319": "cleartext transmission", "CWE-345": "insufficient verification of data authenticity",
    "CWE-347": "improper signature verification", "CWE-362": "race condition", "CWE-367": "TOCTOU race condition",
    "CWE-384": "session fixation", "CWE-401": "memory leak", "CWE-426": "untrusted search path",
    "CWE-427": "uncontrolled search path", "CWE-444": "HTTP request smuggling", "CWE-521": "weak password requirements",
    "CWE-522": "insufficiently protected credentials", "CWE-532": "sensitive data in logs",
    "CWE-613": "insufficient session expiration", "CWE-620": "unverified password change",
    "CWE-640": "weak password recovery", "CWE-668": "exposure of resource to wrong sphere",
    "CWE-693": "protection mechanism failure", "CWE-704": "incorrect type conversion",
    "CWE-732": "incorrect permission assignment", "CWE-754": "improper check for unusual conditions",
    "CWE-755": "improper exception handling", "CWE-824": "uninitialized pointer access",
    "CWE-829": "untrusted functionality inclusion", "CWE-835": "infinite loop", "CWE-1021": "clickjacking",
    "CWE-1188": "insecure default initialization", "CWE-1321": "prototype pollution", "CWE-15": "external config control",
    "CWE-269": "privilege escalation", "CWE-916": "weak password hashing", "CWE-327": "broken cryptography",
    "CWE-295": "improper certificate validation", "CWE-305": "authentication bypass by primary weakness",
    "CWE-924": "improper message integrity", "CWE-1284": "improper quantity validation",
}


def _read_src(src: Path | None, name: str, binary: bool = False):
    if not src:
        return None
    p = src / name
    if not p.exists():
        return None
    return p.read_bytes() if binary else p.read_text(encoding="utf-8", errors="replace")


def _fetch_bytes(url: str) -> bytes:
    import urllib.request
    from tw.common import USER_AGENT
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as r:
        return r.read(300 * 1024 * 1024)


def load_previous() -> dict[str, list[dict]]:
    prev: dict[str, list[dict]] = {}
    for f in sorted((OUT / "events").glob("*.json")):
        doc = read_json(f, {}) or {}
        for r in doc.get("incidents", []):
            for d in r.get("_raw_datasets") or r.get("datasets", []):
                prev.setdefault(d, []).append(r)
    return prev


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", type=Path, help="read source files from this directory instead of fetching")
    ap.add_argument("--only", help="comma-separated subset of sources: " + ",".join(ALL_SOURCES))
    args = ap.parse_args()
    only = set((args.only or ",".join(ALL_SOURCES)).split(","))
    offline = args.src is not None
    now = now_utc()
    today = now.date()
    OUT.mkdir(parents=True, exist_ok=True)
    state = read_json(OUT / "state.json", {}) or {}
    old_index = read_json(OUT / "index.json", {}) or {}
    old_health = {s["id"]: s for s in old_index.get("sources", [])}
    prev = load_previous()
    health: list[dict] = []
    fresh: dict[str, list[dict]] = {}

    entities = read_json(DATA / "hunt" / "entities.json", {}) or {}
    groups = [(g[0], g[1], g[2]) for g in entities.get("groups", []) if isinstance(g, list) and len(g) >= 3]
    attack_intel = (read_json(DATA / "validation" / "intel-attack.json", {}) or {}).get("data", {})

    def run(key: str, label: str, fn) -> None:
        if key not in only:
            health.append({**old_health.get(key, {"id": key, "name": label}), "status": "skipped"})
            return
        try:
            recs = fn()
            fresh[key] = recs
            health.append({"id": key, "name": label, "status": "ok", "count": len(recs), "lastSuccess": iso(now)})
        except Exception as exc:  # noqa: BLE001 - every source is isolated
            kept = len(prev.get(key, []))
            last = old_health.get(key, {}).get("lastSuccess")
            health.append({"id": key, "name": label, "status": "stale" if kept else "failed", "count": kept,
                           "lastSuccess": last, "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
            print(f"::warning title=Incident source {key}::{type(exc).__name__}: {str(exc)[:300]}")

    # --- static datasets (replaced when the fetch succeeds)
    def vcdb():
        raw = _read_src(args.src, "vcdb.json.zip", binary=True) if offline else _fetch_bytes(I.VCDB_URL)
        if raw is None:
            js = _read_src(args.src, "vcdb.json")
            if js is None:
                raise SourceError("vcdb source file not found")
            return I.collect_vcdb(raw_json=json.loads(js))
        return I.collect_vcdb(raw_zip=raw)
    run("vcdb", "VERIS Community Database (VCDB)", vcdb)

    rw_posts: list = []

    def ransomwatch():
        nonlocal rw_posts
        txt = _read_src(args.src, "ransomwatch.json") if offline else fetch_text(I.RANSOMWATCH_URL)
        if txt is None:
            raise SourceError("ransomwatch source file not found")
        rw_posts = json.loads(txt)
        return I.collect_ransomwatch(rw_posts)
    run("ransomwatch", "ransomwatch leak-site archive (2020-2025)", ransomwatch)

    def ransomware_live():
        out = []
        if offline:
            for f in sorted(args.src.glob("rl-*.json")):
                data = json.loads(f.read_text())
                rows = data if isinstance(data, list) else data.get("victims") or data.get("data") or []
                conv = I.rl_attack if "attack" in f.name else I.rl_victim
                out += [r for r in (conv(x) for x in rows if isinstance(x, dict)) if r]
            if not out:
                raise SourceError("no rl-*.json files")
            return out
        done = set(state.get("rlMonthsDone", []))
        months = []
        cur = date(today.year, today.month, 1)
        months.append(cur.strftime("%Y-%m"))
        months.append((cur - timedelta(days=1)).strftime("%Y-%m"))
        m = cur
        start = date.fromisoformat(RL_BACKFILL_FROM + "-01")
        back = []
        while m > start:
            m = (m - timedelta(days=1)).replace(day=1)
            if m.strftime("%Y-%m") not in done:
                back.append(m.strftime("%Y-%m"))
        months += back[:RL_MONTHS_PER_RUN]
        for ym in dict.fromkeys(months):
            y, mo = ym.split("-")
            rows = fetch_json(f"{I.RL_API}/victims/{y}/{int(mo)}", retries=2)
            rows = rows if isinstance(rows, list) else (rows or {}).get("victims", [])
            out += [r for r in (I.rl_victim(x) for x in rows if isinstance(x, dict)) if r]
            if ym < cur.strftime("%Y-%m") and ym != months[1]:
                done.add(ym)
        try:
            atk = fetch_json(f"{I.RL_API}/recentcyberattacks", retries=2)
            atk = atk if isinstance(atk, list) else (atk or {}).get("data", [])
            out += [r for r in (I.rl_attack(x) for x in atk if isinstance(x, dict)) if r]
        except SourceError as exc:
            print(f"::warning title=ransomware.live cyberattacks::{exc}")
        state["rlMonthsDone"] = sorted(done)
        return out
    run("ransomware_live", "Ransomware.live (victims + press-reported attacks)", ransomware_live)

    def eurepoc():
        if offline:
            txt = _read_src(args.src, "eurepoc.csv")
            if txt is None:
                raise SourceError("eurepoc.csv not found")
            return I.collect_eurepoc(txt)
        meta = fetch_json(I.EUREPOC_API)
        files = meta.get("files") or []
        pick = None
        for f in files:
            k = str(f.get("key") or f.get("filename") or "")
            if k.lower().endswith(".csv") and "global" in k.lower() and "receiver" not in k.lower() \
                    and "attribution" not in k.lower():
                pick = f
                break
        pick = pick or next((f for f in files if str(f.get("key", "")).lower().endswith(".csv")), None)
        if not pick:
            raise SourceError("EuRepoC Zenodo record has no CSV file")
        url = (pick.get("links") or {}).get("self") or (pick.get("links") or {}).get("download")
        state["eurepocVersion"] = meta.get("metadata", {}).get("version") or meta.get("id")
        return I.collect_eurepoc(fetch_text(url))
    run("eurepoc", "European Repository of Cyber Incidents (EuRepoC)", eurepoc)

    actors = I.ActorIndex(groups, extra=sorted({p.get("group_name") for p in rw_posts if isinstance(p, dict)}
                                               | {r.get("actor") for r in prev.get("ransomware_live", [])
                                                  if r.get("actor")} - {None}))

    def csis():
        page = _read_src(args.src, "csis.html") if offline else fetch_text(I.CSIS_URL)
        if page is None:
            raise SourceError("csis.html not found")
        return I.collect_csis(page, actors)
    run("csis", "CSIS Significant Cyber Incidents", csis)

    def attack():
        txt = _read_src(args.src, "enterprise-attack.json") if offline else fetch_text(I.ATTACK_URL)
        if txt is None:
            raise SourceError("enterprise-attack.json not found")
        return I.collect_attack(json.loads(txt), attack_intel)
    run("attack", "MITRE ATT&CK campaigns", attack)

    feeds_cfg = read_json(OUT / "feeds.json", {}) or {}
    feed_health = []

    def news():
        out = []
        ok = 0
        for f in feeds_cfg.get("feeds", []):
            try:
                if offline:
                    txt = _read_src(args.src, f"feed-{f['id']}.xml")
                    if txt is None:
                        continue
                else:
                    txt = fetch_text(f["url"], retries=2, timeout=40,
                                     headers={"Accept": "application/rss+xml, application/atom+xml, text/xml"})
                items = I.parse_feed(txt)
                recs = [r for r in (I.news_item(f, it, actors) for it in items) if r]
                out += recs
                ok += 1
                feed_health.append({"id": f["id"], "status": "ok", "items": len(items), "events": len(recs)})
            except Exception as exc:  # noqa: BLE001
                feed_health.append({"id": f["id"], "status": "failed", "error": f"{type(exc).__name__}: "
                                                                               f"{str(exc)[:160]}"})
        if not ok:
            raise SourceError("no news feed could be read")
        return out
    run("news", "Cyber news, government and vendor feeds", news)

    def imports():
        out = []
        d = OUT / "imports"
        for f in sorted([*d.glob("*.csv"), *d.glob("*.json")]) if d.exists() else []:
            out += I.collect_import(f.stem, f.read_text(encoding="utf-8-sig", errors="replace"),
                                    "json" if f.suffix == ".json" else "csv")
        return out
    run("imports", "Analyst imports (CSV / JSON)", imports)

    # --- merge: fresh replaces previous per dataset; accumulating datasets union by id
    merged: list[dict] = []
    for key in ALL_SOURCES:
        ds = "import" if key == "imports" else key
        old = prev.get(ds, [])
        if key in fresh:
            if key in ACCUMULATE:
                by_id = {r["id"]: r for r in old if ds in (r.get("_raw_datasets") or r.get("datasets", []))}
                by_id.update({r["id"]: r for r in fresh[key]})
                merged += list(by_id.values())
            else:
                merged += fresh[key]
        else:
            merged += old
    for r in merged:
        r.pop("_raw_datasets", None)
    raw_count = len(merged)
    # keep each record's own dataset so a later partial failure can be restored exactly
    for r in merged:
        r["_raw_datasets"] = list(r.get("datasets", []))
    incidents = I.dedupe(merged)
    if not incidents:
        print("::error::No incidents could be loaded from any source; nothing written.")
        return 1

    # --- write year shards
    by_year: dict[str, list[dict]] = {}
    for r in incidents:
        by_year.setdefault(r["date"][:4], []).append(r)
    changed = 0
    written = set()
    for y, rows in by_year.items():
        rows.sort(key=lambda r: (r["date"], r["id"]), reverse=True)
        changed += _write_if_changed(OUT / "events" / f"{y}.json", {"schemaVersion": I.SCHEMA_VERSION, "year": y,
                                                                   "count": len(rows), "incidents": rows})
        written.add(f"{y}.json")
    for f in (OUT / "events").glob("*.json"):
        if f.name not in written:
            f.unlink()
            changed += 1
    public = [{k: v for k, v in r.items() if not k.startswith("_")} for r in incidents]

    # --- recent news-derived items (for the Global Intelligence source scan)
    cut = (today - timedelta(days=NEWS_DAYS)).isoformat()
    recent = sorted((r for r in public if "news" in r.get("datasets", []) and r["date"] >= cut),
                    key=lambda r: r["date"], reverse=True)
    changed += _write_if_changed(OUT / "news-latest.json", {
        "schemaVersion": I.SCHEMA_VERSION, "days": NEWS_DAYS,
        "note": "Automatically collected from news, government and vendor feeds. Status 'reported': not verified. "
                "Use as leads for the curated AEGIS cyber-event log; never publish as confirmed without the "
                "editorial checks in docs/GLOBAL_INTELLIGENCE.md.",
        "feeds": feed_health or (old_index.get("feeds") or []), "count": len(recent), "incidents": recent})

    # --- correlation
    catalog = I.catalog_from_repo(DATA / "cves", DATA / "cves" / "epss.json")
    cwe_names = {**CWE_EXTRA, **CWE_KIND}
    corr = I.Correlator(catalog, cwe_names).build(public, attack_intel, today)
    meta = {"schemaVersion": I.SCHEMA_VERSION, "catalogCves": len(catalog),
            "note": "Correlation joins incidents to CVEs named in incident records (VCDB, EuRepoC, ATT&CK, CSIS "
                    "text, news), CISA KEV listings and MITRE ATT&CK citations. Weakness-type and product views "
                    "aggregate through the ThreatWatch CVE catalog. A link is evidence of association reported by "
                    "the source, not proof that the CVE caused the incident."}
    changed += _write_if_changed(OUT / "cve-history.json", {**meta, "count": len(corr["cves"]),
                                                            "cves": corr["cves"]})
    changed += _write_if_changed(OUT / "cwe-history.json", {**meta, "count": len(corr["cwes"]),
                                                            "cwes": corr["cwes"]})
    changed += _write_if_changed(OUT / "product-history.json", {**meta, "count": len(corr["products"]),
                                                                "products": corr["products"]})

    def cnt(key):
        c = Counter()
        for r in public:
            v = r.get(key)
            for x in (v if isinstance(v, list) else [v]):
                c[x or "Unknown"] += 1
        return dict(sorted(c.items()))
    index = {
        "schemaVersion": I.SCHEMA_VERSION,
        "generatedAt": iso(now),
        "total": len(public), "rawRecords": raw_count,
        "withCves": sum(1 for r in public if r.get("cves")),
        "years": sorted(by_year), "byYear": {y: len(v) for y, v in sorted(by_year.items())},
        "byType": cnt("type"), "bySector": cnt("sector"), "byStatus": cnt("status"), "byDataset": cnt("datasets"),
        "byRegion": cnt("region"),
        "correlation": {"cves": len(corr["cves"]), "cwes": len(corr["cwes"]), "products": len(corr["products"])},
        "types": list(I.TYPES), "sectors": list(I.SECTORS),
        "definitions": {
            "confirmed": "Acknowledged by the victim or an authority, or recorded by a research dataset that "
                         "requires public confirmation (EuRepoC).",
            "reported": "Publicly reported (news, VCDB, CSIS); not independently confirmed by AEGIS.",
            "claimed": "Claimed by a threat actor, for example a ransomware leak-site post.",
            "attributed": "MITRE ATT&CK campaign with published attribution."},
        "sources": health, "feeds": feed_health or old_index.get("feeds") or [],
    }
    state["lastRun"] = iso(now)
    _write_if_changed(OUT / "state.json", state, ignore=())
    _write_if_changed(OUT / "index.json", index, ignore=("generatedAt",)) if not changed else \
        _write_if_changed(OUT / "index.json", index, ignore=())
    print(f"Incidents: {len(public)} (raw {raw_count}); CVEs correlated {len(corr['cves'])}, "
          f"CWEs {len(corr['cwes'])}, products {len(corr['products'])}; files changed {changed}")
    for h in health:
        print(f"  {h['id']:16} {h['status']:8} {h.get('count', '')} {h.get('error', '')}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(f"### Incident history\n{len(public)} incidents · {len(corr['cves'])} CVEs correlated\n\n"
                     "| Source | Status | Records | Error |\n|---|---|---|---|\n")
            for h in health:
                fh.write(f"| {h['name']} | {h['status']} | {h.get('count', '')} | {h.get('error', '')} |\n")
    return 0


def _write_if_changed(path: Path, data: dict, ignore: tuple = ("generatedAt",)) -> int:
    old = read_json(path, None)
    strip = lambda d: {k: v for k, v in d.items() if k not in ignore} if isinstance(d, dict) else d  # noqa: E731
    if old is not None and strip(old) == strip(json.loads(json.dumps(data))):
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    tmp.replace(path)
    return 1


if __name__ == "__main__":
    sys.exit(main())
