#!/usr/bin/env python3
"""Build the cyber incident history and its CVE / weakness-type / product correlation.

    python scripts/build_incidents.py                 # fetch every source (GitHub Actions)
    python scripts/build_incidents.py --src DIR       # read source files from DIR instead of fetching
    python scripts/build_incidents.py --only vcdb,news

Two outputs (see docs/INCIDENT_HISTORY.md):
  * the PRIVATE incident store, TW_INCIDENTS_STORE (in Actions: a checkout of the private backend repository):
    every incident record, news leads, analyst imports, feed-discovery state. Never published.
  * the PUBLIC enrichment, threatwatch/data/incidents/: CVE / weakness-type / product history and counts only.
    Incidents from restricted datasets (analyst imports such as a licensed research export) are counted there but
    never listed.
A failing source keeps its last good records and is reported; it never blocks the others. Files are rewritten only
when their content changes. Exit code 1 only on a repository-wide fault (nothing could be loaded at all).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tw import incidents as I  # noqa: E402
from tw.common import REPO_ROOT, SourceError, fetch_json, fetch_text, iso, now_utc, read_json  # noqa: E402
from tw.report import CWE_KIND  # noqa: E402

OUT = Path(os.environ.get("TW_INCIDENTS_DIR") or REPO_ROOT / "threatwatch" / "data" / "incidents")
STORE = Path(os.environ.get("TW_INCIDENTS_STORE") or REPO_ROOT / ".incident-store")
DATA = REPO_ROOT / "threatwatch" / "data"
ACCUMULATE = {"news", "directory", "ransomware_live"}   # keep earlier records; feeds only show recent items
ALL_SOURCES = ["vcdb", "ransomwatch", "ransomware_live", "eurepoc", "csis", "attack", "news", "directory", "imports"]
RESOLVE_PER_RUN = int(os.environ.get("TW_RESOLVE_PER_RUN", "450"))     # directory listings -> outlet website
RESOLVE_WORKERS = int(os.environ.get("TW_RESOLVE_WORKERS", "3"))       # parallel reads of the directory host
RESOLVE_DELAY = float(os.environ.get("TW_RESOLVE_DELAY", "0.5"))       # seconds' pause before each listing read
RESOLVE_BREAKER = int(os.environ.get("TW_RESOLVE_BREAKER", "15"))      # failures in a row that end the step
WIKIDATA_PER_RUN = int(os.environ.get("TW_WIKIDATA_PER_RUN", "250"))   # outlets looked up on Wikidata (0 = off)
WIKIDATA_MAX_SECONDS = int(os.environ.get("TW_WIKIDATA_MAX_SECONDS", "600"))  # time cap for those lookups
DISCOVER_PER_RUN = int(os.environ.get("TW_DISCOVER_PER_RUN", "500"))   # websites -> feed address
POLL_PER_RUN = int(os.environ.get("TW_POLL_PER_RUN", "700"))           # discovered feeds read per run
WORKERS = int(os.environ.get("TW_FEED_WORKERS", "24"))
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


class Skip(Exception):
    """A source deliberately not run this time (its previous records are kept)."""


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
    for f in sorted((STORE / "events").glob("*.json")):
        doc = read_json(f, {}) or {}
        for r in doc.get("incidents", []):
            for d in r.get("_raw_datasets") or r.get("datasets", []):
                prev.setdefault("imports" if d.startswith("import:") else d, []).append(r)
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
    STORE.mkdir(parents=True, exist_ok=True)
    state = read_json(STORE / "state.json", {}) or {}
    old_index = read_json(STORE / "index.json", {}) or {}
    publish_cfg = read_json(STORE / "datasets.json", {}) or {}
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
        except Skip as exc:
            health.append({**old_health.get(key, {"id": key, "name": label}), "status": "skipped",
                           "note": str(exc)})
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

    directory_stats: dict = {}

    def directory():
        """Outlet directory (threatwatch/data/incidents/outlets.json): resolve websites from directory listings,
        discover each outlet's feed, then poll a rotating batch of feeds. General news, so an item must name a
        cyber event outright (multilingual CYBER_STRICT) before the usual event filter applies."""
        if offline or os.environ.get("TW_DIRECTORY") == "0":
            raise Skip("needs the network (offline run or TW_DIRECTORY=0)")
        from concurrent.futures import ThreadPoolExecutor
        outlets = (read_json(OUT / "outlets.json", {}) or {}).get("outlets", [])
        if not outlets:
            raise SourceError("outlets.json is missing or empty")
        disc = read_json(STORE / "feeds-discovered.json", {}) or {}
        sites = disc.setdefault("sites", {})
        stamp = iso(now)
        retry_before = (today - timedelta(days=60)).isoformat()

        def get(url: str, n: int = 2) -> str:
            return fetch_text(url, retries=1, timeout=15, limit_mb=n)

        # 1. directory listing -> website. Gentle with the directory host: few workers, a pause per request, and
        # the step stops early when the host keeps refusing (the rest waits for the next run). A failed load is
        # recorded as an error and retried later; only a page that loads without a website counts as "none".
        todo = I.resolve_due(outlets, sites, today, RESOLVE_PER_RUN)

        def resolve(o):
            time.sleep(RESOLVE_DELAY)
            try:
                return o[0], I.listing_website(get(o[4])), None
            except Exception as exc:  # noqa: BLE001
                return o[0], None, f"{type(exc).__name__}: {exc}"
        streak = 0
        with ThreadPoolExecutor(max_workers=RESOLVE_WORKERS) as ex:
            for start in range(0, len(todo), RESOLVE_WORKERS):
                for oid, web, err in ex.map(resolve, todo[start:start + RESOLVE_WORKERS]):
                    I.record_resolve(sites.setdefault(oid, {}), web, err, stamp)
                    streak = streak + 1 if err else 0
                if streak >= RESOLVE_BREAKER:
                    print(f"::warning title=Outlet directory::{streak} listing pages failed in a row; "
                          f"pausing website lookups until the next run")
                    break
        # 1b. outlets still without a website: Wikidata's official website (P856), matched by exact name and country
        if WIKIDATA_PER_RUN > 0:
            wd_country = disc.setdefault("wikidataCountries", {})
            wd_todo = I.wikidata_due(outlets, sites, today, WIKIDATA_PER_RUN)
            wd_stop = time.monotonic() + WIKIDATA_MAX_SECONDS

            def wd_get(url: str) -> dict:
                reply = fetch_json(url, retries=2, timeout=20)
                if not isinstance(reply, dict) or reply.get("error"):   # e.g. maxlag: try again another run
                    raise SourceError(f"Wikidata: {str((reply or {}).get('error'))[:100]}")
                return reply

            def wd_lookup(o):
                ids: list[str] = []
                for lang in I.wikidata_langs(o[7] if len(o) > 7 else None):
                    for name in I.wikidata_names(o[1]):
                        ids = I.wikidata_matches(wd_get(I.wikidata_search_url(name, lang)), name)
                        if ids:
                            break
                    if ids:
                        break
                if not ids:
                    return None
                ents = wd_get(I.wikidata_entities_url(ids[:7]))
                missing = sorted(I.wikidata_country_ids(ents) - set(wd_country))
                if missing:
                    wd_country.update(I.wikidata_iso2(wd_get(I.wikidata_entities_url(missing[:50]))))
                    for q in missing:
                        wd_country.setdefault(q, "")
                return I.wikidata_pick_website(ents, o[2], {k: v for k, v in wd_country.items() if v})
            wd_found = wd_err = 0
            for o in wd_todo:            # one at a time: Wikidata asks bots not to send parallel requests
                if time.monotonic() > wd_stop:
                    break
                try:
                    hit = wd_lookup(o)
                except Exception as exc:  # noqa: BLE001
                    wd_err += 1
                    if wd_err >= 10:
                        print(f"::warning title=Wikidata lookups::stopped after 10 errors ({str(exc)[:120]})")
                        break
                    continue
                e = sites.setdefault(o[0], {})
                e["wikidataAt"] = today.isoformat()
                if hit:
                    e.update({"website": hit[1], "websiteSource": "wikidata", "wikidataId": hit[0]})
                    wd_found += 1
            directory_stats["wikidataThisRun"] = {"asked": len(wd_todo), "found": wd_found, "errors": wd_err}
        # 2. website -> feed
        def website(o):
            return o[3] or (sites.get(o[0]) or {}).get("website")
        todo = [o for o in outlets if website(o) and (sites.get(o[0], {}).get("feed") is None) and
                (sites.get(o[0], {}).get("checkedAt") or "") < retry_before][:DISCOVER_PER_RUN]

        def discover(o):
            base = website(o).rstrip("/") + "/"
            try:
                found = I.feed_links(get(base), base)
            except Exception:  # noqa: BLE001
                found = []
            for u in found + [base.rstrip("/") + pth for pth in I.FEED_PATHS[:4]]:
                try:
                    if I.looks_like_feed(get(u)):
                        return o[0], u
                except Exception:  # noqa: BLE001
                    continue
            return o[0], None
        with ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for oid, feed in ex.map(discover, todo):
                e = sites.setdefault(oid, {})
                e["checkedAt"] = today.isoformat()
                e["feed"] = feed or ""
        # 3. poll the least recently read feeds
        by_id = {o[0]: o for o in outlets}
        known = sorted(((oid, e) for oid, e in sites.items() if e.get("feed")),
                       key=lambda x: x[1].get("polledAt") or "")[:POLL_PER_RUN]

        def poll(item):
            oid, e = item
            o = by_id.get(oid)
            try:
                items = I.parse_feed(get(e["feed"], 5))
            except Exception as exc:  # noqa: BLE001
                return oid, None, str(exc)[:80]
            meta = {"id": f"dir-{oid}", "name": o[1] if o else oid, "kind": "directory"}
            recs = []
            for it in items:
                if I.CYBER_STRICT.search(f"{it['title']} {it['summary']}"):
                    r = I.news_item(meta, it, actors)
                    if r:
                        r["datasets"] = ["directory"]
                        if o and o[2] and not r.get("countries"):
                            r["outletCountry"] = o[2]
                        recs.append(r)
            return oid, recs, None
        out = []
        with ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for oid, recs, err in ex.map(poll, known):
                e = sites[oid]
                e["polledAt"] = stamp
                if recs is None:
                    e["fails"] = e.get("fails", 0) + 1
                    if e["fails"] >= 5:
                        e["feed"] = ""            # rediscover after the retry window
                        e["checkedAt"] = today.isoformat()
                else:
                    e["fails"] = 0
                    e["events"] = e.get("events", 0) + len(recs)
                    out += recs
        disc["updated"] = stamp
        _write_if_changed(STORE / "feeds-discovered.json", disc, ignore=())
        directory_stats.update({
            "outlets": len(outlets), "withWebsite": sum(1 for o in outlets if website(o)),
            "websiteFromWikidata": sum(1 for e in sites.values() if e.get("websiteSource") == "wikidata"),
            "listingNotTried": sum(1 for o in outlets if not o[3] and o[4] and o[0] not in sites),
            "listingFailing": sum(1 for o in outlets if not o[3] and o[4] and o[0] in sites
                                  and not sites[o[0]].get("website") and not sites[o[0]].get("noListedSite")),
            "listingNoWebsite": sum(1 for e in sites.values() if e.get("noListedSite") and not e.get("website")),
            "checked": sum(1 for e in sites.values() if "feed" in e),
            "feedsFound": sum(1 for e in sites.values() if e.get("feed")),
            "polledThisRun": len(known), "eventsThisRun": len(out)})
        return out
    run("directory", "Outlet directory feeds (news outlets worldwide)", directory)

    def imports():
        out = []
        d = STORE / "imports"
        for f in sorted([*d.glob("*.csv"), *d.glob("*.json")]) if d.exists() else []:
            out += I.collect_import(f.stem, f.read_text(encoding="utf-8-sig", errors="replace"),
                                    "json" if f.suffix == ".json" else "csv")
        return out
    run("imports", "Analyst imports (private store)", imports)

    # --- merge: fresh replaces previous per dataset; accumulating datasets union by id
    merged: list[dict] = []
    for key in ALL_SOURCES:
        old = prev.get(key, [])
        if key in fresh:
            if key in ACCUMULATE:
                by_id = {r["id"]: r for r in old}
                by_id.update({r["id"]: r for r in fresh[key]})
                merged += list(by_id.values())
            else:
                merged += fresh[key]
        else:
            merged += old
    # stored news and outlet records are re-read with the current rules (victim, industry, type, status)
    merged = [I.refine_news(r) for r in merged]
    seen_ids: set = set()
    uniq = []
    for r in merged:
        if r["id"] not in seen_ids:
            seen_ids.add(r["id"])
            uniq.append(r)
    merged = uniq
    raw_count = len(merged)
    # keep each record's own dataset so a later partial failure can be restored exactly
    for r in merged:
        r["_raw_datasets"] = list(r.get("_raw_datasets") or r.get("datasets", []))
    def level(ds: str) -> str:
        return publish_cfg.get(ds) or ("aggregate" if ds.startswith("import:") else "full")

    def restricted(r: dict) -> bool:
        return any(level(d) != "full" for d in r.get("_raw_datasets") or r.get("datasets", []))
    # Restricted records never merge with public ones, so no restricted detail can reach a public record and no
    # public record is hidden by one. A restricted record that duplicates a public event is counted once, through
    # the public record.
    open_recs = I.dedupe([r for r in merged if not restricted(r)])
    closed = I.dedupe([r for r in merged if restricted(r)])
    open_cves: dict[str, set] = {}
    for r in open_recs:
        open_cves.setdefault(I.event_key(r), set()).update(r.get("cves", []))
    for r in closed:
        k = I.event_key(r)
        # counted only if it adds a CVE link the public twin lacks (the restricted record stays unlisted either way)
        r["_dupOfPublic"] = k in open_cves and set(r.get("cves", [])) <= open_cves[k]
    incidents = open_recs + closed
    if not incidents:
        print("::error::No incidents could be loaded from any source; nothing written.")
        return 1

    # --- PRIVATE store: every record
    by_year: dict[str, list[dict]] = {}
    for r in incidents:
        by_year.setdefault(r["date"][:4], []).append(r)
    changed = 0
    written = set()
    for y, rows in by_year.items():
        rows.sort(key=lambda r: (r["date"], r["id"]), reverse=True)
        changed += _write_if_changed(STORE / "events" / f"{y}.json", {"schemaVersion": I.SCHEMA_VERSION, "year": y,
                                                                     "count": len(rows), "incidents": rows})
        written.add(f"{y}.json")
    for f in (STORE / "events").glob("*.json"):
        if f.name not in written:
            f.unlink()
            changed += 1
    records = [{k: v for k, v in r.items() if not k.startswith("_")} for r in incidents]
    counted = [{k: v for k, v in r.items() if not k.startswith("_")} for r in incidents if not r.get("_dupOfPublic")]

    cut = (today - timedelta(days=NEWS_DAYS)).isoformat()
    recent = sorted((r for r in records if {"news", "directory"} & set(r.get("datasets", [])) and r["date"] >= cut),
                    key=lambda r: r["date"], reverse=True)
    _write_if_changed(STORE / "news-latest.json", {
        "schemaVersion": I.SCHEMA_VERSION, "days": NEWS_DAYS,
        "note": "Automatically collected from news, government, vendor and outlet-directory feeds. Status "
                "'reported': not verified. Leads for the curated AEGIS cyber-event log only.",
        "count": len(recent), "incidents": recent})

    # --- PUBLIC enrichment: aggregates; individual incidents only from datasets cleared for listing
    def listable(r: dict) -> bool:
        return all(level(d) == "full" for d in r.get("datasets", []))
    catalog = I.catalog_from_repo(DATA / "cves", DATA / "cves" / "epss.json")
    cwe_names = {**CWE_EXTRA, **CWE_KIND}
    corr = I.Correlator(catalog, cwe_names, listable=listable).build(counted, attack_intel, today)
    meta = {"schemaVersion": I.SCHEMA_VERSION, "catalogCves": len(catalog),
            "note": "Enrichment from the AEGIS incident store. Incidents are joined to CVEs they name (ID or "
                    "well-known nickname), CISA KEV listings and MITRE ATT&CK citations; weakness-type and product "
                    "views aggregate through the ThreatWatch CVE catalog. Restricted research datasets are counted "
                    "but not listed. A link is an association reported by the source, not proof that the CVE caused "
                    "the incident."}
    pub_changed = 0
    pub_changed += _write_if_changed(OUT / "cve-history.json", {**meta, "count": len(corr["cves"]),
                                                                "cves": corr["cves"]})
    pub_changed += _write_if_changed(OUT / "cwe-history.json", {**meta, "count": len(corr["cwes"]),
                                                                "cwes": corr["cwes"]})
    pub_changed += _write_if_changed(OUT / "product-history.json", {**meta, "count": len(corr["products"]),
                                                                    "products": corr["products"]})

    # Monthly Summary page: every incident of the last 12 months, by type, industry, country, actor, business
    # impact and exploited vendor; incidents from restricted datasets counted, not listed.
    mon_index, mon_docs = I.monthly(counted, listable, catalog, today)
    mon_dir = OUT / "monthly"
    for key, doc in mon_docs.items():
        pub_changed += _write_if_changed(mon_dir / f"{key}.json", {**doc, "generatedAt": iso(now)})
    for old_f in mon_dir.glob("*.json"):
        if old_f.stem != "index" and old_f.stem not in mon_docs:
            old_f.unlink()
            pub_changed += 1
    _write_if_changed(mon_dir / "index.json", {**mon_index, "generatedAt": iso(now), "note":
                      "Cyber incidents recorded by the AEGIS incident store, month by month: ransomware leak-site "
                      "posts (claims), news and government reports, and research datasets. Business impact is "
                      "derived from the attack type. Incidents from restricted research datasets are counted, "
                      "not listed."})
    # company lookup for the Monthly Summary search (built from the public monthly files just written)
    from tw import companies as CO
    pub_changed += _write_if_changed(OUT / "companies.json", {**CO.build(mon_dir), "generatedAt": iso(now)})

    def cnt(key):
        c = Counter()
        for r in records:
            v = r.get(key)
            for x in (v if isinstance(v, list) else [v]):
                c[x or "Unknown"] += 1
        return dict(sorted(c.items()))
    summary = {
        "schemaVersion": I.SCHEMA_VERSION,
        "generatedAt": iso(now),
        "total": len(records), "withCves": sum(1 for r in records if r.get("cves")),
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
        "sources": [{k: v for k, v in h.items() if k != "error"} for h in health],
        "directory": directory_stats or old_index.get("directory") or {},
    }
    private_index = {**summary, "rawRecords": raw_count, "sources": health,
                     "feeds": feed_health or old_index.get("feeds") or []}
    state["lastRun"] = iso(now)
    _write_if_changed(STORE / "state.json", state, ignore=())
    _write_if_changed(STORE / "index.json", private_index, ignore=("generatedAt",))
    # public summary: counts only, never records; timestamp moves only when enrichment changed
    _write_if_changed(OUT / "index.json", summary, ignore=() if pub_changed else ("generatedAt",))
    print(f"Incidents: {len(records)} (raw {raw_count}); CVEs correlated {len(corr['cves'])}, "
          f"CWEs {len(corr['cwes'])}, products {len(corr['products'])}; store files changed {changed}, "
          f"public files changed {pub_changed}")
    for h in health:
        print(f"  {h['id']:16} {h['status']:8} {h.get('count', '')} {h.get('error', '')}")
    if directory_stats:
        print("  directory:", directory_stats)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(f"### Incident history\n{len(records)} incidents · {len(corr['cves'])} CVEs correlated\n\n"
                     "| Source | Status | Records | Error |\n|---|---|---|---|\n")
            for h in health:
                fh.write(f"| {h['name']} | {h['status']} | {h.get('count', '')} | {h.get('error', '')} |\n")
            if directory_stats:
                fh.write(f"\nOutlet directory: {directory_stats}\n")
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
