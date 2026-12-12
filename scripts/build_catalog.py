#!/usr/bin/env python3
"""Build the Vulnerability Validation CVE catalog (Phase 1, public, read-only).

Writes under threatwatch/data/:
  cves/index.json            compact search index
  cves/<year>/<CVE>.json     one record per CVE (rewritten only when it changes)
  cves/epss.json             EPSS scores (single file; changes daily)
  cves/status.json           last attempt / success, coverage, warnings
  cves/state.json            NVD sync cursor
  validation/nuclei-index.json  cached template index
  validation/reviews.json       Aegis-curated reviews (hand-edited)

  validation/intel-*.json       last good copy of each enrichment feed

Coverage: every CVE published in the last TW_RETAIN_DAYS (90), every CISA KEV CVE,
every zero-day / exploited CVE from Google Project Zero, ENISA EUVD and VulnCheck KEV,
and every CVE featured in a brief. Each record carries public exploit / PoC links,
threat-intelligence context and MITRE ATT&CK mappings (see tw/intel.py).

Env: NVD_API_KEY (optional), VULNCHECK_API_KEY (optional), TW_NUCLEI_DIR + TW_NUCLEI_COMMIT,
     TW_NVD_BACKFILL_DAYS (14), TW_RETAIN_DAYS (90), TW_MIN_CVSS (0), TW_NVD_LOOKUPS (auto),
     TW_INTEL_FETCH (1), TW_POC_DIR (optional local PoC-in-GitHub checkout).
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tw import catalog as C  # noqa: E402
from tw import intel as I  # noqa: E402
from tw import scoring as SC  # noqa: E402
from tw import cna as CNA  # noqa: E402
from tw.common import DATA_DIR, SourceError, fetch_json, fetch_text, iso, now_utc, read_json, safe_url, write_json  # noqa: E402
from tw.detections import combine, index_nmap, index_nuclei, load_reviews, merge  # noqa: E402
from tw.playbooks import load_playbooks, load_products  # noqa: E402
from tw.sources import NVD_URL, collect_epss, collect_kev  # noqa: E402

CVE_DIR = DATA_DIR / "cves"
VAL_DIR = DATA_DIR / "validation"
BACKFILL_DAYS = int(os.environ.get("TW_NVD_BACKFILL_DAYS", "14"))
RETAIN_DAYS = int(os.environ.get("TW_RETAIN_DAYS", "90"))
SCOPE_VERSION = 2  # 2 = every CVE published in the window (backfilled once by publish date)


def main() -> int:
    now = now_utc()
    status = read_json(CVE_DIR / "status.json", {}) or {}
    status["lastAttemptAt"] = iso(now)
    warnings: list[str] = []
    try:
        result = build(now, warnings)
    except (SourceError, ValueError) as exc:
        status.update({"ok": False, "lastError": str(exc)[:2000]})
        write_json(CVE_DIR / "status.json", status)
        print(f"CATALOG BLOCKED: {exc}", file=sys.stderr)
        return 1
    status.update({"ok": True, "lastError": None, "lastSuccessAt": iso(now), "warnings": warnings, **result})
    write_json(CVE_DIR / "status.json", status)
    print(f"Catalog: {result['counts']}" + (f" | warnings: {warnings}" if warnings else ""))
    return 0


def load_existing() -> dict[str, dict]:
    out = {}
    for p in CVE_DIR.glob("[0-9][0-9][0-9][0-9]/CVE-*.json"):
        r = read_json(p)
        if isinstance(r, dict) and r.get("cve"):
            out[r["cve"]] = r
    return out


def nvd_from_record(r: dict) -> dict | None:
    if r.get("nvdPending"):
        return None
    return {k: r.get(k) for k in ("published", "lastModified", "cvss", "cwes", "affected",
                                  "affectedTruncated", "references")} | {
        "status": r.get("nvdStatus"), "description": r.get("description")}


def cached_source(name: str, label: str, fn, warnings: list[str], meta: dict, keep: set[str] | None = None) -> dict:
    """Run one enrichment collector; on failure fall back to its last good copy."""
    path = VAL_DIR / f"intel-{name}.json"
    old = read_json(path, {}) or {}
    try:
        data = fn()
        if keep is not None:
            data = {k: v for k, v in data.items() if k in keep}
        if json.loads(json.dumps(data)) != old.get("data"):  # rewrite only when content changed
            write_json(path, {"source": label, "count": len(data), "data": data})
        meta[name] = {"ok": True, "count": len(data)}
        return data
    except (SourceError, ValueError, KeyError, TypeError) as exc:
        warnings.append(f"{label} unavailable; kept last good copy ({exc})"[:300])
        meta[name] = {"ok": False, "count": len(old.get("data") or {})}
        return old.get("data") or {}


GROUP_LABEL = {"github": "GitHub Advisory Database", "direct_csaf": "CSAF", "fortinet": "Vendor feed", "paloalto": "Vendor feed"}


def own_advisories(advs: list[dict]) -> list[dict]:
    """Advisories about this CVE alone. A bundle (an errata or CSAF document listing many CVEs) carries the
    title and worst-case score of the whole bundle, so it must not supply a CVE's description or CVSS."""
    return [a for a in advs if not a.get("otherCves")]


def identity_fallback(cid: str, src: dict, advs: list[dict], c5: dict | None, cna_pair: list | None,
                      cna_desc: str | None = None) -> tuple[dict | None, str | None]:
    """Vendor/product (and a description) for CVEs that KEV and NVD CPE data don't identify, in order:
    the official CVE List record (CNA, else CISA ADP), Project Zero / VulnCheck, then the product vendor's
    own advisory or a national CERT. Distro and package-feed advisories never name the vendor: a SUSE or
    Red Hat advisory about a Go library would otherwise label the CVE "SUSE" or "Red Hat"."""
    other = (src.get("p0") or {}).get(cid) or (src.get("vulncheck") or {}).get(cid) or {}
    desc = cna_desc or other.get("description") or (c5 or {}).get("title")
    adv_ok = [a for a in advs if a.get("source") != "Distro / package advisory" and CNA._clean(a.get("vendor"))]
    own = own_advisories(adv_ok)
    if own and not desc:
        desc = own[0].get("description") or own[0].get("title")
    if c5 and CNA._clean(c5.get("vendor")):
        v = CNA._clean(c5["vendor"])
        p = CNA._clean((c5.get("products") or [None])[0])
        return {"vendor": v, "product": CNA._strip_vendor(v, p) if p else p, "description": desc}, "CVE List (CNA)"
    if cna_pair and (cna_pair[0] or cna_pair[1]):
        return {"vendor": cna_pair[0] or None, "product": cna_pair[1] or None, "description": desc}, "CVE List (CNA)"
    if other.get("vendor"):
        return {"vendor": other.get("vendor"), "product": other.get("product"), "description": desc}, (
            "Google Project Zero" if cid in (src.get("p0") or {}) else "VulnCheck KEV")
    if adv_ok:
        a0 = adv_ok[0]
        v = CNA._clean(a0["vendor"])
        p = CNA._clean((a0.get("products") or [None])[0])
        return {"vendor": v, "product": CNA._strip_vendor(v, p) if p else p, "description": desc}, (a0.get("source") or "Vendor") + " advisory"
    return ({"vendor": None, "product": None, "description": desc} if desc else None), None


def advisories_by_cve(items: list[dict]) -> tuple[dict[str, list[dict]], dict[str, dict]]:
    """Per-CVE vendor-advisory summaries (catalog format) and CVE List records, from repository items."""
    by: dict[str, list[dict]] = {}
    cve5: dict[str, dict] = {}
    for a in items:
        if a["src"] == "cvelistv5":
            for c in a.get("cves") or []:
                cve5[c] = a
            continue
        src = a["src"]
        kind = "CSAF" if src.startswith("csaf_") or src == "direct_csaf" else GROUP_LABEL.get(src) or (
            "National CERT" if src.startswith(("certfr", "jvndb")) else "Distro / package advisory")
        summary = {"source": kind, "feed": src, "vendor": a.get("vendor"), "publisher": a.get("vendor"), "id": a.get("id"),
                   "title": a.get("title"), "url": a.get("url"), "csaf": None, "released": a.get("released"),
                   "updated": a.get("updated"), "cvss": a.get("cvss"), "severity": a.get("sev"),
                   "products": a.get("products") or [], "productsMore": 0,
                   "fixes": [{"type": "vendor_fix", "text": f.get("t") or "", "url": f.get("u")} for f in a.get("fix") or []],
                   "exploited": True if a.get("expl") else None, "exploitNote": None, "description": None, "cwe": None,
                   "otherCves": max(0, len(a.get("cves") or []) - 1)}
        for c in a.get("cves") or []:
            by.setdefault(c, []).append(summary)
    for c, lst in by.items():   # most recent first, one per advisory, max 6
        seen, keep = set(), []
        for x in sorted(lst, key=lambda x: x.get("updated") or "", reverse=True):
            k = (x.get("vendor"), x.get("id"))
            if k not in seen:
                seen.add(k)
                keep.append(x)
        by[c] = keep[:6]
    return by, cve5


def build(now, warnings: list[str]) -> dict:
    kev = collect_kev()
    kev_by = {r["cve"]: r for r in kev["records"]}
    intel_on = os.environ.get("TW_INTEL_FETCH", "1") == "1"
    src: dict[str, dict] = {}
    imeta: dict[str, dict] = {}

    # ---- zero-day / exploited-in-the-wild sources (they define part of the universe)
    if intel_on:
        src["p0"] = cached_source("project-zero", "Google Project Zero 0day In the Wild",
                                  lambda: I.collect_project_zero(now.year), warnings, imeta)
        src["euvd"] = cached_source("euvd", "ENISA EUVD exploited", I.collect_euvd, warnings, imeta)
        vc_key = os.environ.get("VULNCHECK_API_KEY", "").strip()
        if vc_key:
            src["vulncheck"] = cached_source("vulncheck", "VulnCheck KEV", lambda: I.collect_vulncheck(vc_key),
                                             warnings, imeta)
        else:
            imeta["vulncheck"] = {"ok": None, "count": 0, "note": "set VULNCHECK_API_KEY to enable"}
    exploited = I.exploited_set(src)
    existing = load_existing()
    nvd_cache = {c: n for c, r in existing.items() if (n := nvd_from_record(r))}

    # ---- incremental NVD sync
    state = read_json(CVE_DIR / "state.json", {}) or {}
    cursor = C.parse_ts(state.get("nvdCursor")) or (now - timedelta(days=BACKFILL_DAYS))
    nvd_ok = True
    try:
        fresh = C.nvd_modified_since(cursor - timedelta(hours=1), now)
        for rec in fresh:
            cid = rec.get("id")
            if C.is_cve(cid):
                nvd_cache[cid] = C.parse_nvd_full(rec)
        synced = len(fresh)
    except SourceError as exc:
        nvd_ok, synced = False, 0
        warnings.append(f"NVD sync failed; using cached NVD data ({exc})"[:300])

    # ---- one-time backfill when the coverage rule widens: every CVE *published* in the window
    scope = state.get("scope")
    if nvd_ok and scope != SCOPE_VERSION:
        try:
            pub = C.nvd_modified_since(now - timedelta(days=RETAIN_DAYS), now, field="pub")
            for rec in pub:
                cid = rec.get("id")
                if C.is_cve(cid):
                    nvd_cache[cid] = C.parse_nvd_full(rec)
            synced += len(pub)
            scope = SCOPE_VERSION
        except SourceError as exc:
            warnings.append(f"NVD {RETAIN_DAYS}-day backfill failed; will retry next run ({exc})"[:300])

    # ---- universe
    brief_cves, appears = brief_appearances()
    universe = set(kev_by) | set(brief_cves) | exploited
    universe |= {c for c, n in nvd_cache.items() if C.keep_non_kev(n, now, RETAIN_DAYS)}

    # ---- vendor security advisories: read from the advisory repository that build_advisories.py fills
    # twice a day (CIRCL Vulnerability-Lookup + direct vendor feeds). Recent CVEs they name join the
    # catalog even without an NVD record; the CVE List copy (cvelistv5) supplies their basic details.
    from tw.advrepo import Repo
    adv_by, cve5_by = advisories_by_cve(Repo(DATA_DIR / "advisories").recent(now, RETAIN_DAYS))
    recent_year = now.year - 1
    adv_new = {c for c, lst in adv_by.items()
               if int(c.split("-")[1]) >= recent_year or any(a.get("exploited") for a in lst)}
    adv_new |= {c for c in cve5_by if int(c.split("-")[1]) >= recent_year}
    universe |= adv_new

    # ---- per-CVE NVD lookups for KEV / zero-day / brief CVEs still missing NVD data (zero-days first)
    # order: zero-days, KEV, any other exploited CVE, brief CVEs, then everything else newest first, so the
    # per-run lookup budget always reaches exploited CVEs (old exploited IDs used to sort behind new ones)
    # Within each group, CVEs asked least recently go first (never asked = first): NVD may not have a CVE yet,
    # and re-asking the same newest IDs every run starved older ones (e.g. a July CVE NVD had for months).
    nvd_tried = {c: d for c, d in (state.get("nvdTried") or {}).items() if c in universe and c not in nvd_cache}
    missing = sorted((c for c in universe if c not in nvd_cache), key=lambda c: (c not in (src.get("p0") or {}), c not in kev_by,
                                             c not in exploited, c not in brief_cves, nvd_tried.get(c, ""),
                                             [-int(x) for x in c.split("-")[1:]]))
    key = os.environ.get("NVD_API_KEY", "").strip()
    limit = int(os.environ.get("TW_NVD_LOOKUPS") or (400 if key else 40))
    pause = 0 if os.environ.get("TW_FIXTURES") else (0.7 if key else 6.5)
    looked = 0
    for cid in missing[:limit] if nvd_ok else []:
        try:
            raw = fetch_json(f"{NVD_URL}?cveId={cid}", headers={"apiKey": key} if key else {}, retries=2)
            vulns = raw.get("vulnerabilities") if isinstance(raw, dict) else None
            if vulns:
                nvd_cache[cid] = C.parse_nvd_full(vulns[0].get("cve", {}))
                nvd_tried.pop(cid, None)
            else:
                nvd_tried[cid] = iso(now)
            looked += 1
        except SourceError:
            pass
        time.sleep(pause)
    universe = {c for c in universe if c in nvd_cache or c in kev_by or c in exploited or c in adv_new}  # brief CVE with neither: skip

    # ---- vendor / product from the official CVE List record where KEV and NVD (CPE) don't name them.
    # NVD often publishes a CVE long before it adds CPE configurations; the CNA's record names the product.
    cna_cache = read_json(CVE_DIR / "cna.json", {}) or {}
    need_ident = [c for c in universe if c not in kev_by and not (nvd_cache.get(c) or {}).get("affected") and c not in cve5_by]
    # CVEs NVD has not processed: take description, CVSS and date from the CVE List record too, never from a
    # vendor advisory that bundles many CVEs (its title and score belong to the bundle, not to each CVE).
    need_detail = {c for c in universe if not nvd_cache.get(c)}
    if os.environ.get("TW_CNA_FETCH", "0" if os.environ.get("TW_FIXTURES") else "1") == "1":
        n_look, n_got, cna_errs = CNA.lookup(need_ident, cna_cache, lambda u: fetch_json(u, retries=1, timeout=20), now,
                                             limit=int(os.environ.get("TW_CNA_LOOKUPS") or 20000), detail_for=need_detail)
        print(f"CVE List vendor/product: {n_look} looked up, {n_got} found, {len(cna_errs)} errors")
        if len(cna_errs) > 50:
            warnings.append(f"CVE List lookups: {len(cna_errs)} failed this run (retried next run); e.g. {cna_errs[0]}"[:300])
    cna_found = cna_cache.get("found", {})
    cna_details = cna_cache.get("details", {})

    # ---- public exploits / PoCs and ATT&CK (links and metadata only; nothing is executed)
    if intel_on:
        src["msf"] = cached_source("metasploit", "Metasploit module metadata",
                                   lambda: I.index_metasploit(fetch_json(I.MSF_URL, retries=2, timeout=120)),
                                   warnings, imeta, keep=universe)
        src["edb"] = cached_source("exploitdb", "Exploit-DB index",
                                   lambda: I.index_exploitdb(fetch_text(I.EDB_URL, retries=2)),
                                   warnings, imeta, keep=universe)
        if not os.environ.get("TW_FIXTURES") or os.environ.get("TW_POC_DIR"):
            src["github"] = cached_source("github-poc", "PoC-in-GitHub",
                                          lambda: I.collect_github_pocs(universe), warnings, imeta, keep=universe)
        else:
            src["github"] = {}

        attack_bundle: dict = {}

        def _attack():
            bundle = json.loads(fetch_text(I.ATTACK_URL, retries=2))
            data, version = I.index_attack(bundle)
            imeta["attackVersion"] = version
            attack_bundle["bundle"], attack_bundle["version"] = bundle, version
            return data
        src["attack"] = cached_source("attack", "MITRE ATT&CK Enterprise", _attack, warnings, imeta)
        src["ctid"] = cached_source("ctid-kev", "CTID KEV→ATT&CK mappings",
                                    lambda: I.index_ctid(fetch_json(I.CTID_URL, retries=2, timeout=120)), warnings, imeta)

    # ---- detections
    nuclei_dir = os.environ.get("TW_NUCLEI_DIR")
    commit = os.environ.get("TW_NUCLEI_COMMIT") or None
    live_fetch = not os.environ.get("TW_FIXTURES") and os.environ.get("TW_NUCLEI_FETCH", "1") == "1"
    if not nuclei_dir and live_fetch:
        nuclei_dir, commit = sparse_fetch("https://github.com/projectdiscovery/nuclei-templates.git",
                                          "/*/cves/**", "Nuclei templates", warnings)
    if nuclei_dir and Path(nuclei_dir).is_dir():
        nuclei = index_nuclei(Path(nuclei_dir), commit)
        write_json(VAL_DIR / "nuclei-index.json",
                   {"repo": "projectdiscovery/nuclei-templates", "commit": commit,
                    "indexedAt": iso(now), "count": sum(map(len, nuclei.values())), "templates": nuclei})
        nuclei_meta = {"commit": commit, "indexedAt": iso(now)}
    else:
        cached = read_json(VAL_DIR / "nuclei-index.json", {}) or {}
        nuclei = cached.get("templates", {})
        nuclei_meta = {"commit": cached.get("commit"), "indexedAt": cached.get("indexedAt")}
        if nuclei_dir:
            warnings.append("Nuclei template checkout unavailable; using cached index")
    nmap_dir = os.environ.get("TW_NMAP_DIR")
    nmap_commit = os.environ.get("TW_NMAP_COMMIT") or None
    if not nmap_dir and live_fetch:
        nmap_dir, nmap_commit = sparse_fetch("https://github.com/nmap/nmap.git", "scripts",
                                             "Nmap NSE scripts", warnings)
    if nmap_dir and Path(nmap_dir).is_dir():
        nmap = index_nmap(Path(nmap_dir))
        write_json(VAL_DIR / "nmap-index.json", {"repo": "nmap/nmap", "commit": nmap_commit, "indexedAt": iso(now),
                                                 "count": sum(map(len, nmap.values())), "scripts": nmap})
        nuclei_meta["nmapCommit"] = nmap_commit
    else:
        cached_n = read_json(VAL_DIR / "nmap-index.json", {}) or {}
        nmap = cached_n.get("scripts", {})
        nuclei_meta["nmapCommit"] = cached_n.get("commit")
    reviews = load_reviews(read_json(VAL_DIR / "reviews.json", {"entries": []}))
    detections = merge(combine(nuclei, nmap), reviews)
    playbooks = load_playbooks(read_json(VAL_DIR / "playbooks.json", {"playbooks": []}))
    load_products(read_json(VAL_DIR / "products.json", {"products": []}))

    # ---- EPSS (single file)
    epss_path = CVE_DIR / "epss.json"
    try:
        epss = collect_epss(sorted(universe))
        epss_date = next((e["date"] for e in epss.values() if e.get("date")), None)
        write_json(epss_path, {"date": epss_date, "fetchedAt": iso(now),
                               "note": "Probability estimate; not evidence of exploitation.",
                               "scores": {c: [e["score"], e["percentile"]] for c, e in sorted(epss.items())}})
    except SourceError as exc:
        warnings.append(f"EPSS refresh failed; previous scores kept ({exc})"[:300])

    # ---- records
    records: dict[str, dict] = {}
    quarantined: dict[str, list[str]] = {}
    for cid in universe:
        nvd = nvd_cache.get(cid)
        prov = {
            "nvd": {"url": f"https://nvd.nist.gov/vuln/detail/{cid}", "lastModified": (nvd or {}).get("lastModified")} if nvd else None,
            "kev": {"url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    "catalogVersion": kev.get("catalogVersion"), "fetchedAt": kev["fetchedAt"]} if cid in kev_by else None,
            "detections": {"source": "nuclei-templates / nmap", "commitInStatus": True} if cid in detections else None,
        }
        advs = adv_by.get(cid) or []
        cd = cna_details.get(cid) if not nvd else None
        fb, ident_src = identity_fallback(cid, src, advs, cve5_by.get(cid), cna_found.get(cid), (cd or {}).get("description"))
        r = C.build_record(cid, nvd, kev_by.get(cid), detections.get(cid, []), appears.get(cid, {}), prov, fb)
        r["vendorSource"] = ("CISA KEV" if cid in kev_by else "NVD (CPE)" if (nvd or {}).get("affected") else
                             ident_src if r.get("vendor") or r.get("product") else None)
        r.update(I.assemble(cid, kev_by.get(cid), src, r["exploitRefs"]))
        ex = r["exploitStatus"]
        ex["publicExploitReference"] = r["pocs"]["count"] > 0
        ex["reportedExploitation"] = ", ".join(s["source"] for s in r["exploitation"]["sources"]) or None
        ex["note"] = ("Exploitation reports, public exploit / PoC code and scanner signals are separate evidence; "
                      "none proves a specific asset is vulnerable or compromised. PoC repositories are unvetted.")
        r["curatedPlaybook"] = cid in playbooks
        r["vendorAdvisories"] = advs
        r["vendorPublishedOnly"] = bool(advs) and not nvd and cid not in cve5_by and not cd
        if cd:
            # The official CVE List record (CNA) until NVD processes the CVE.
            r["cveListOnly"] = True
            if cd.get("cvss") and not r.get("cvss"):
                r["cvss"] = dict(cd["cvss"], source="CVE List record (CNA)")
            if cd.get("published") and not r.get("published"):
                r["published"] = cd["published"]
            if not r.get("references"):
                r["references"] = [{"url": u, "tags": []} for u in cd.get("references") or [] if safe_url(u)]
        if not nvd and cid in cve5_by:
            c5 = cve5_by[cid]
            r["cveListOnly"] = True
            if c5.get("cvss") is not None and not r.get("cvss"):
                r["cvss"] = {"version": None, "score": c5["cvss"], "severity": c5.get("sev"), "vector": None, "source": "CVE List record"}
        if advs and not r.get("cvss"):
            best = max((a for a in own_advisories(advs) if a.get("cvss") is not None), key=lambda a: a["cvss"], default=None)
            if best:
                r["cvss"] = {"version": None, "score": best["cvss"], "severity": best.get("severity"), "vector": None,
                             "source": (best.get("vendor") or "vendor") + " advisory"}
        for a in advs:
            if a.get("exploited") and a.get("url"):
                r["exploitation"]["sources"].append({"source": (a.get("vendor") or "Vendor") + " advisory (exploited)",
                                                     "date": (a.get("released") or "")[:10] or None, "url": a["url"]})
                r["exploitation"]["inTheWild"] = True
                break
        if advs and not r.get("published"):
            # Last resort: the earliest advisory naming the CVE (an upper bound on when it became public).
            r["published"] = min((a.get("released") or "9999")[:10] for a in advs).replace("9999", "") or None
        ex["reportedExploitation"] = ", ".join(x["source"] for x in r["exploitation"]["sources"]) or None
        bad = C.validate_record(r)
        if bad:
            # Quarantine this CVE only (docs/PUBLISHING.md): keep its last good published record if that is
            # still valid, otherwise leave it out. Every other CVE still publishes.
            quarantined[cid] = bad
            old = existing.get(cid)
            if old and not C.validate_record(old):
                records[cid] = old
            continue
        records[cid] = r
    if quarantined:
        for cid, bad in sorted(quarantined.items()):
            kept = "kept last good record" if cid in records else "left out"
            print(f"::warning::Quarantined {cid} ({kept}; other CVEs published): {'; '.join(bad)[:400]}")
        warnings.append(f"{len(quarantined)} CVE record(s) failed validation and were quarantined: "
                        + ", ".join(sorted(quarantined)[:20]))
        # Many failures at once means a broken source or parser, not bad individual records: stop.
        if len(quarantined) > max(25, len(records) // 20):
            raise ValueError("Catalog quality gate failed: too many records failed validation "
                             f"({len(quarantined)}), likely a source or parser fault:\n  - "
                             + "\n  - ".join(f"{c}: {'; '.join(e)}" for c, e in list(quarantined.items())[:30]))
    # Completeness gate: every CVE in the CISA KEV catalog must be in the published catalog (by ID, not count).
    # A KEV CVE whose own record failed validation is quarantined (named in the warnings, the rest still
    # publishes); any other KEV CVE missing means a source or pipeline fault, so nothing is published.
    kev_quar = sorted(c for c in kev_by if c not in records and c in quarantined)
    if kev_quar:
        warnings.append(f"{len(kev_quar)} CISA KEV CVE(s) left out after failing validation: " + ", ".join(kev_quar[:20]))
    kev_missing = sorted(c for c in kev_by if c not in records and c not in quarantined)
    if kev_missing:
        raise ValueError(f"Catalog is missing {len(kev_missing)} CISA KEV CVE(s) — refusing to publish: "
                         + ", ".join(kev_missing[:20]))

    # ---- significance scoring v1.1 (validation/scoring.json; AEGIS Weighting and Tracking Criteria)
    scfg = read_json(VAL_DIR / "scoring.json", None)
    sig: dict[str, dict] = {}
    if scfg is None:
        warnings.append("validation/scoring.json not found; significance not computed")
    else:
        cerrs = SC.validate_config(scfg)
        if cerrs:  # a broken rules file is a software fault, not a data problem: stop
            raise ValueError("scoring.json invalid:\n  - " + "\n  - ".join(cerrs[:30]))
        epss_scores = (read_json(epss_path, {}) or {}).get("scores", {})
        deltas: dict[str, float] = {}
        if os.environ.get("TW_EPSS_DELTA", "1") == "1":
            try:
                deltas = SC.epss_deltas(epss_scores, scfg, lambda u: fetch_json(u, retries=2, timeout=60))
            except SourceError as exc:
                warnings.append(f"EPSS 7-day history unavailable; floor F7 uses the current score only ({exc})"[:300])
        sig, serrs = SC.score_all(records, epss_scores, scfg, now, deltas)
        if serrs and scfg.get("status") == "active":  # pages filter on tiers: a breach must never publish
            raise ValueError("Significance quality gate failed (hard tracking rule):\n  - " + "\n  - ".join(serrs[:30]))
        for e in serrs[:50]:
            print(f"::warning::Significance (shadow): {e}")
        if serrs:
            warnings.append(f"{len(serrs)} significance hard-rule breach(es) in shadow mode; not blocking")
        for cid, s in sig.items():
            records[cid]["significance"] = s

    # ---- rejected and empty CVE IDs. A CVE the CVE Program rejected (ledger from the advisory collector,
    # or NVD status "Rejected"), or a CVE List record with no title, vendor or description, is not kept,
    # unless it is still under investigation: tracked (Emerging or higher), KEV-listed, reported exploited
    # or in a brief. Those stay, and a rejected one is flagged for review.
    ledger = (read_json(DATA_DIR / "advisories" / "rejected.json", {}) or {}).get("cves") or {}
    def _empty(r: dict) -> bool:
        return bool(r.get("cveListOnly")) and not r.get("vendor") and not r.get("product") and \
            str(r.get("description") or r["cve"]).strip() in ("", r["cve"])
    dropped, kept_rej = [], []
    for cid in list(records):
        r = records[cid]
        rejected = cid in ledger or str(r.get("nvdStatus") or "").lower() == "rejected"
        if not (rejected or _empty(r)):
            continue
        busy = (r.get("significance") or {}).get("tracked") or cid in kev_by or cid in exploited or cid in brief_cves
        if busy:
            if rejected:
                r["cveRejected"] = {"date": (ledger.get(cid) or {}).get("date"), "duplicateOf": (ledger.get(cid) or {}).get("duplicateOf")}
                kept_rej.append(cid)
            continue
        del records[cid]
        sig.pop(cid, None)
        dropped.append(cid)
    if dropped:
        print(f"Dropped {len(dropped)} rejected or empty CVE IDs (not tracked, not exploited)")
    if kept_rej:
        warnings.append(f"{len(kept_rej)} rejected CVE(s) kept because they are tracked or exploited; review: " + ", ".join(sorted(kept_rej)[:15]))

    # ---- write (only changed files), prune removed
    written = 0
    for cid, r in records.items():
        path = CVE_DIR / cid.split("-")[1] / f"{cid}.json"
        old = existing.get(cid)
        if old != json.loads(json.dumps(r)):
            write_json(path, r)
            written += 1
    removed = 0
    for cid in set(existing) - set(records):
        (CVE_DIR / cid.split("-")[1] / f"{cid}.json").unlink(missing_ok=True)
        removed += 1
    try:   # vendor/product suggestions: major vendors and products that have CVEs in this catalog
        from tw.products import build as build_products
        pm = build_products(records, DATA_DIR / "cpe", iso(now))
        print(f"Search suggestions: {pm['vendors']} vendors, {pm['products']} products")
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Vendor/product suggestions not refreshed ({exc})"[:300])
    rows = sorted((C.index_row(r) for r in records.values()), key=lambda x: (x[8] or "", x[0]), reverse=True)
    # ---- findability gate: canary searches must still find their CVE and every KEV CVE must be nameable
    canaries = (read_json(VAL_DIR / "search-canaries.json", {}) or {}).get("canaries") or []
    f_errs, f_warns = C.findability_problems(rows, C.INDEX_FIELDS, canaries, now)
    warnings.extend(f_warns)
    if f_errs:
        raise ValueError("Catalog findability check failed — refusing to publish:\n  - " + "\n  - ".join(f_errs[:30]))
    # ---- Threat Map: sourced relationships from MITRE ATT&CK (keeps the last good file on any failure)
    try:
        bundle = (locals().get("attack_bundle") or {}).get("bundle")
        if bundle:
            from tw.relationships import build_graph
            from tw.validate import validate_relationships
            info = {r["cve"]: {"product": f"{r.get('vendor') or ''} {r.get('product') or ''}".strip() or None,
                               "kev": bool((r.get("kev") or {}).get("dateAdded")) if isinstance(r.get("kev"), dict) else bool(r.get("kev")),
                               "cvss": (r.get("cvss") or {}).get("score") if isinstance(r.get("cvss"), dict) else r.get("cvss")}
                    for r in records.values()}
            graph = build_graph(bundle, info, attack_bundle.get("version"), iso(now))
            # every CVE ATT&CK ties to a group/campaign/malware: lets a Threat Map search draw any of them
            try:
                from tw.relationships import build_cve_index
                cidx = build_cve_index(bundle, iso(now))
                if cidx["count"] > 50:
                    write_json(DATA_DIR / "cve-index.json", cidx)
                    print(f"CVE index: {cidx['count']} CVEs linked to ATT&CK groups/campaigns")
            except Exception as exc:  # noqa: BLE001 — keep the previous index
                print(f"CVE index not refreshed: {exc}", file=sys.stderr)
            # IOCs (CISA advisories cited by ATT&CK + abuse.ch ThreatFox); a failing source keeps its last IOCs
            try:
                from tw.relationships import add_iocs, ioc_queries
                from tw.iocs import DIAG, cisa_iocs, threatfox_iocs
                codes, names = ioc_queries(graph, bundle)
                cisa, cisa_ok = cisa_iocs(set().union(*codes.values()) if codes else set())
                tfx, tf_ok = threatfox_iocs(names)
                n_ioc = add_iocs(graph, codes, cisa, tfx, iso(now))
                old = read_json(DATA_DIR / "relationships.json", {}) or {}
                keep = {"CISA advisory": not cisa_ok, "abuse.ch ThreatFox": not tf_ok}
                ids = {n["id"] for n in graph["nodes"]}
                old_ioc = {n["id"]: n for n in old.get("nodes", []) if n.get("type") == "ioc" and keep.get(n.get("source"))}
                for e in old.get("edges", []):
                    if e.get("target") in old_ioc and e.get("source") in ids:
                        if e["target"] not in ids:
                            graph["nodes"].append(old_ioc[e["target"]]); ids.add(e["target"])
                        graph["edges"].append({**e, "id": f"e{len(graph['edges']) + 1}"})
                print(f"Threat Map IOCs: {n_ioc} new from {len(cisa)} CISA advisories and {len(tfx)} ThreatFox tags"
                      + ("" if cisa_ok and tf_ok else " (a source failed; kept its previous IOCs)"))
                print("IOC sources: " + (" | ".join(DIAG) or "no queries"))
            except Exception as exc:  # IOCs are optional
                warnings.append(f"Threat Map IOCs skipped: {exc}")
            gerrs = validate_relationships(graph)
            if gerrs or not graph["edges"]:
                warnings.append("Threat Map not rebuilt: " + "; ".join(gerrs[:3] or ["no ATT&CK campaign links"]))
            else:
                write_json(DATA_DIR / "relationships.json", graph)
    except Exception as exc:  # never block the catalog on the map
        warnings.append(f"Threat Map not rebuilt: {exc}")

    write_json(CVE_DIR / "cna.json", CNA.prune(cna_cache, set(records), {c for c in records if not nvd_cache.get(c)}))
    write_json(CVE_DIR / "index.json", {"schemaVersion": 1, "generatedAt": iso(now), "fields": C.INDEX_FIELDS,
                                        "count": len(rows), "items": rows})
    if sig:  # compact tracked list (tier >= Emerging) for pages that only need to know what is significant
        write_json(CVE_DIR / "tracked.json", {
            "schemaVersion": 1, "generatedAt": iso(now), "scoringVersion": scfg["version"],
            "codes": {v: k for k, v in SC.TIER_CODES.items()},
            "cves": {c: SC.TIER_CODES[s["tier"]] for c, s in sorted(sig.items()) if s["tracked"]}})
    if nvd_ok:
        write_json(CVE_DIR / "state.json", {"nvdCursor": iso(now), "scope": scope,
                                            "nvdTried": {c: d for c, d in sorted(nvd_tried.items()) if c in records and c not in nvd_cache}})
    vonly = sum(1 for r in records.values() if r.get("vendorPublishedOnly"))
    pending = sum(1 for r in records.values() if r["nvdPending"] and not r.get("vendorPublishedOnly"))
    pending_x = sum(1 for r in records.values() if r["nvdPending"] and not r.get("vendorPublishedOnly")
                    and (r["exploitation"]["inTheWild"] or r.get("kev")))
    if pending:
        warnings.append(f"{pending} CVEs awaiting NVD enrichment, {pending_x} of them exploited (filled over the next runs; "
                        "shown from the CVE List record and vendor advisories meanwhile)")
    if vonly:
        print(f"{vonly} vendor-published CVEs have no NVD record yet (shown from vendor advisories)")
    return {
        "coverage": (f"Every CVE published in the last {RETAIN_DAYS} days"
                     + (f" with CVSS ≥ {C.MIN_CVSS:g}" if C.MIN_CVSS > 0 else "")
                     + ", every CISA KEV CVE, every zero-day tracked by Google Project Zero, exploited CVEs "
                       "reported by ENISA EUVD" + (" and VulnCheck KEV" if src.get("vulncheck") else "")
                     + ", and every CVE featured in a ThreatWatch brief."),
        "counts": {"total": len(records), "kev": len(kev_by),
                   "zeroDay": sum(1 for r in records.values() if r["exploitation"]["zeroDay"]),
                   "inTheWild": sum(1 for r in records.values() if r["exploitation"]["inTheWild"]),
                   "withPoc": sum(1 for r in records.values() if r["pocs"]["count"]),
                   "withAttack": sum(1 for r in records.values() if r["attack"]["techniques"] or r["intel"]["groups"]),
                   "withDetection": sum(1 for r in records.values() if r["detections"]),
                   "nvdPending": pending, "nvdPendingExploited": pending_x, "nvdSynced": synced, "nvdLookups": looked,
                   "written": written, "removed": removed},
        "significance": SC.summary(sig, scfg) if sig else None,
        "sources": {"kevCatalogVersion": kev.get("catalogVersion"), "nucleiCommit": nuclei_meta.get("commit"),
                    "nucleiIndexedAt": nuclei_meta.get("indexedAt"), "nmapCommit": nuclei_meta.get("nmapCommit"),
                    "curatedPlaybooks": len(playbooks), "intel": imeta,
                    "nvdSyncOk": nvd_ok},
    }


def sparse_fetch(repo: str, pattern: str, label: str, warnings: list[str]) -> tuple[str | None, str | None]:
    """Shallow sparse clone of public *metadata* (templates/scripts are indexed, never executed)."""
    import subprocess
    import tempfile
    dest = Path(tempfile.mkdtemp(prefix="twsrc-")) / "repo"
    cmds = [["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", repo, str(dest)],
            ["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", pattern]]
    try:
        for c in cmds:
            subprocess.run(c, check=True, timeout=600, capture_output=True)
        commit = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"], check=True,
                                capture_output=True, text=True, timeout=30).stdout.strip()
        return str(dest), commit
    except (OSError, subprocess.SubprocessError) as exc:
        warnings.append(f"Could not fetch {label}; using cached index ({type(exc).__name__})")
        return None, None


def brief_appearances() -> tuple[set[str], dict[str, dict]]:
    appears: dict[str, dict] = {}
    for p in sorted((DATA_DIR / "briefs").glob("????-??-??.json")):
        b = read_json(p, {}) or {}
        for c in b.get("cves", []):
            appears.setdefault(c["cve"], {}).setdefault("briefs", []).append(p.stem)
    for p in sorted((DATA_DIR / "monthly").glob("????-??.json")):
        m = read_json(p, {}) or {}
        for e in m.get("events", []):
            months = appears.setdefault(e["cve"], {}).setdefault("months", [])
            if p.stem not in months:
                months.append(p.stem)
    briefs = {c for c, a in appears.items() if a.get("briefs")}
    return briefs, appears


if __name__ == "__main__":
    sys.exit(main())
