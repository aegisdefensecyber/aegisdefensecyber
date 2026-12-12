"""Vendor / product from the official CVE List record (CVE Program, cvelistV5).

NVD often has a record for a new CVE long before it adds CPE configurations, so NVD alone leaves the
vendor and product blank for a large share of recent CVEs. The CVE List record carries the vendor and
product as the CNA (the organisation that assigned the CVE) published them, and CISA's ADP container
often fills them in when the CNA wrote "n/a". This module reads those, fetches missing records from the
public raw copy of github.com/CVEProject/cvelistV5 (the same files the CVE Validator page reads), and
keeps a small cache so each CVE is looked up once.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any, Callable

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"
PLACEHOLDER = {"", "n/a", "na", "n.a.", "none", "unknown", "unspecified", "not applicable", "-", "*", "vendor", "product"}
CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
RETRY_MISSING_DAYS = 7   # a CVE whose record named no vendor/product is asked again after a week


def record_url(cve: str) -> str | None:
    m = CVE_RE.match(cve)
    if not m:
        return None
    year, num = m.group(1), m.group(2)
    return f"{RAW}{year}/{num[:-3] or '0'}xxx/{cve}.json"


def _clean(v: Any) -> str | None:
    s = re.sub(r"\s+", " ", str(v or "")).strip()
    return None if s.lower() in PLACEHOLDER or len(s) > 120 else s


def _strip_vendor(vendor: str, product: str) -> str:
    """'Microsoft Windows Server' with vendor 'Microsoft' -> 'Windows Server' (as the catalog shows vendor + product)."""
    if product.lower().startswith(vendor.lower() + " ") and len(product) > len(vendor) + 1:
        return product[len(vendor) + 1:]
    return product


def identity(record: Any) -> tuple[str, str] | None:
    """(vendor, product) from a CVE JSON 5 record: the CNA's first usable pair, else CISA ADP's."""
    if not isinstance(record, dict):
        return None
    cont = record.get("containers") or {}
    blocks = [cont.get("cna") or {}] + [a for a in cont.get("adp") or [] if isinstance(a, dict)]
    for block in blocks:
        for a in block.get("affected") or []:
            if not isinstance(a, dict):
                continue
            vendor, product = _clean(a.get("vendor")), _clean(a.get("product"))
            if vendor and product:
                return vendor, _strip_vendor(vendor, product)
    # vendor known but every product placeholder (or the reverse): keep what is real
    for block in blocks:
        for a in block.get("affected") or []:
            if isinstance(a, dict):
                vendor, product = _clean(a.get("vendor")), _clean(a.get("product"))
                if vendor or product:
                    return vendor or "", product or ""
    return None


_SEV = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
_METRIC_ORDER = (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0"), ("cvssV2_0", "2.0"))
DESC_MAX = 700
REFRESH_DETAILS_DAYS = 14   # CNAs revise descriptions and scores; re-read a CVE's record every two weeks


def _cvss(blocks: list[dict]) -> dict | None:
    """The CNA's own CVSS (3.1, then 3.0, 4.0, 2.0); CISA ADP's only when the CNA gave none."""
    for block in blocks:
        for key, ver in _METRIC_ORDER:
            for m in block.get("metrics") or []:
                v = (m or {}).get(key) if isinstance(m, dict) else None
                if not isinstance(v, dict):
                    continue
                try:
                    score = float(v.get("baseScore"))
                except (TypeError, ValueError):
                    continue
                if not 0 <= score <= 10:
                    continue
                sev = str(v.get("baseSeverity") or "").upper()
                vec = v.get("vectorString")
                return {"version": ver, "score": score, "severity": sev if sev in _SEV else None,
                        "vector": vec if isinstance(vec, str) and len(vec) < 200 else None}
    return None


def details(record: Any) -> dict | None:
    """Description, CVSS, publication date and reference URLs from a CVE JSON 5 record, as the CNA
    published them. Used for CVEs NVD has not processed yet, so the catalog never has to borrow these
    from a vendor advisory that covers many CVEs at once."""
    if not isinstance(record, dict):
        return None
    meta = record.get("cveMetadata") or {}
    if str(meta.get("state") or "").upper() == "REJECTED":
        return None
    cont = record.get("containers") or {}
    cna_b = cont.get("cna") or {}
    blocks = [cna_b] + [a for a in cont.get("adp") or [] if isinstance(a, dict)]
    desc = None
    for d in cna_b.get("descriptions") or []:
        if isinstance(d, dict) and str(d.get("lang") or "").lower().startswith("en") and d.get("value"):
            desc = re.sub(r"\s+", " ", str(d["value"])).strip()
            break
    if desc and len(desc) > DESC_MAX:
        desc = desc[:DESC_MAX - 1].rsplit(" ", 1)[0] + "…"
    refs = []
    for r in cna_b.get("references") or []:
        u = (r or {}).get("url") if isinstance(r, dict) else None
        if isinstance(u, str) and u.startswith("https://") and u not in refs:
            refs.append(u)
    pub = str(meta.get("datePublished") or "")[:10] or None
    out = {"description": desc, "cvss": _cvss(blocks), "published": pub, "references": refs[:8]}
    return out if any(out.values()) else None


def lookup(cves: list[str], cache: dict, fetch: Callable[[str], Any], now: datetime, *,
           limit: int = 4000, workers: int = 12, detail_for: set[str] | None = None) -> tuple[int, int, list[str]]:
    """Fill `cache` ({"found": {cve: [vendor, product]}, "missing": {cve: "YYYY-MM-DD"},
    "details": {cve: {...}}}) for CVEs not yet known. CVEs in `detail_for` (no NVD record yet) also keep
    the record's description, CVSS, date and references, re-read every REFRESH_DETAILS_DAYS.
    Returns (looked up, found, errors). Never raises: a failed lookup is retried next run."""
    found, missing = cache.setdefault("found", {}), cache.setdefault("missing", {})
    det = cache.setdefault("details", {})
    detail_for = detail_for or set()
    today = now.date().isoformat()
    retry_before = (now - timedelta(days=RETRY_MISSING_DAYS)).date().isoformat()
    refresh_before = (now - timedelta(days=REFRESH_DETAILS_DAYS)).date().isoformat()

    def due(c: str) -> bool:
        if not record_url(c):
            return False
        if c in missing and missing[c] >= retry_before:
            return False
        if c not in found and c not in det:
            return True
        return c in detail_for and (det.get(c) or {}).get("fetched", "") < refresh_before

    todo = sorted({c for c in list(cves) + sorted(detail_for) if due(c)},
                  key=lambda c: [-int(x) for x in c.split("-")[1:]])[:max(0, limit)]  # newest first
    errors: list[str] = []

    def one(c: str):
        try:
            rec = fetch(record_url(c))
            return c, identity(rec), details(rec) if c in detail_for else None, None
        except Exception as exc:  # 404 (not published yet), network: retried on a later run
            return c, None, None, str(exc)[:160]

    got = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for c, ident, info, err in pool.map(one, todo):
            if err:
                if "404" in err:
                    missing[c] = today
                else:
                    errors.append(f"{c}: {err}")
                continue
            if info:
                det[c] = dict(info, fetched=today)
            if ident:
                found[c] = list(ident)
                missing.pop(c, None)
                got += 1
            elif not info:
                missing[c] = today
    return len(todo), got, errors


def prune(cache: dict, keep: set[str], keep_details: set[str] | None = None) -> dict:
    kd = keep if keep_details is None else keep_details
    return {"schemaVersion": 1,
            "note": "Vendor/product as published in the official CVE List record (CNA, else CISA ADP); for CVEs NVD "
                    "has not processed, also the record's description, CVSS, date and references. Cache; generated.",
            "found": {c: v for c, v in sorted(cache.get("found", {}).items()) if c in keep},
            "missing": {c: d for c, d in sorted(cache.get("missing", {}).items()) if c in keep},
            "details": {c: d for c, d in sorted(cache.get("details", {}).items()) if c in kd}}
