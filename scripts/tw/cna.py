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


def lookup(cves: list[str], cache: dict, fetch: Callable[[str], Any], now: datetime, *,
           limit: int = 4000, workers: int = 12) -> tuple[int, int, list[str]]:
    """Fill `cache` ({"found": {cve: [vendor, product]}, "missing": {cve: "YYYY-MM-DD"}}) for CVEs not yet
    known. Returns (looked up, found, errors). Never raises: a failed lookup is retried next run."""
    found, missing = cache.setdefault("found", {}), cache.setdefault("missing", {})
    retry_before = (now - timedelta(days=RETRY_MISSING_DAYS)).date().isoformat()
    todo = [c for c in cves if c not in found and (c not in missing or missing[c] < retry_before) and record_url(c)]
    todo = sorted(todo, key=lambda c: [-int(x) for x in c.split("-")[1:]])[:max(0, limit)]  # newest first
    errors: list[str] = []

    def one(c: str):
        try:
            return c, identity(fetch(record_url(c))), None
        except Exception as exc:  # 404 (not published yet), network: retried on a later run
            return c, None, str(exc)[:160]

    got = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for c, ident, err in pool.map(one, todo):
            if err:
                if "404" in err:
                    missing[c] = now.date().isoformat()
                else:
                    errors.append(f"{c}: {err}")
                continue
            if ident:
                found[c] = list(ident)
                missing.pop(c, None)
                got += 1
            else:
                missing[c] = now.date().isoformat()
    return len(todo), got, errors


def prune(cache: dict, keep: set[str]) -> dict:
    return {"schemaVersion": 1,
            "note": "Vendor/product as published in the official CVE List record (CNA, else CISA ADP). Cache; generated.",
            "found": {c: v for c, v in sorted(cache.get("found", {}).items()) if c in keep},
            "missing": {c: d for c, d in sorted(cache.get("missing", {}).items()) if c in keep}}
