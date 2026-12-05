"""Public CVE catalog for Vulnerability Validation (Phase 1, read-only).

Coverage (by design, stated on the page):
  * every CVE published within RETAIN_DAYS (90; optional TW_MIN_CVSS floor, default 0),
    kept current by an incremental NVD lastModified sync;
  * every CVE in the CISA KEV catalog;
  * every zero-day / exploited CVE from Google Project Zero, ENISA EUVD and
    VulnCheck KEV (see intel.py);
  * every CVE that appeared in a ThreatWatch daily brief.

Each CVE is one JSON file (changes only when NVD/KEV change). EPSS lives in a
single epss.json so daily score updates don't rewrite thousands of files.
"""
from __future__ import annotations

import os
import re
import time
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

from .common import SourceError, UTC, fetch_json, is_cve, iso, safe_url
from .sources import NVD_URL, _parse_nvd

SCHEMA_VERSION = 1
NVD_PAGE = 2000
NVD_MAX_WINDOW = timedelta(days=119)
MIN_CVSS = float(os.environ.get("TW_MIN_CVSS", "0"))  # 0 = every published CVE in the window


def _nvd_time(dt: datetime) -> str:
    return quote(dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00"), safe="")


def nvd_modified_since(start: datetime, end: datetime, field: str = "lastMod") -> list[dict]:
    """All non-rejected NVD CVE records modified (field="lastMod") or published (field="pub")
    in [start, end], paginated."""
    key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": key} if key else {}
    pause = 0 if os.environ.get("TW_FIXTURES") else (0.7 if key else 6.5)
    out: list[dict] = []
    win_start = start
    while win_start < end:
        win_end = min(end, win_start + NVD_MAX_WINDOW)
        index = 0
        while True:
            url = (f"{NVD_URL}?{field}StartDate={_nvd_time(win_start)}&{field}EndDate={_nvd_time(win_end)}"
                   f"&resultsPerPage={NVD_PAGE}&startIndex={index}&noRejected")
            raw = fetch_json(url, headers=headers, retries=4, backoff=10)
            if not isinstance(raw, dict) or "vulnerabilities" not in raw:
                raise SourceError("NVD bulk response missing 'vulnerabilities'")
            page = [v.get("cve", {}) for v in raw["vulnerabilities"]]
            out.extend(page)
            total = int(raw.get("totalResults", 0))
            index += len(page)
            if not page or index >= total:
                break
            time.sleep(pause)
        win_start = win_end
        time.sleep(pause)
    return out


def parse_nvd_full(rec: dict) -> dict:
    """NVD record -> catalog fields (CVSS, CPE configuration, tagged references)."""
    base = _parse_nvd(rec)
    affected, truncated = [], False
    for conf in rec.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                parts = re.split(r"(?<!\\)[:]", str(m.get("criteria", "")))
                if len(parts) != 13 or parts[:2] != ["cpe", "2.3"]:
                    continue
                part, vendor, product, version = parts[2], parts[3], parts[4], parts[5]
                if part not in ("a", "o", "h") or vendor in ("", "*", "-") or product in ("", "*", "-"):
                    continue
                rng = []
                if m.get("versionStartIncluding"):
                    rng.append(f">= {m['versionStartIncluding']}")
                if m.get("versionStartExcluding"):
                    rng.append(f"> {m['versionStartExcluding']}")
                if m.get("versionEndIncluding"):
                    rng.append(f"<= {m['versionEndIncluding']}")
                if m.get("versionEndExcluding"):
                    rng.append(f"< {m['versionEndExcluding']}")
                if not rng:
                    rng.append("any version (CPE wildcard)" if version == "*" else "version not applicable" if version == "-" else f"= {version}")
                item = {"vendor": vendor, "product": product, "versions": ", ".join(rng), "part": part}
                if item not in affected:
                    if len(affected) >= 25:
                        truncated = True
                        continue
                    affected.append(item)
    refs = []
    for r in rec.get("references", [])[:40]:
        u = safe_url(r.get("url"))
        if u:
            refs.append({"url": u, "tags": [t for t in r.get("tags", []) if isinstance(t, str)]})
    cwes = sorted({d.get("value") for w in rec.get("weaknesses", []) for d in w.get("description", [])
                   if str(d.get("value", "")).startswith("CWE-")})
    return {
        "published": base["published"], "lastModified": base["lastModified"], "status": base["status"],
        "description": base["description"], "cvss": base["cvss"], "cwes": cwes,
        "affected": affected, "affectedTruncated": truncated, "references": refs,
    }


def build_record(cve: str, nvd: dict | None, kev: dict | None, detections: list[dict],
                 appears: dict, prov: dict, fallback: dict | None = None) -> dict:
    nvd = nvd or {}
    refs = nvd.get("references", [])
    exploit_refs = [r["url"] for r in refs if "Exploit" in r["tags"]][:6]
    fix_refs = [r for r in refs if set(r["tags"]) & {"Patch", "Mitigation"}][:6]
    vendor_refs = [r for r in refs if "Vendor Advisory" in r["tags"]][:6]
    affected = nvd.get("affected") or []
    vendor, product = (kev["vendor"], kev["product"]) if kev else _primary(affected)
    # Advisory publishers and feed labels are not authoritative affected-product identities.
    identity = {"source": "CISA KEV" if kev else "NVD CPE" if vendor else None,
                "status": "identified" if kev else "candidate" if vendor else "unresolved"}
    return {
        "schemaVersion": SCHEMA_VERSION,
        "cve": cve,
        "vendor": vendor,
        "product": product,
        "productIdentity": identity,
        "title": kev["name"] if kev else None,
        "description": nvd.get("description") or (kev or {}).get("description") or (fallback or {}).get("description"),
        "published": nvd.get("published"),
        "lastModified": nvd.get("lastModified"),
        "nvdStatus": nvd.get("status"),
        "nvdPending": not nvd,
        "cvss": nvd.get("cvss"),
        "cwes": nvd.get("cwes") or (kev or {}).get("cwes") or [],
        "affected": affected,
        "affectedTruncated": nvd.get("affectedTruncated", False),
        "kev": ({"dateAdded": kev["dateAdded"], "dueDate": kev["dueDate"], "ransomware": kev["ransomware"],
                 "requiredAction": kev["requiredAction"]} if kev else None),
        "exploitStatus": {
            "kevListed": bool(kev),
            "publicExploitReference": bool(exploit_refs),
            "reportedExploitation": "CISA KEV" if kev else None,
            "note": "KEV listing, public exploit references and scanner signals are separate evidence; none proves a specific asset is compromised.",
        },
        "exploitRefs": exploit_refs,
        "fixRefs": fix_refs,
        "vendorRefs": vendor_refs,
        "references": refs[:20],
        "detections": detections,
        "appearsIn": appears,
        "provenance": prov,
    }


def _primary(affected: list[dict]) -> tuple[str | None, str | None]:
    """Return a candidate only when affected CPEs identify one unique product."""
    pairs = {(a["vendor"], a["product"]) for a in affected}
    if len(pairs) != 1:
        return None, None
    v, p = next(iter(pairs))
    return v.replace("_", " ").title(), p.replace("_", " ").title()


def index_row(r: dict) -> list:
    cv = r.get("cvss") or {}
    return [r["cve"], r.get("vendor") or "", r.get("product") or "", cv.get("score"),
            (cv.get("severity") or "").upper() or None, 1 if r["kev"] else 0,
            1 if any(d["reviewStatus"] != "rejected" for d in r["detections"]) else 0,
            1 if r["exploitStatus"]["publicExploitReference"] else 0,
            (r.get("published") or "")[:10] or None,
            1 if r["fixRefs"] else 0,
            1 if (r.get("exploitation") or {}).get("zeroDay") else 0,
            1 if (r.get("exploitation") or {}).get("inTheWild") else 0,
            (r.get("pocs") or {}).get("count", 0),
            1 if (r.get("attack") or {}).get("techniques") or (r.get("intel") or {}).get("groups") else 0,
            (2 if r.get("vendorPublishedOnly") else 1) if r.get("vendorAdvisories") else 0,
            (r.get("significance") or {}).get("tier")]


INDEX_FIELDS = ["cve", "vendor", "product", "cvss", "severity", "kev", "detection",
                "exploitRef", "published", "fixRef", "zeroDay", "itw", "poc", "attack", "vendorAdv", "tier"]


def keep_non_kev(nvd: dict, now: datetime, retain_days: int) -> bool:
    """Recently published, not rejected (and at or above TW_MIN_CVSS when that is set)."""
    score = (nvd.get("cvss") or {}).get("score")
    pub = nvd.get("published")
    if not pub or str(nvd.get("status") or "").lower() == "rejected":
        return False
    if MIN_CVSS > 0 and (score is None or score < MIN_CVSS):
        return False
    try:
        published = datetime.fromisoformat(pub.replace("Z", "+00:00"))
    except ValueError:
        return False
    if published.tzinfo is None:
        published = published.replace(tzinfo=UTC)
    return published >= now - timedelta(days=retain_days)


def validate_record(r: Any) -> list[str]:
    errs = []
    if not isinstance(r, dict) or not is_cve(r.get("cve")):
        return ["record without valid cve"]
    c = r["cve"]
    cv = r.get("cvss")
    if cv is not None and cv.get("score") is not None and not (0 <= float(cv["score"]) <= 10):
        errs.append(f"{c}: CVSS out of range")
    for k in ("exploitRefs",):
        if not all(safe_url(u) for u in r.get(k, [])):
            errs.append(f"{c}: unsafe {k}")
    for k in ("fixRefs", "vendorRefs", "references"):
        if not all(safe_url(x.get("url")) for x in r.get(k, [])):
            errs.append(f"{c}: unsafe {k}")
    for d in r.get("detections", []):
        if d.get("url") is not None and not safe_url(d["url"]):
            errs.append(f"{c}: unsafe detection url")
        if d.get("reviewStatus") not in ("reviewed", "unreviewed", "rejected"):
            errs.append(f"{c}: bad detection reviewStatus")
    if r.get("nvdPending") and not r.get("kev") and not (r.get("exploitation") or {}).get("sources") \
            and not r.get("vendorAdvisories") and not r.get("cveListOnly"):
        errs.append(f"{c}: record has neither NVD data nor an exploitation source")
    for s in (r.get("exploitation") or {}).get("sources", []):
        if not safe_url(s.get("url")):
            errs.append(f"{c}: unsafe exploitation source url")
    zd = r.get("zeroDay") or {}
    for k in ("advisoryUrl", "analysisUrl", "rcaUrl"):
        if zd.get(k) is not None and not safe_url(zd[k]):
            errs.append(f"{c}: unsafe zeroDay.{k}")
    for a in r.get("vendorAdvisories") or []:
        if a.get("url") is not None and not safe_url(a["url"]):
            errs.append(f"{c}: unsafe vendor advisory url")
        for f in a.get("fixes") or []:
            if f.get("url") is not None and not safe_url(f["url"]):
                errs.append(f"{c}: unsafe vendor fix url")
    pocs = r.get("pocs") or {}
    for k in ("metasploit", "exploitdb", "github", "vulncheckXdb"):
        for x in pocs.get(k, []):
            if x.get("url") is not None and not safe_url(x["url"]):
                errs.append(f"{c}: unsafe pocs.{k} url")
    if not all(safe_url(u) for u in pocs.get("nvdTagged", [])):
        errs.append(f"{c}: unsafe pocs.nvdTagged url")
    intel = r.get("intel") or {}
    for k in ("groups", "campaigns", "software", "exploitationReports"):
        for x in intel.get(k, []):
            if x.get("url") is not None and not safe_url(x["url"]):
                errs.append(f"{c}: unsafe intel.{k} url")
    for t in (r.get("attack") or {}).get("techniques", []):
        if not re.match(r"^T\d{4}(\.\d{3})?$", str(t.get("id"))) or (t.get("url") and not safe_url(t["url"])):
            errs.append(f"{c}: bad ATT&CK technique")
    return errs


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


__all__ = ["nvd_modified_since", "parse_nvd_full", "build_record", "index_row", "INDEX_FIELDS",
           "keep_non_kev", "validate_record", "parse_ts", "iso"]
