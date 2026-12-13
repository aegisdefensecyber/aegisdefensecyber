"""Company lookup index for the Monthly Summary search: which organisations are associated with a cyber incident in
the last 12 months, how many, and how that compares with peers in the same industry.

Built only from the PUBLIC monthly files (threatwatch/data/incidents/monthly/*.json), so it never lists anything
the monthly pages do not already list (restricted research datasets are counted there, never named).
"""
from __future__ import annotations

import json
import re
import statistics
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

from . import incidents as I

SCHEMA_VERSION = 1

# Short names people type for well-known organisations (the KNOWN_ORGS name is always searchable too).
ALIASES = {
    "JPMorgan Chase & Co.": ["jpmorgan", "jp morgan", "chase", "jpmorgan chase", "jpmc"],
    "Bank of America": ["bofa", "bank of america", "boa"], "Citigroup": ["citi", "citibank"],
    "American Express": ["amex"], "UnitedHealth Group": ["unitedhealth", "change healthcare", "optum"],
    "Charles Schwab": ["schwab"], "Marks & Spencer": ["m&s", "marks and spencer"], "The Home Depot": ["home depot"],
    "Lloyds Banking Group": ["lloyds"], "U.S. Bancorp": ["us bank", "u.s. bank"],
}
_GENERIC_NAME = re.compile(r"^(?:company|victim|organi[sz]ation|unknown|unnamed|redacted)\b|#\d", re.I)


def norm(name: str) -> str:
    plain = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode()
    return I._norm_victim(plain)


def canonical(name: str) -> tuple[str, str | None]:
    """A victim name as the index files it: known organisations under one name and industry."""
    k = I.known_org(name)
    return (k[0], k[1]) if k else (name.strip(), None)


def build(monthly_dir: Path) -> dict:
    index = json.loads((monthly_dir / "index.json").read_text(encoding="utf-8"))
    months = [m["month"] for m in index.get("months", [])]
    orgs: dict[str, dict] = {}
    for m in months:
        f = monthly_dir / f"{m}.json"
        if not f.exists():
            continue
        doc = json.loads(f.read_text(encoding="utf-8"))
        for i, e in enumerate(doc.get("events") or []):
            v = (e.get("victim") or "").strip()
            if not v or _GENERIC_NAME.search(v):
                continue
            name, ksec = canonical(v)
            key = norm(name)
            if len(key) < 3:
                continue
            o = orgs.setdefault(key, {"name": name, "sectors": Counter(), "ksec": ksec, "status": Counter(),
                                      "types": Counter(), "last": "", "refs": []})
            if ksec:
                o["ksec"], o["name"] = ksec, name
            o["sectors"][e.get("sector") or "Unknown"] += 1
            o["status"][e.get("status") or "reported"] += 1
            o["types"][e.get("type") or "Unclassified"] += 1
            o["last"] = max(o["last"], e.get("date") or "")
            o["refs"].append([m, i])

    rows = []
    for o in orgs.values():
        sector = o["ksec"] or next((s for s, _ in o["sectors"].most_common() if s not in ("Unknown", "Other")),
                                   o["sectors"].most_common(1)[0][0])
        st = o["status"]
        rows.append({"n": o["name"], "s": sector, "t": len(o["refs"]), "c": st.get("confirmed", 0),
                     "cl": st.get("claimed", 0), "r": st.get("reported", 0) + st.get("attributed", 0),
                     "l": o["last"], "ty": dict(o["types"].most_common(4)), "e": o["refs"][-40:]})
    rows.sort(key=lambda r: (-r["t"], r["n"].lower()))

    by_sector: dict[str, list[int]] = defaultdict(list)
    for r in rows:
        by_sector[r["s"]].append(r["t"])
    sectors = {s: {"orgs": len(v), "incidents": sum(v), "median": statistics.median(v),
                   "mean": round(sum(v) / len(v), 2), "max": max(v)} for s, v in by_sector.items()}

    known = {}
    for _, name, sec in I.KNOWN_ORGS:
        known[name] = {"s": sec, "a": ALIASES.get(name, [])}
    return {
        "schemaVersion": SCHEMA_VERSION, "months": months,
        "note": "Organisations named in the incidents listed on the Monthly Summary for these months. A count is "
                "incidents publicly reported, claimed or confirmed; most incidents are never made public, so no "
                "organisation's count is complete, and none here means none found, not none happened.",
        "fields": {"n": "name", "s": "industry", "t": "incidents", "c": "confirmed", "cl": "claimed by attackers",
                   "r": "reported", "l": "latest date", "ty": "attack types", "e": "[month, index in that month's events]"},
        "sectors": sectors, "known": known, "orgs": rows,
    }
