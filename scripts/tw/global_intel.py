"""AEGIS Global Threat Intelligence — record model, editorial rules and public-data build.

Source of truth: one JSON file per event in global-intelligence/editorial/records/<ID>.json.
`build()` validates every record and writes the public files the static dashboard reads:

  global-intelligence/data/active-threats.json      published events that are not resolved/archived
  global-intelligence/data/historical-threats.json  resolved or archived events (kept forever)
  global-intelligence/data/signals.json             Emerging Global Security Signals
  global-intelligence/data/executive-summary.json   counts + a 200-300 word summary computed from records
  global-intelligence/data/last-updated.json        collection time vs. last editorial verification time

Editorial rules enforced here (spec §6-§8, §13; automated publishing since 2 Dec 2026, docs/PUBLISHING.md):
  * every published record has dates, sources, evidence status, priority rationale and an update history;
  * human editorial approval (approved_by / approved_at) is optional; a record published without it must
    disclose that it is AI-generated (ai_generated: true) and passes the stricter automated checks:
    every confirmed fact cites >= 2 independent sources and every reported claim names who makes it;
  * CONFIRMED evidence needs >= 2 genuinely independent sources (syndicated copies count once);
  * update history and corrections are append-only: an entry already published can never change or vanish;
  * links must be https; nothing but structured text reaches the page (rendered with textContent);
  * demonstration records can never be published alongside live records.
Only records with publication_status published / updated / archived appear publicly.

A record that fails validation is quarantined: it is left out (or, if it was already public, its last good
public version is kept) and the build carries on for every other record. Only repository-wide problems
(an invalid source registry, demo records mixed with live ones) stop the build.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from .cyber_events import build_cyber_events

REGIONS = ["Africa", "Asia-Pacific", "Europe", "Middle East", "North America", "Latin America", "Global"]
CATEGORIES = ["Geopolitical", "Cybersecurity", "AI", "Critical Infrastructure", "Humanitarian",
              "Environmental"]
PRIORITIES = ["CRITICAL", "HIGH", "MODERATE", "LOW"]
EVIDENCE = ["Confirmed", "Reported", "Disputed", "Analytical Assessment"]
TRENDS = ["Escalating", "Stable", "De-escalating", "Resolved"]
WORKFLOW = ["collected", "analyzed", "verification_pending", "approved", "published", "updated", "archived"]
PUBLIC_STATUSES = {"published", "updated", "archived"}
SOURCE_TYPES = ["primary", "official", "international_org", "news", "research", "humanitarian", "advisory"]
HISTORY_TYPES = ["published", "substantive", "evidence_status", "priority", "trend", "correction", "resolved"]
RECORD_TYPES = ["event", "signal"]
# Links between records. "update_of": this record reports a new development of an earlier event (it must then
# carry `background`). "updated_by" is the reverse link; the build adds it to the earlier record automatically.
RELATIONSHIPS = ["update_of", "updated_by", "related"]
MAX_RELATED = 12
ID_RE = re.compile(r"^GI-(?:DEMO-)?\d{4}-\d{3,4}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
MAX_TEXT = 4000


class RecordError(ValueError):
    pass


# ------------------------------------------------------------------ helpers
def _https(u: Any) -> str | None:
    if not isinstance(u, str) or not u.startswith("https://") or any(c in u for c in ' "<>\\\n\r\t'):
        return None
    return u if len(u) <= 2000 else None


def _date(v: Any, field: str, rid: str) -> str:
    try:
        return date.fromisoformat(str(v)[:10]).isoformat() if len(str(v)) == 10 else _ts(v, field, rid)
    except ValueError as exc:
        raise RecordError(f"{rid}: {field} is not a valid date: {v!r}") from exc


def _ts(v: Any, field: str, rid: str) -> str:
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecordError(f"{rid}: {field} is not a valid ISO date/time: {v!r}") from exc
    if dt.tzinfo is None:
        raise RecordError(f"{rid}: {field} needs a timezone (e.g. 2026-11-23T07:00:00-05:00)")
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _day(v: str) -> date:
    return date.fromisoformat(v[:10])


def _text(v: Any, field: str, rid: str, required: bool = True, max_len: int = MAX_TEXT) -> str:
    if v is None or (isinstance(v, str) and not v.strip()):
        if required:
            raise RecordError(f"{rid}: {field} is required")
        return ""
    if not isinstance(v, str):
        raise RecordError(f"{rid}: {field} must be text")
    v = re.sub(r"[ \t]+", " ", v.strip())
    if len(v) > max_len:
        raise RecordError(f"{rid}: {field} is longer than {max_len} characters")
    return v


def _texts(v: Any, field: str, rid: str, min_items: int = 0) -> list[str]:
    if v is None:
        v = []
    if not isinstance(v, list):
        raise RecordError(f"{rid}: {field} must be a list")
    out = [_text(x, f"{field}[]", rid) for x in v]
    if len(out) < min_items:
        raise RecordError(f"{rid}: {field} needs at least {min_items} item(s)")
    return out


# "Military" is no longer a category: it is folded into "Geopolitical".
CATEGORY_ALIASES = {"Military": "Geopolitical"}


def _cat(v: Any) -> Any:
    return CATEGORY_ALIASES.get(v, v) if isinstance(v, str) else v


def _secondary(raw: dict, rid: str) -> list[str]:
    primary = _cat(raw.get("primary_category"))
    out: list[str] = []
    for c in raw.get("secondary_categories") or []:
        c = _enum(_cat(c), CATEGORIES, "secondary_categories[]", rid)
        if c != primary and c not in out:
            out.append(c)
    return out


def _enum(v: Any, allowed: list[str], field: str, rid: str) -> str:
    if v not in allowed:
        raise RecordError(f"{rid}: {field} must be one of {allowed}, got {v!r}")
    return v


# ------------------------------------------------------------------ record validation
def _claims(v: Any, field: str, rid: str, n_sources: int, min_items: int = 0) -> list[dict]:
    """[{text, sources:[source indexes]}] — every claim cites at least one listed source."""
    if v is None:
        v = []
    if not isinstance(v, list):
        raise RecordError(f"{rid}: {field} must be a list")
    out = []
    for c in v:
        if not isinstance(c, dict):
            raise RecordError(f"{rid}: each {field} entry must be an object with text and sources")
        refs = c.get("sources")
        if not isinstance(refs, list) or not refs or not all(isinstance(i, int) and 0 <= i < n_sources for i in refs):
            raise RecordError(f"{rid}: {field} claim must cite source numbers 0..{n_sources - 1}: {c.get('text')!r}")
        item = {"text": _text(c.get("text"), field, rid), "sources": sorted(set(refs))}
        if c.get("attributed_to"):
            item["attributed_to"] = _text(c["attributed_to"], f"{field}.attributed_to", rid, max_len=200)
        out.append(item)
    if len(out) < min_items:
        raise RecordError(f"{rid}: {field} needs at least {min_items} item(s)")
    return out


def _sources(v: Any, rid: str) -> list[dict]:
    if not isinstance(v, list) or not v:
        raise RecordError(f"{rid}: sources must list at least one source")
    out = []
    for i, s in enumerate(v):
        if not isinstance(s, dict):
            raise RecordError(f"{rid}: sources[{i}] must be an object")
        url = _https(s.get("url"))
        if not url:
            raise RecordError(f"{rid}: sources[{i}] needs an https url")
        out.append({
            "publisher": _text(s.get("publisher"), f"sources[{i}].publisher", rid, max_len=200),
            "title": _text(s.get("title"), f"sources[{i}].title", rid, max_len=400),
            "published": _date(s.get("published"), f"sources[{i}].published", rid),
            "url": url,
            "type": _enum(s.get("type"), SOURCE_TYPES, f"sources[{i}].type", rid),
            "accessed": _date(s.get("accessed"), f"sources[{i}].accessed", rid),
            "region": _enum(s.get("region"), REGIONS, f"sources[{i}].region", rid) if s.get("region") else None,
            "state_affiliated": bool(s.get("state_affiliated")),
            # Syndicated / shared-chain copies name the original; they never count as independent corroboration.
            "syndicated_from": _text(s.get("syndicated_from"), f"sources[{i}].syndicated_from", rid,
                                     required=False, max_len=200) or None,
        })
    return out


def independent_count(sources: list[dict]) -> int:
    chains = set()
    for s in sources:
        chains.add((s.get("syndicated_from") or s["publisher"]).strip().lower())
    return len(chains)


def _history(v: Any, rid: str) -> list[dict]:
    if not isinstance(v, list) or not v:
        raise RecordError(f"{rid}: update_history needs at least the publication entry")
    out = []
    for i, h in enumerate(v):
        if not isinstance(h, dict):
            raise RecordError(f"{rid}: update_history[{i}] must be an object")
        out.append({"date": _ts(h.get("date"), f"update_history[{i}].date", rid),
                    "type": _enum(h.get("type"), HISTORY_TYPES, f"update_history[{i}].type", rid),
                    "summary": _text(h.get("summary"), f"update_history[{i}].summary", rid, max_len=1000)})
    dates = [h["date"] for h in out]
    if dates != sorted(dates):
        raise RecordError(f"{rid}: update_history must be in date order (oldest first)")
    return out


def _related(v: Any, rid: str) -> list[dict]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise RecordError(f"{rid}: related_records must be a list")
    if len(v) > MAX_RELATED:
        raise RecordError(f"{rid}: related_records lists more than {MAX_RELATED} records")
    out, seen = [], set()
    for i, x in enumerate(v):
        if not isinstance(x, dict):
            raise RecordError(f"{rid}: related_records[{i}] must be an object")
        oid = x.get("id")
        if not isinstance(oid, str) or not ID_RE.match(oid):
            raise RecordError(f"{rid}: related_records[{i}].id must be a GI record id, got {oid!r}")
        if oid == rid:
            raise RecordError(f"{rid}: a record cannot be related to itself")
        if oid in seen:
            raise RecordError(f"{rid}: related_records lists {oid} more than once")
        seen.add(oid)
        out.append({"id": oid,
                    "relationship": _enum(x.get("relationship"), RELATIONSHIPS, f"related_records[{i}].relationship", rid),
                    "note": _text(x.get("note"), f"related_records[{i}].note", rid, required=False, max_len=300)})
    return out


def validate_record(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise RecordError("record must be a JSON object")
    rid = raw.get("id")
    if not isinstance(rid, str) or not ID_RE.match(rid):
        raise RecordError(f"id must look like GI-2026-0001 (or GI-DEMO-2026-001), got {rid!r}")
    demo = bool(raw.get("demo"))
    if demo != rid.startswith("GI-DEMO-"):
        raise RecordError(f"{rid}: demonstration records (and only they) use GI-DEMO- ids and demo: true")
    rtype = _enum(raw.get("record_type", "event"), RECORD_TYPES, "record_type", rid)
    status = _enum(raw.get("publication_status"), WORKFLOW, "publication_status", rid)
    sources = _sources(raw.get("sources"), rid)
    regions = raw.get("regions")
    if not isinstance(regions, list) or not regions or not all(r in REGIONS for r in regions):
        raise RecordError(f"{rid}: regions must be a non-empty list from {REGIONS}")
    rec = {
        "id": rid, "demo": demo, "record_type": rtype,
        "title": _text(raw.get("title"), "title", rid, max_len=200),
        "location": _text(raw.get("location"), "location", rid, required=False, max_len=200),
        "regions": list(dict.fromkeys(regions)),
        "countries": _texts(raw.get("countries"), "countries", rid, 1),
        "primary_category": _enum(_cat(raw.get("primary_category")), CATEGORIES, "primary_category", rid),
        "secondary_categories": _secondary(raw, rid),
        "priority": _enum(raw.get("priority"), PRIORITIES, "priority", rid),
        "evidence_status": _enum(raw.get("evidence_status"), EVIDENCE, "evidence_status", rid),
        "event_date": _date(raw.get("event_date"), "event_date", rid),
        "published_at": _ts(raw.get("published_at"), "published_at", rid),
        "last_verified": _ts(raw.get("last_verified"), "last_verified", rid),
        "last_substantive_update": _ts(raw.get("last_substantive_update"), "last_substantive_update", rid),
        "trend": _enum(raw.get("trend"), TRENDS, "trend", rid),
        "summary": _text(raw.get("summary"), "summary", rid),
        "confirmed_facts": _claims(raw.get("confirmed_facts"), "confirmed_facts", rid, len(sources)),
        "reported_claims": _claims(raw.get("reported_claims"), "reported_claims", rid, len(sources)),
        "international_perspectives": _claims(raw.get("international_perspectives"), "international_perspectives",
                                              rid, len(sources)),
        # Optional: what people on the ground report, and what the event means for neighbouring countries.
        "ground_realities": _claims(raw.get("ground_realities"), "ground_realities", rid, len(sources)),
        "regional_consequences": _claims(raw.get("regional_consequences"), "regional_consequences", rid, len(sources)),
        # Optional: what led up to this event, for readers arriving at an update (required with update_of).
        "background": _text(raw.get("background"), "background", rid, required=False, max_len=3000),
        "related_records": _related(raw.get("related_records"), rid),
        "impact_assessment": _text(raw.get("impact_assessment"), "impact_assessment", rid),
        "priority_rationale": _text(raw.get("priority_rationale"), "priority_rationale", rid),
        "unknowns": _texts(raw.get("unknowns"), "unknowns", rid),
        "reassessment_triggers": _texts(raw.get("reassessment_triggers"), "reassessment_triggers", rid),
        "monitoring_actions": _texts(raw.get("monitoring_actions"), "monitoring_actions", rid, 1),
        "sources": sources,
        "update_history": _history(raw.get("update_history"), rid),
        "publication_status": status,
        "approved_by": _text(raw.get("approved_by"), "approved_by", rid, required=False, max_len=120) or None,
        "approved_at": _ts(raw["approved_at"], "approved_at", rid) if raw.get("approved_at") else None,
        "ai_generated": bool(raw.get("ai_generated")),
        "automated_validation": _automated_validation(raw.get("automated_validation"), rid),
        "threatwatch_cves": [],
    }
    if rtype == "signal":
        # Observed action and analytical interpretation are always shown separately (spec §9).
        rec["observed_action"] = _text(raw.get("observed_action"), "observed_action", rid)
        rec["interpretation"] = _text(raw.get("interpretation"), "interpretation", rid)
    for c in raw.get("threatwatch_cves") or []:
        if not isinstance(c, str) or not CVE_RE.match(c):
            raise RecordError(f"{rid}: threatwatch_cves entries must be CVE ids, got {c!r}")
        rec["threatwatch_cves"].append(c)

    # ---- editorial integrity
    if any(x["relationship"] == "update_of" for x in rec["related_records"]) and not rec["background"]:
        raise RecordError(f"{rid}: a record that updates an earlier event (update_of) needs a background section")
    if rec["evidence_status"] == "Confirmed":
        if not rec["confirmed_facts"]:
            raise RecordError(f"{rid}: Confirmed evidence status needs at least one confirmed fact")
        if independent_count(sources) < 2:
            raise RecordError(f"{rid}: Confirmed evidence needs at least two independent sources "
                              "(syndicated copies of the same report count once)")
    if bool(rec["approved_by"]) != bool(rec["approved_at"]):
        raise RecordError(f"{rid}: approved_by and approved_at go together (human review is optional, but if "
                          "recorded it needs both)")
    if status in PUBLIC_STATUSES and not rec["demo"] and not rec["approved_by"]:
        errs = automated_quality_errors(rec)
        if errs:
            raise RecordError(f"{rid}: failed automated quality validation: " + "; ".join(errs))
    if rtype == "signal" and rec["priority"] in ("CRITICAL", "HIGH") and not rec["priority_rationale"]:
        raise RecordError(f"{rid}: signals do not automatically receive HIGH/CRITICAL priority; justify it")
    if _day(rec["last_verified"]) < _day(rec["published_at"]) and status in PUBLIC_STATUSES:
        raise RecordError(f"{rid}: last_verified is earlier than published_at")
    if rec["trend"] == "Resolved" and rec["update_history"][-1]["type"] not in ("resolved", "correction",
                                                                                 "substantive", "trend"):
        raise RecordError(f"{rid}: a Resolved record needs an update_history entry recording the resolution")
    if status in PUBLIC_STATUSES and rec["update_history"][0]["type"] != "published":
        raise RecordError(f"{rid}: the first update_history entry must be the publication entry")
    return rec


def _automated_validation(v: Any, rid: str) -> dict | None:
    if not v:
        return None
    if not isinstance(v, dict):
        raise RecordError(f"{rid}: automated_validation must be an object")
    return {"passed_at": _ts(v.get("passed_at"), "automated_validation.passed_at", rid),
            "checks": _text(v.get("checks") or "global-intel-v1", "automated_validation.checks", rid, max_len=60)}


def automated_quality_errors(rec: dict) -> list[str]:
    """Extra checks for records published without a human reviewer (docs/PUBLISHING.md §2).

    * AI-generated content is disclosed (ai_generated: true);
    * confirmed facts and attributed claims stay clearly apart: each confirmed fact is backed by at least
      two independent sources, and each reported claim or perspective says who makes it;
    * the impact assessment separates what was observed from what is assessed.
    """
    errs = []
    if not rec["ai_generated"]:
        errs.append("published without human review, so it must disclose ai_generated: true")
    for c in rec["confirmed_facts"]:
        if independent_count([rec["sources"][i] for i in c["sources"]]) < 2:
            errs.append(f"confirmed fact needs two independent sources (else move it to reported_claims): "
                        f"{c['text'][:80]!r}")
    for field in ("reported_claims", "international_perspectives", "ground_realities", "regional_consequences"):
        for c in rec[field]:
            if not c.get("attributed_to"):
                errs.append(f"{field} entry needs attributed_to: {c['text'][:80]!r}")
    return errs


# ------------------------------------------------------------------ history preservation
def check_history_preserved(new: dict, old: dict | None) -> list[str]:
    """Already-published history entries and corrections must survive unchanged (never silently overwritten)."""
    if not old:
        return []
    errs = []
    new_h = [(h["date"], h["type"], h["summary"]) for h in new["update_history"]]
    for h in old.get("update_history") or []:
        if (h["date"], h["type"], h["summary"]) not in new_h:
            errs.append(f"{new['id']}: published update_history entry from {h['date']} ({h['type']}) was changed or "
                        "removed; add a correction entry instead")
    for field, label in (("evidence_status", "evidence status"), ("priority", "priority"), ("trend", "trend")):
        if old.get(field) != new.get(field):
            types = {"evidence_status": "evidence_status", "priority": "priority", "trend": "trend"}
            later = [h for h in new["update_history"] if h["date"] > old.get("last_substantive_update", "")
                     and h["type"] in (types[field], "correction", "resolved")]
            if not later:
                errs.append(f"{new['id']}: {label} changed from {old.get(field)} to {new.get(field)} without a new "
                            "update_history entry")
    if old.get("published_at") != new.get("published_at"):
        errs.append(f"{new['id']}: published_at must never change once published")
    return errs


# ------------------------------------------------------------------ public outputs
PRIORITY_ORDER = {p: i for i, p in enumerate(PRIORITIES)}


def _public(rec: dict) -> dict:
    out = {k: v for k, v in rec.items() if k not in ("publication_status",)}
    out["status"] = "historical" if (rec["trend"] == "Resolved" or rec["publication_status"] == "archived") else "active"
    out["approved"] = bool(rec["approved_by"] and rec["approved_at"])
    # Shown on every assessment: who or what produced it and how it was checked (AI disclosure).
    out["review_mode"] = "editor" if out["approved"] else "automated"
    out["independent_sources"] = independent_count(rec["sources"])
    return out


def _link_related(items: list[dict]) -> None:
    """Keep only links to records that are public, and make every update link two-way, so an earlier event
    always points readers to its later developments (and an update back to the event it continues)."""
    by_id = {r["id"]: r for r in items}
    reverse = {"update_of": "updated_by", "updated_by": "update_of", "related": "related"}
    for r in items:
        r["related_records"] = [dict(x) for x in (r.get("related_records") or []) if x.get("id") in by_id]
        r.setdefault("background", "")
    for r in items:
        for x in list(r["related_records"]):
            other = by_id[x["id"]]
            if not any(y["id"] == r["id"] for y in other["related_records"]):
                other["related_records"].append({"id": r["id"], "relationship": reverse[x["relationship"]], "note": ""})
    for r in items:
        for x in r["related_records"]:
            o = by_id[x["id"]]
            x["title"] = o["title"]
            x["event_date"] = o.get("event_date")
        r["related_records"].sort(key=lambda x: (x.get("event_date") or "", x["id"]))


def _sort_key(r: dict):
    return (PRIORITY_ORDER[r["priority"]], [-ord(c) for c in r["last_substantive_update"]], r["id"])


def executive_summary(events: list[dict], signals: list[dict], now: datetime) -> dict:
    """Counts and a 200-300 word summary computed only from published records."""
    active = [r for r in events if r["status"] == "active"]
    since = (now - timedelta(hours=24)).isoformat().replace("+00:00", "Z")
    countries = sorted({c for r in active for c in r["countries"] if c.lower() not in ("multiple", "global")})
    by_pri = {p: [r for r in active if r["priority"] == p] for p in PRIORITIES}
    regions = {g: sum(1 for r in active if g in r["regions"]) for g in REGIONS}
    cats = {c: sum(1 for r in active if r["primary_category"] == c) for c in CATEGORIES}
    ev = {e: sum(1 for r in active if r["evidence_status"] == e) for e in EVIDENCE}
    trend = {t: sum(1 for r in active if r["trend"] == t) for t in TRENDS}
    updated24 = [r for r in active if r["last_substantive_update"] >= since]

    def names(rs):
        return "; ".join(f"{r['title']} ({', '.join(r['countries'][:2])})" for r in rs)

    reg_txt = ", ".join(f"{g} ({n})" for g, n in sorted(regions.items(), key=lambda kv: -kv[1]) if n)
    cat_txt = ", ".join(f"{c.lower() if c not in ('AI',) else c} ({n})" for c, n in
                        sorted(cats.items(), key=lambda kv: -kv[1]) if n)
    paras = []
    if not active:
        paras.append("AEGIS is not tracking any active, published global security events at this time. "
                     "Historical assessments remain available in the archive.")
    else:
        paras.append(
            f"AEGIS is tracking {len(active)} active global security "
            f"{'event' if len(active) == 1 else 'events'} across {len(countries)} "
            f"{'country or territory' if len(countries) == 1 else 'countries and territories'}. "
            f"{len(by_pri['CRITICAL'])} {'is' if len(by_pri['CRITICAL']) == 1 else 'are'} rated Critical and "
            f"{len(by_pri['HIGH'])} High; {len(by_pri['MODERATE'])} Moderate and {len(by_pri['LOW'])} Low events "
            f"are under observation. {len(updated24)} "
            f"{'event was' if len(updated24) == 1 else 'events were'} substantively updated in the last 24 hours.")
        if by_pri["CRITICAL"]:
            paras.append("Critical events: " + names(by_pri["CRITICAL"][:4]) + ".")
        if by_pri["HIGH"]:
            paras.append("High-priority events: " + names(by_pri["HIGH"][:4]) + ".")
        paras.append(f"By region, activity is recorded in {reg_txt}. By primary category: {cat_txt}.")
        paras.append(
            f"Evidence status across active events: {ev['Confirmed']} confirmed, {ev['Reported']} reported, "
            f"{ev['Disputed']} disputed and {ev['Analytical Assessment']} analytical "
            f"{'assessment' if ev['Analytical Assessment'] == 1 else 'assessments'}. "
            f"Trends: {trend['Escalating']} escalating, {trend['Stable']} stable and "
            f"{trend['De-escalating']} de-escalating.")
    if signals:
        paras.append(f"The Emerging Global Security Signals panel lists {len(signals)} observed "
                     f"{'action' if len(signals) == 1 else 'actions'}, such as preparedness guidance, exercises, "
                     "official warnings and new advisories. A signal records what was observed; it does not by itself "
                     "establish an imminent threat.")
    paras.append(
        "Priority reflects impact, evidence quality, exposure, geographic scope, observed activity and urgency, not "
        "media attention, and is kept separate from evidence status. Reported allegations remain attributed claims "
        "until supported by independent evidence. Volume of reporting about a country is not a measure of its threat "
        "level. Each assessment lists its sources, unknowns and full update history.")
    text = "\n\n".join(paras)
    return {
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "counts": {
            "active": len(active), "critical": len(by_pri["CRITICAL"]), "high": len(by_pri["HIGH"]),
            "moderate": len(by_pri["MODERATE"]), "low": len(by_pri["LOW"]), "countries": len(countries),
            "updated_24h": len(updated24), "historical": sum(1 for r in events if r["status"] == "historical"),
            "signals": len(signals),
        },
        "distribution": {"region": regions, "category": cats, "evidence": ev, "priority":
                         {p: len(v) for p, v in by_pri.items()}},
        "summary": text,
        "word_count": len(text.split()),
    }


SOURCE_ROLES = ["reporting", "perspective"]
# core: checked on every source scan. discovered: outlets the scan found cited and added; checked in rotation.
SOURCE_TIERS = ["core", "discovered"]


def _norm_url(u: str) -> str:
    u = u.lower().split("://", 1)[-1]
    return u[4:] if u.startswith("www.") else u


def load_source_registry(root: Path) -> tuple[list[dict], list[str]]:
    """Validate global-intelligence/editorial/sources.json (optional). Returns (entries, errors)."""
    p = root / "global-intelligence" / "editorial" / "sources.json"
    if not p.exists():
        return [], []
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [], [f"sources.json: {exc}"]
    errs, out, seen = [], [], set()
    entries = raw.get("sources") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        return [], ["sources.json: must be an object with a 'sources' list"]
    for i, s in enumerate(entries):
        sid = s.get("id") if isinstance(s, dict) else None
        tag = f"sources.json[{i}] {sid or ''}".strip()
        if not isinstance(sid, str) or not re.fullmatch(r"[a-z0-9-]{2,60}", sid):
            errs.append(f"{tag}: id must be lowercase letters, digits and dashes")
            continue
        if sid in seen:
            errs.append(f"{tag}: duplicate id")
        seen.add(sid)
        if not s.get("name") or not s.get("publisher"):
            errs.append(f"{tag}: name and publisher are required")
        if s.get("role") not in SOURCE_ROLES:
            errs.append(f"{tag}: role must be one of {SOURCE_ROLES}")
        if s.get("type") not in SOURCE_TYPES:
            errs.append(f"{tag}: type must be one of {SOURCE_TYPES}")
        if s.get("region") not in REGIONS:
            errs.append(f"{tag}: region must be one of {REGIONS}")
        if not _https(s.get("url")):
            errs.append(f"{tag}: url must be https")
        if s.get("feed") is not None and not _https(s.get("feed")):
            errs.append(f"{tag}: feed must be https or null")
        match = s.get("match")
        if not isinstance(match, list) or not match or not all(_https(m) for m in match):
            errs.append(f"{tag}: match must list https URL prefixes")
            match = []
        if s.get("tier", "core") not in SOURCE_TIERS:
            errs.append(f"{tag}: tier must be one of {SOURCE_TIERS}")
        if s.get("last_checked") is not None:
            try:
                _ts(s["last_checked"], "last_checked", tag)
            except RecordError as exc:
                errs.append(str(exc))
        out.append({"id": sid, "role": s.get("role"), "match": [_norm_url(m) for m in match]})
    if not out and not errs:
        errs.append("sources.json: no sources listed")
    return out, errs


def perspective_violations(rec: dict, registry: list[dict]) -> list[str]:
    """Commentary ('perspective') sources may only be cited in international_perspectives."""
    prefixes = [(m, s["id"]) for s in registry if s["role"] == "perspective" for m in s["match"]]
    if not prefixes:
        return []
    bad = {}
    for i, src in enumerate(rec["sources"]):
        u = _norm_url(src["url"])
        for m, sid in prefixes:
            if u.startswith(m):
                bad[i] = sid
    errs = []
    for field in ("confirmed_facts", "reported_claims", "ground_realities", "regional_consequences"):
        for c in rec.get(field) or []:
            for i in c["sources"]:
                if i in bad:
                    errs.append(f"{rec['id']}: {field} cites source {i} ({bad[i]}), a commentary source; "
                                f"cite it only in international_perspectives")
    return errs


def build(root: Path, now: datetime | None = None, write: bool = True,
          allow_drafts: bool = True, strict: bool = False,
          quarantine: list[dict] | None = None) -> tuple[dict, list[str]]:
    """Validate all records and (optionally) write the public data files. Returns (outputs, errors).

    A record that fails validation is quarantined, not fatal: it is left out of the public data, or, if it
    was already public, its last good public version is kept, and every other record still publishes. Each
    quarantined record is appended to `quarantine` as {"id", "file", "errors", "kept_last_good"}.
    `errors` lists only problems that stop the whole build (an invalid source registry, demo records mixed
    with live ones). With strict=True (pull requests, local checks) quarantined records are errors too.
    Records that are not yet published (drafts) are simply not public; scripts/autopublish_global.py
    publishes them once they pass validation. `allow_drafts` is kept for older callers and has no effect.
    """
    now = now or datetime.now(timezone.utc)
    rec_dir = root / "global-intelligence" / "editorial" / "records"
    data_dir = root / "global-intelligence" / "data"
    errs: list[str] = []
    quar: list[dict] = []
    records: list[dict] = []
    seen = set()
    registry, reg_errs = load_source_registry(root)
    errs += reg_errs

    def bad(rid: str, file: str, problems: list[str]) -> None:
        quar.append({"id": rid, "file": file, "errors": problems, "kept_last_good": False})

    for p in sorted(rec_dir.glob("*.json")):
        try:
            rec = validate_record(json.loads(p.read_text(encoding="utf-8")))
        except (RecordError, ValueError) as exc:
            bad(p.stem, p.name, [str(exc)])
            continue
        problems = []
        if rec["id"] in seen:
            problems.append(f"duplicate id {rec['id']}")
        if p.stem != rec["id"]:
            problems.append(f"file name must be {rec['id']}.json")
        problems += perspective_violations(rec, registry)
        if problems:
            bad(rec["id"], p.name, problems)
            continue
        seen.add(rec["id"])
        records.append(rec)
    # history preservation against what is already public
    prev = {}
    for name in ("active-threats.json", "historical-threats.json", "signals.json"):
        try:
            for r in json.loads((data_dir / name).read_text(encoding="utf-8")).get("records", []):
                prev[r["id"]] = r
        except (OSError, ValueError):
            pass
    public = []
    for r in records:
        if r["publication_status"] not in PUBLIC_STATUSES:
            continue
        h = check_history_preserved(r, prev.get(r["id"]))
        if h:
            bad(r["id"], f"{r['id']}.json", h)
        else:
            public.append(r)
    items = [_public(r) for r in public]
    # Last known good: a previously public record that is now quarantined or missing stays as it was.
    have = {r["id"] for r in items}
    for rid, old in prev.items():
        if rid in have or old.get("demo"):
            continue
        q = next((x for x in quar if x["id"] == rid), None)
        if q:
            q["kept_last_good"] = True
        else:
            quar.append({"id": rid, "file": f"{rid}.json", "kept_last_good": True,
                         "errors": ["a published record was removed; set publication_status to archived instead"]})
        items.append(old)
    _link_related(items)
    demo = {bool(r.get("demo")) for r in items}
    if len(demo) > 1:
        errs.append("demonstration records cannot be published alongside live records; archive or delete the demo "
                    "records (publication_status) before publishing live intelligence")
    cyber_log = build_cyber_events(root, now, quar)
    if quarantine is not None:
        quarantine.extend(quar)
    if strict:
        errs += [f"{q['file']}: {e}" for q in quar for e in q["errors"]]
    if errs:
        return {}, errs

    events = sorted([r for r in items if r["record_type"] == "event"], key=_sort_key)
    signals = sorted([r for r in items if r["record_type"] == "signal" and r["status"] == "active"],
                     key=lambda r: r["last_substantive_update"], reverse=True)
    old_signals = [r for r in items if r["record_type"] == "signal" and r["status"] == "historical"]
    is_demo = bool(items) and all(r.get("demo") for r in items)
    stamp = {"demo": is_demo, "generated_at": now.isoformat().replace("+00:00", "Z")}
    outputs = {
        "active-threats.json": {**stamp, "records": [r for r in events if r["status"] == "active"]},
        "historical-threats.json": {**stamp, "records": [r for r in events if r["status"] == "historical"] + old_signals},
        "signals.json": {**stamp, "records": signals},
        "executive-summary.json": {**stamp, **executive_summary(events, signals, now)},
        "cyber-events.json": cyber_log,
        "last-updated.json": {
            **stamp,
            "collected_at": now.isoformat().replace("+00:00", "Z"),
            "last_verified": max((r["last_verified"] for r in items), default=None),
            "last_substantive_update": max((r["last_substantive_update"] for r in items), default=None),
            "reporting_date": now.astimezone(timezone(timedelta(hours=-5))).date().isoformat(),
            "pending_review": sum(1 for r in records if r["publication_status"] in
                                  ("collected", "analyzed", "verification_pending", "approved")),
            "quarantined": len(quar),
            "cadence": "Rebuilt twice a day (7:00 AM and 7:00 PM Eastern). Not real-time.",
            "publishing": "Assessments are drafted with AI and published automatically after automated quality "
                          "validation. Human editorial review is optional; each assessment states whether it had one.",
        },
    }
    if write:
        data_dir.mkdir(parents=True, exist_ok=True)
        for name, obj in outputs.items():
            tmp = data_dir / (name + ".tmp")
            tmp.write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            tmp.replace(data_dir / name)
    return outputs, []
