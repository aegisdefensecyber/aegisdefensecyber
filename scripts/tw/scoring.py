"""AEGIS significance scoring v1.1 (Weighting and Tracking Criteria, approved for backtest 2 Dec 2026).

final score = max(weighted midpoint, highest floor that fired). Unknown ratings are None, never 0:
they count at `unknownFactor` of their weight in the midpoint, 0 in the lower bound and in full in
the upper bound. Hard rule: KEV, exploited in the wild, public PoC or likely to be exploited is never
below `hardRuleMinimumTier`, whatever the CVSS score. Pure functions; no network access here except
`epss_deltas`, which the caller may skip.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Callable

DIMENSIONS = ("evidence", "feasibility", "impact", "exposure", "likelihood", "adversary", "chain")
HARD_RULE_FLOORS = ("F2", "F7", "F13")
TIER_CODES = {"Critical": "C", "High": "H", "Emerging": "E", "Watch": "W", "Ledger only": "L"}  # with F1/F6 these implement the hard tracking rule

TOTAL_RE = re.compile(
    r"(execut\w* (of )?arbitrary (code|commands?|os commands?))|remote code execution|\bRCE\b|code execution"
    r"|command injection|authentication bypass|bypass\w* (the )?(authentication|login|auth\b)"
    r"|without authentication\b.{0,60}\b(execute|admin|takeover|take over)|take over|takeover"
    r"|gain (full )?(administrative|admin|root|system) (access|privileges|control)"
    r"|guest[- ]to[- ]host|sandbox escape|container escape|escape (the )?(sandbox|container|hypervisor|virtual machine)",
    re.I)
HIGH_RE = re.compile(
    r"privilege escalation|escalat\w+ (of )?privileges?|elevation of privilege|gain elevated privileges"
    r"|arbitrary file (write|upload|overwrite)|server[- ]side request forgery|\bSSRF\b|sql injection"
    r"|out-of-bounds write|use[- ]after[- ]free|heap overflow|buffer overflow", re.I)
LOW_RE = re.compile(r"denial[- ]of[- ]service|\bcrash|cross[- ]site scripting|\bXSS\b|information disclosure"
                    r"|open redirect|clickjacking", re.I)
ESCAPE_RE = re.compile(r"guest[- ]to[- ]host|sandbox escape|container escape|escape (the )?(sandbox|container|hypervisor"
                       r"|virtual machine|vm\b)|cross[- ]tenant|tenant isolation", re.I)
CHAIN_RE = re.compile(
    r"(steal|exfiltrat\w*|leak\w*|obtain\w*|retriev\w*|disclos\w*|expos\w*)\b.{0,50}\b(credentials?|access tokens?"
    r"|api keys?|secrets?|private keys?|session tokens?|password hashes|cloud metadata|instance metadata)"
    r"|metadata service|cross[- ]tenant", re.I)
VECTOR_PART = re.compile(r"(?:^|/)(AV|AC|AT|PR|UI|S|C|I|A|VC|VI|VA):([A-Z])")


# ---------------------------------------------------------------- config
def validate_config(cfg: Any) -> list[str]:
    """Static checks; any error blocks the catalog run."""
    errs: list[str] = []
    if not isinstance(cfg, dict):
        return ["scoring.json is not an object"]
    w = cfg.get("weights")
    if not isinstance(w, dict) or set(w) != set(DIMENSIONS):
        errs.append(f"weights must have exactly {', '.join(DIMENSIONS)}")
    elif not all(isinstance(v, (int, float)) and v >= 0 for v in w.values()) or abs(sum(w.values()) - 100) > 1e-6:
        errs.append("weights must be non-negative and sum to 100")
    uf = cfg.get("unknownFactor")
    if not isinstance(uf, (int, float)) or not 0 <= uf <= 1:
        errs.append("unknownFactor must be between 0 and 1")
    ufs = cfg.get("unknownFactors", {})
    if not isinstance(ufs, dict) or not set(ufs) <= set(DIMENSIONS) \
            or not all(isinstance(v, (int, float)) and 0 <= v <= 1 for v in ufs.values()):
        errs.append("unknownFactors must map dimensions to values between 0 and 1")
    tiers = cfg.get("tiers")
    names: list[str] = []
    if not isinstance(tiers, list) or len(tiers) < 2:
        errs.append("tiers must list at least two tiers")
    else:
        mins = [t.get("minimum") for t in tiers if isinstance(t, dict)]
        names = [t.get("name") for t in tiers if isinstance(t, dict)]
        if len(mins) != len(tiers) or not all(isinstance(m, (int, float)) for m in mins) \
                or any(a <= b for a, b in zip(mins, mins[1:])) or mins[-1] != 0:
            errs.append("tier minimums must be numbers that strictly descend to 0")
        if len(set(names)) != len(names) or not all(isinstance(n, str) and n for n in names):
            errs.append("tier names must be unique non-empty strings")
    hard = cfg.get("hardRuleMinimumTier")
    if hard not in names:
        errs.append("hardRuleMinimumTier must name a tier")
    th = cfg.get("thresholds") or {}
    for k in ("epss", "epssDelta7d", "lev", "epssFullScale"):
        if not isinstance(th.get(k), (int, float)) or not 0 < th[k] <= 1:
            errs.append(f"thresholds.{k} must be in (0, 1]")
    floors = cfg.get("floors")
    if not isinstance(floors, list) or not floors:
        errs.append("floors must be a non-empty list")
        floors = []
    ids = [f.get("id") for f in floors if isinstance(f, dict)]
    if len(ids) != len(floors) or len(set(ids)) != len(ids):
        errs.append("floor ids must be unique")
    for f in floors:
        if not isinstance(f, dict) or not isinstance(f.get("score"), (int, float)) or not 0 <= f["score"] <= 100 \
                or not isinstance(f.get("wired"), bool) or not f.get("description"):
            errs.append(f"floor {f.get('id') if isinstance(f, dict) else f!r}: needs score 0-100, wired and description")
    if hard in names and isinstance(tiers, list):
        need = next(t["minimum"] for t in tiers if t.get("name") == hard)
        by_id = {f.get("id"): f for f in floors if isinstance(f, dict)}
        for fid in HARD_RULE_FLOORS:
            f = by_id.get(fid)
            if not f or not f.get("wired") or not isinstance(f.get("score"), (int, float)) or f["score"] < need:
                errs.append(f"{fid} must be wired with a score of at least {need} (hard tracking rule)")
    pc = cfg.get("productClasses") or {}
    for cls in ("strategic", "widelyDeployed"):
        for pair in pc.get(cls, []):
            try:
                re.compile(pair[0]); re.compile(pair[1])
            except (re.error, TypeError, IndexError):
                errs.append(f"productClasses.{cls}: bad pattern {pair!r}")
    return errs


def _compile(cfg: dict) -> dict:
    pc = cfg.get("productClasses") or {}
    fam = cfg.get("cweFamilies") or {}
    return {
        "classes": {k: [(re.compile(f"^(?:{v})$"), re.compile(f"^(?:{p})$")) for v, p in pc.get(k, [])]
                    for k in ("strategic", "widelyDeployed")},
        "fam": {k: set(fam.get(k, [])) for k in ("total", "high", "low", "chain", "credentialTheft")},
        "floors": {f["id"]: f for f in cfg.get("floors", [])},
        "tiers": cfg["tiers"],
    }


# ---------------------------------------------------------------- record helpers
def _norm(s: Any) -> str:
    return re.sub(r"[^a-z0-9.+&-]+", "_", str(s or "").lower()).strip("_")


def vector(r: dict) -> dict[str, str]:
    cv = r.get("cvss") if isinstance(r.get("cvss"), dict) else {}
    parts = dict(VECTOR_PART.findall(str(cv.get("vector") or "")))
    av = {"NETWORK": "N", "ADJACENT_NETWORK": "A", "ADJACENT": "A", "LOCAL": "L", "PHYSICAL": "P"}
    if "AV" not in parts and cv.get("attackVector"):
        parts["AV"] = av.get(str(cv["attackVector"]).upper(), "")
    if "PR" not in parts and cv.get("privileges"):
        parts["PR"] = str(cv["privileges"])[:1].upper()
    if "UI" not in parts and cv.get("userInteraction"):
        parts["UI"] = str(cv["userInteraction"])[:1].upper()
    return {k: v for k, v in parts.items() if v}


def product_keys(r: dict) -> set[tuple[str, str]]:
    keys = {(_norm(r.get("vendor")), _norm(r.get("product")))}
    for a in r.get("affected") or []:
        keys.add((_norm(a.get("vendor")), _norm(a.get("product"))))
    return {k for k in keys if k[0] and k[1]}


def product_class(r: dict, comp: dict) -> str | None:
    keys = product_keys(r)
    for cls in ("strategic", "widelyDeployed"):
        for vre, pre in comp["classes"][cls]:
            if any(vre.match(v) and pre.match(p) for v, p in keys):
                return cls
    return None


def _sources(r: dict) -> set[str]:
    return {s.get("source", "") for s in (r.get("exploitation") or {}).get("sources", [])}


def signals(r: dict) -> dict[str, bool]:
    src = _sources(r)
    ex = r.get("exploitation") or {}
    pocs = r.get("pocs") or {}
    nuclei = any(d.get("method") == "nuclei" for d in r.get("detections") or [])
    msf_exploit = any(m.get("type") == "exploit" for m in pocs.get("metasploit") or [])
    return {
        "kev": bool(r.get("kev")) or "VulnCheck KEV" in src,
        "itw": bool(ex.get("inTheWild")) or bool(ex.get("zeroDay")),
        "poc": bool(pocs.get("count")) or nuclei,
        "weaponized": msf_exploit or nuclei,
        "ransomware": str((r.get("kev") or {}).get("ransomware") or (r.get("intel") or {}).get("ransomware")).lower() == "known",
        "actors": bool((r.get("intel") or {}).get("groups")) or bool((r.get("intel") or {}).get("campaigns")),
    }


# ---------------------------------------------------------------- ratings (None = unknown)
def rate(r: dict, epss: tuple[float, float] | None, comp: dict, cfg: dict) -> tuple[dict, dict, dict]:
    sig = signals(r)
    vec = vector(r)
    desc = " ".join(str(r.get(k) or "") for k in ("title", "description"))
    cwes = set(r.get("cwes") or [])
    fam = comp["fam"]
    ratings: dict[str, float | None] = {}
    basis: dict[str, str] = {}

    src = _sources(r)
    if r.get("kev") or "VulnCheck KEV" in src or any(s.startswith("Google Project Zero") or s.endswith("advisory (exploited)")
                                                     for s in src):
        ratings["evidence"], basis["evidence"] = 1.0, "authoritative exploitation source"
    elif sig["itw"]:
        ratings["evidence"], basis["evidence"] = 0.75, "exploitation reported"
    elif sig["weaponized"]:
        ratings["evidence"], basis["evidence"] = 0.5, "weaponized public exploit"
    elif sig["poc"]:
        ratings["evidence"], basis["evidence"] = 0.25, "public PoC"
    else:
        ratings["evidence"], basis["evidence"] = 0.0, "none found"

    av, pr, ui = vec.get("AV"), vec.get("PR"), vec.get("UI")
    if not av:
        ratings["feasibility"], basis["feasibility"] = None, "no CVSS vector"
    elif av == "P":
        ratings["feasibility"], basis["feasibility"] = 0.0, "physical access"
    elif av == "L":
        ratings["feasibility"], basis["feasibility"] = 0.25, "local"
    elif av == "A":
        ratings["feasibility"], basis["feasibility"] = 0.5, "adjacent network"
    elif pr == "N" and ui == "N":
        easy = vec.get("AC", "L") == "L" and vec.get("AT", "N") == "N"
        ratings["feasibility"] = 1.0 if easy else 0.75
        basis["feasibility"] = "network, no auth, no interaction" + ("" if easy else ", complex")
    elif pr == "L" and ui == "N":
        ratings["feasibility"], basis["feasibility"] = 0.75, "network, low privileges"
    else:
        ratings["feasibility"], basis["feasibility"] = 0.5, "network, auth or interaction"

    hi = {k for k in ("C", "I", "A", "VC", "VI", "VA") if vec.get(k) == "H"}
    if TOTAL_RE.search(desc) or cwes & fam["total"]:
        ratings["impact"], basis["impact"] = 1.0, "code execution, auth bypass or takeover"
    elif HIGH_RE.search(desc) or cwes & fam["high"] or (hi >= {"C", "I"} or hi >= {"VC", "VI"}):
        ratings["impact"], basis["impact"] = 0.75, "privilege escalation or broad access"
    elif hi:
        ratings["impact"], basis["impact"] = 0.5, "substantial loss of one property"
    elif LOW_RE.search(desc) or cwes & fam["low"] or vec:
        ratings["impact"], basis["impact"] = 0.25, "limited"
    else:
        ratings["impact"], basis["impact"] = None, "not determinable"

    cls = product_class(r, comp)
    ratings["exposure"] = {"strategic": 1.0, "widelyDeployed": 0.75}.get(cls)
    basis["exposure"] = {"strategic": "strategic product class", "widelyDeployed": "widely deployed product"}.get(cls, "unknown")

    th = cfg["thresholds"]
    cands = []
    if epss:
        cands.append(min(1.0, epss[0] / th["epssFullScale"]))
    if sig["weaponized"]:
        cands.append(0.75)
    elif sig["poc"]:
        cands.append(0.25)
    ratings["likelihood"] = round(round(max(cands) * 20) / 20, 2) if cands else None  # 0.05 steps limit daily churn
    basis["likelihood"] = "max of EPSS, PoC level" if cands else "no EPSS or PoC"

    if sig["ransomware"]:
        ratings["adversary"], basis["adversary"] = 1.0, "known ransomware use"
    elif sig["actors"]:
        ratings["adversary"], basis["adversary"] = 0.75, "named actor or campaign"
    else:
        ratings["adversary"], basis["adversary"] = None, "unknown"

    if CHAIN_RE.search(desc) or cwes & (fam["chain"] | fam["credentialTheft"]):
        ratings["chain"], basis["chain"] = 0.75, "credential or secret exposure"
    else:
        ratings["chain"], basis["chain"] = None, "unknown"

    ctx = {"sig": sig, "vec": vec, "desc": desc, "cwes": cwes, "cls": cls}
    return ratings, basis, ctx


# ---------------------------------------------------------------- score
def combine_scores(ratings: dict, fired: list[str], cfg: dict, comp: dict | None = None) -> dict:
    """Weighted bounds + floors -> final score and tier. `fired` may be in any order."""
    comp = comp or _compile(cfg)
    w = cfg["weights"]
    uf = {d: cfg.get("unknownFactors", {}).get(d, cfg["unknownFactor"]) for d in DIMENSIONS}
    known = sum(ratings[d] * w[d] for d in DIMENSIONS if ratings.get(d) is not None)
    unk = [d for d in DIMENSIONS if ratings.get(d) is None]
    lower = known
    mid = known + sum(uf[d] * w[d] for d in unk)
    upper = known + sum(w[d] for d in unk)
    fired = sorted((f for f in fired if comp["floors"].get(f, {}).get("wired")),
                   key=lambda f: (-comp["floors"][f]["score"], int(f[1:])))
    floor = comp["floors"][fired[0]]["score"] if fired else 0
    final = max(mid, floor)
    tier = next(t for t in comp["tiers"] if final >= t["minimum"])
    return {"scoreLower": round(lower, 2), "scoreMid": round(mid, 2), "scoreUpper": round(upper, 2),
            "floorsFired": fired, "finalScore": round(final, 2), "tier": tier["name"],
            "tracked": bool(tier.get("tracked")), "decidedBy": fired[0] if floor > mid else "weights"}


def score(r: dict, ratings: dict, ctx: dict, cfg: dict, comp: dict, *, epss: tuple[float, float] | None = None,
          epss_delta: float | None = None, lev: float | None = None, hot_products: set | None = None) -> dict:
    th = cfg["thresholds"]
    sig, vec, desc, cwes = ctx["sig"], ctx["vec"], ctx["desc"], ctx["cwes"]
    exploited = sig["kev"] or sig["itw"]
    total = ratings.get("impact") == 1.0
    likely = bool((epss and epss[0] >= th["epss"]) or (epss_delta is not None and epss_delta >= th["epssDelta7d"])
                  or (lev is not None and lev >= th["lev"]))
    net = vec.get("AV") == "N"
    tests = {
        "F1": exploited and total,
        "F2": exploited,
        "F3": sig["ransomware"] or (sig["actors"] and exploited),
        "F4": net and vec.get("PR") == "N" and total and ctx["cls"] == "strategic",
        "F5": net and vec.get("PR") == "N" and vec.get("UI") == "N" and total
              and (ctx["cls"] is not None or not comp["floors"].get("F5", {}).get("requiresProductClass")),
        "F6": sig["weaponized"] and net,
        "F7": likely,
        "F9": total and bool(hot_products) and bool(product_keys(r) & hot_products),
        "F10": bool(ESCAPE_RE.search(desc)) and sig["poc"],
        "F13": sig["poc"],
        "F14": bool(CHAIN_RE.search(desc)) or bool(cwes & comp["fam"]["credentialTheft"]),
        "F15": likely and ctx["cls"] == "strategic",
    }
    combined = combine_scores(ratings, [f for f, ok in tests.items() if ok], cfg, comp)
    track = [k for k, v in (("kev", sig["kev"]), ("itw", sig["itw"]), ("poc", sig["poc"]), ("likely", likely)) if v]
    unknowns = [d for d in DIMENSIONS if ratings.get(d) is None]
    return {
        "scoringVersion": cfg["version"],
        "ratings": ratings,
        **combined,
        "trackingSignals": track,
        "pendingReview": len(unknowns) >= 2 and ratings.get("impact") in (None, 1.0) and vec.get("AV") in (None, "N"),
    }


def invariant_errors(r: dict, sig_result: dict, cfg: dict) -> list[str]:
    names = [t["name"] for t in cfg["tiers"]]
    need = names.index(cfg["hardRuleMinimumTier"])
    errs = []
    if sig_result["trackingSignals"] and names.index(sig_result["tier"]) > need:
        errs.append(f"{r.get('cve')}: hard tracking rule broken ({', '.join(sig_result['trackingSignals'])} "
                    f"but tier {sig_result['tier']})")
    if sig_result["finalScore"] + 1e-9 < sig_result["scoreMid"]:
        errs.append(f"{r.get('cve')}: final score below weighted score")
    return errs


def hot_products(records: dict[str, dict], ratings_by: dict[str, dict], now: datetime) -> set[tuple[str, str]]:
    """Products with a CISA KEV entry of Total impact added in the last 365 days (floor F9)."""
    cutoff = (now - timedelta(days=365)).date().isoformat()
    out: set[tuple[str, str]] = set()
    for cid, r in records.items():
        added = (r.get("kev") or {}).get("dateAdded")
        if added and added >= cutoff and (ratings_by.get(cid) or {}).get("impact") == 1.0:
            out |= {(_norm(r.get("vendor")), _norm(r.get("product")))}
    return {k for k in out if k[0] and k[1]}


def score_all(records: dict[str, dict], epss_scores: dict[str, list], cfg: dict, now: datetime,
              epss_delta: dict[str, float] | None = None) -> tuple[dict[str, dict], list[str]]:
    """Score every record; returns ({cve: significance}, invariant errors)."""
    comp = _compile(cfg)
    rated = {}
    for cid, r in records.items():
        e = epss_scores.get(cid)
        rated[cid] = (rate(r, tuple(e) if e else None, comp, cfg), tuple(e) if e else None)
    hot = hot_products(records, {c: v[0][0] for c, v in rated.items()}, now)
    out, errs = {}, []
    for cid, ((ratings, basis, ctx), e) in rated.items():
        # F9 compares against *other* KEV entries for the same product, so exclude the record itself
        own = {(_norm(records[cid].get("vendor")), _norm(records[cid].get("product")))} if records[cid].get("kev") else set()
        res = score(records[cid], ratings, ctx, cfg, comp, epss=e, epss_delta=(epss_delta or {}).get(cid),
                    hot_products=(hot - own) if own else hot)
        res["ratingBasis"] = basis
        errs += invariant_errors(records[cid], res, cfg)
        out[cid] = res
    return out, errs


def epss_deltas(epss_scores: dict[str, list], cfg: dict, fetch: Callable[[str], Any]) -> dict[str, float]:
    """7-day EPSS rise, fetched only where it can change the outcome: below the level threshold but at or above
    the delta threshold (a smaller current score cannot have risen by the delta)."""
    th = cfg["thresholds"]
    cands = sorted(c for c, v in epss_scores.items() if th["epssDelta7d"] <= v[0] < th["epss"])
    out: dict[str, float] = {}
    for i in range(0, len(cands), 100):
        raw = fetch(f"https://api.first.org/data/v1/epss?cve={','.join(cands[i:i + 100])}&scope=time-series")
        for row in (raw or {}).get("data", []) if isinstance(raw, dict) else []:
            series = sorted(((p.get("date"), float(p.get("epss"))) for p in row.get("time-series") or []
                             if p.get("date") and p.get("epss") is not None), reverse=True)
            try:
                now_score = float(row["epss"])
                today = datetime.fromisoformat(row.get("date") or series[0][0])
            except (KeyError, TypeError, ValueError, IndexError):
                continue
            week_ago = (today - timedelta(days=7)).date().isoformat()
            past = next((s for d, s in series if d <= week_ago), None)
            if past is not None:
                out[row["cve"]] = round(now_score - past, 5)
    return out


def summary(results: dict[str, dict], cfg: dict) -> dict:
    tiers = {t["name"]: 0 for t in cfg["tiers"]}
    fired: dict[str, int] = {}
    for s in results.values():
        tiers[s["tier"]] += 1
        for f in s["floorsFired"]:
            fired[f] = fired.get(f, 0) + 1
    return {"version": cfg["version"], "status": cfg.get("status"), "tiers": tiers,
            "tracked": sum(1 for s in results.values() if s["tracked"]),
            "hardRule": sum(1 for s in results.values() if s["trackingSignals"]),
            "pendingReview": sum(1 for s in results.values() if s["pendingReview"]),
            "floorsFired": dict(sorted(fired.items(), key=lambda kv: int(kv[0][1:])))}
