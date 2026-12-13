"""Cyber incident history: past and present attacks from open datasets and news feeds, normalised to the
AEGIS cyber-event types and correlated with CVEs, weakness types (CWE) and products.

Sources (each optional; a failing source keeps its last good records and is reported, never blocks the build):

| key              | what                                                   | how                          |
|------------------|--------------------------------------------------------|------------------------------|
| vcdb             | VERIS Community Database (Verizon), 2010s onward       | GitHub zip (JSON)            |
| ransomwatch      | Ransomware leak-site victim posts, 2020-2025 (archived)| GitHub raw JSON              |
| ransomware_live  | Leak-site victims (month by month) + press-reported    | api.ransomware.live/v2       |
|                  | cyberattacks, current                                  | (free, no key)               |
| eurepoc          | European Repository of Cyber Incidents, 2000 onward    | Zenodo record, latest version|
| csis             | CSIS "Significant Cyber Incidents" timeline, 2006 on   | public web page              |
| attack           | MITRE ATT&CK campaigns (dated, attributed)             | GitHub STIX                  |
| news             | Cyber news, government and vendor RSS/Atom feeds        | feeds in incident-feeds.json |
| imports          | Analyst-supplied CSV exports (UMD Cyber Events DB, CFR | threatwatch/data/incidents/  |
|                  | tracker, Hackmageddon, ...)                            | imports/*.csv                |

Evidence levels (``status``): ``confirmed`` (acknowledged by victim or authority, or curated by a research
dataset that requires it), ``reported`` (public reporting; not independently confirmed), ``claimed`` (threat-actor
claim, e.g. a leak-site post) and ``attributed`` (MITRE ATT&CK campaign). News items are always ``reported``:
nothing here is promoted into the curated AEGIS cyber-event log (global-intelligence/editorial/cyber-events.json)
automatically.

Standard library only.
"""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
import unicodedata
import zipfile
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable
from xml.etree import ElementTree as ET

from . import geo
from .common import SourceError, fetch_text, iso, safe_url

SCHEMA_VERSION = 1

# AEGIS cyber-event types (scripts/tw/cyber_events.py) + one history-only type for non-malicious loss/error.
TYPES = ("Outage", "Ransomware", "Data breach", "Intrusion / espionage", "DDoS", "Fraud / theft", "Supply chain",
         "Vulnerability exploitation", "Policy / advisory", "Error / physical loss")
SECTORS = ("Banking & finance", "Government", "Defense & intelligence", "Technology & cloud", "Healthcare", "Education",
           "Retail & consumer", "Manufacturing", "Energy & utilities", "Telecommunications", "Transportation",
           "Media & entertainment", "Legal & professional services", "Other")
STATUSES = ("confirmed", "reported", "claimed", "attributed")

VCDB_URL = "https://raw.githubusercontent.com/vz-risk/VCDB/master/data/joined/vcdb.json.zip"
RANSOMWATCH_URL = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
RL_API = "https://api.ransomware.live/v2"
EUREPOC_API = "https://zenodo.org/api/records/14965395/versions/latest"
CSIS_URL = "https://www.csis.org/programs/strategic-technologies-program/significant-cyber-incidents"
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

CVE_FIND = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
MONTHS = {m: i for i, m in enumerate(["january", "february", "march", "april", "may", "june", "july", "august",
                                      "september", "october", "november", "december"], start=1)}

# ------------------------------------------------------------------ classification
TYPE_RULES: list[tuple[str, re.Pattern]] = [
    ("Ransomware", re.compile(r"ransomware|ransom note|encrypt(?:ed|ion) (?:of )?(?:files|systems|servers)|"
                              r"double extortion|leak site|lockbit|akira|qilin|black ?basta|alphv|blackcat|"
                              r"\bplay ransomware|medusa|rhysida|cl0p|clop\b", re.I)),
    ("DDoS", re.compile(r"\bddos\b|denial[- ]of[- ]service|traffic flood|noname057|killnet", re.I)),
    ("Supply chain", re.compile(r"supply[- ]chain|third[- ]party (?:vendor|provider|supplier) (?:breach|compromise|"
                                r"hack)|malicious (?:package|update|npm|pypi|extension)|compromised (?:update|"
                                r"package|library|dependency)|software supply", re.I)),
    ("Vulnerability exploitation", re.compile(r"exploit(?:ed|ing|ation)? (?:a |the |of )?(?:zero[- ]day|"
                                              r"vulnerabilit|flaw|bug)|zero[- ]day|actively exploited|exploited in "
                                              r"the wild|mass[- ]exploitation|CVE-\d{4}-\d+", re.I)),
    ("Intrusion / espionage", re.compile(r"espionage|spy(?:ing)? campaign|state[- ](?:sponsored|backed|linked)|"
                                         r"\bapt\s?\d+|nation[- ]state|backdoor|infiltrat|intrusion|"
                                         r"cyber[- ]?spies|hacked into|breached (?:the )?networks?", re.I)),
    ("Fraud / theft", re.compile(r"\bstole\b|stolen (?:funds|crypto|\$)|heist|\btheft\b|fraud|business email "
                                 r"compromise|\bbec\b|wire transfer|crypto(?:currency)? (?:hack|exploit|drain)|"
                                 r"drained|scam", re.I)),
    ("Data breach", re.compile(r"data breach|breach(?:ed)?|data leak|leaked (?:data|records|database)|exposed "
                               r"(?:data|records|database)|personal (?:data|information) (?:of|was|were)|"
                               r"customer data|records (?:exposed|stolen)|unauthori[sz]ed access", re.I)),
    ("Outage", re.compile(r"outage|disrupt(?:ed|ion)|went offline|taken offline|systems? down|shut ?down "
                          r"(?:of )?(?:systems|operations)|cyberattack (?:forced|halted|disrupted)", re.I)),
    ("Policy / advisory", re.compile(r"advisory|guidance|warns|joint (?:alert|statement)|sanction|indict|"
                                     r"charged|arrest|takedown|seized|attribution", re.I)),
]
EVENT_RE = re.compile(r"cyber[- ]?attack|hack(?:ed|ers|ing)?\b|breach|ransomware|data leak|leaked|ddos|"
                      r"compromis|exploit|intrusion|espionage|stolen|extortion|outage|malware|wiper|"
                      r"zero[- ]day|threat actor|unauthori[sz]ed access", re.I)
SECTOR_RULES: list[tuple[str, re.Pattern]] = [
    ("Defense & intelligence", re.compile(r"\bdefen[cs]e (?:contractor|ministry|department|industrial)|military|"
                                          r"\barmy\b|\bnavy\b|air force|pentagon|\bdod\b|intelligence agency|"
                                          r"armed forces|weapons", re.I)),
    ("Government", re.compile(r"government|ministry|municipal|\bcity of\b|county|federal agency|state agency|"
                              r"parliament|senate|congress|embassy|\bcouncil\b|public sector|election|"
                              r"department of", re.I)),
    ("Healthcare", re.compile(r"hospital|health|medical|clinic|patient|pharma|healthcare|dental|nhs\b", re.I)),
    ("Banking & finance", re.compile(r"\bbank|financial|finance|insurance|insurer|credit union|payment|fintech|"
                                     r"crypto(?:currency)? exchange|brokerage|lender|\bdefi\b|wallet", re.I)),
    ("Education", re.compile(r"university|college|school|education|student|academ", re.I)),
    ("Energy & utilities", re.compile(r"energy|utility|utilities|power grid|electric|\boil\b|\bgas\b|pipeline|"
                                      r"water (?:utility|treatment|system)|nuclear|solar", re.I)),
    ("Telecommunications", re.compile(r"telecom|telco|mobile operator|carrier|broadband|\bisp\b|internet "
                                      r"provider|wireless", re.I)),
    ("Transportation", re.compile(r"airline|airport|aviation|railway|\brail\b|shipping|port of|logistics|"
                                  r"transit|trucking|maritime|automotive", re.I)),
    ("Manufacturing", re.compile(r"manufactur|factory|industrial|plant\b|semiconductor|chemical", re.I)),
    ("Retail & consumer", re.compile(r"retail|retailer|store|e-?commerce|restaurant|hotel|hospitality|"
                                     r"consumer|grocery|apparel|casino|gaming", re.I)),
    ("Media & entertainment", re.compile(r"media|broadcaster|newspaper|television|streaming|entertainment|"
                                         r"publisher|studio", re.I)),
    ("Legal & professional services", re.compile(r"law firm|legal|accounting|consult|professional services|"
                                                 r"\bcpa\b|audit", re.I)),
    ("Technology & cloud", re.compile(r"software|cloud|saas|technology|tech company|it services|managed service|"
                                      r"\bmsp\b|data center|developer|open[- ]source|platform", re.I)),
]
NAICS_SECTOR = [("928", "Defense & intelligence"), ("92", "Government"), ("52", "Banking & finance"),
                ("62", "Healthcare"), ("61", "Education"), ("22", "Energy & utilities"), ("211", "Energy & utilities"),
                ("517", "Telecommunications"), ("518", "Technology & cloud"), ("5112", "Technology & cloud"),
                ("5415", "Technology & cloud"), ("519", "Technology & cloud"), ("51", "Media & entertainment"),
                ("71", "Media & entertainment"), ("48", "Transportation"), ("49", "Transportation"),
                ("31", "Manufacturing"), ("32", "Manufacturing"), ("33", "Manufacturing"),
                ("44", "Retail & consumer"), ("45", "Retail & consumer"), ("72", "Retail & consumer"),
                ("54", "Legal & professional services")]


def classify_type(text: str, default: str | None = None) -> str | None:
    for name, rx in TYPE_RULES:
        if rx.search(text or ""):
            return name
    return default


def classify_sector(text: str) -> str | None:
    for name, rx in SECTOR_RULES:
        if rx.search(text or ""):
            return name
    return None


def naics_sector(code: Any) -> str | None:
    c = str(code or "").strip()
    if not c.isdigit():
        return None
    for prefix, sector in NAICS_SECTOR:
        if c.startswith(prefix):
            return sector
    return "Other"


# Widely used names for vulnerabilities that incident write-ups often cite instead of the CVE ID.
NICKNAMES = [
    (r"log4shell", ["CVE-2021-44228"]), (r"proxylogon", ["CVE-2021-26855"]),
    (r"proxynotshell", ["CVE-2022-41040", "CVE-2022-41082"]),
    (r"proxyshell", ["CVE-2021-34473", "CVE-2021-34523", "CVE-2021-31207"]), (r"eternalblue", ["CVE-2017-0144"]),
    (r"zerologon", ["CVE-2020-1472"]), (r"printnightmare", ["CVE-2021-34527"]), (r"follina", ["CVE-2022-30190"]),
    (r"heartbleed", ["CVE-2014-0160"]), (r"shellshock", ["CVE-2014-6271"]), (r"citrix ?bleed", ["CVE-2023-4966"]),
    (r"toolshell", ["CVE-2025-53770"]), (r"regresshion", ["CVE-2024-6387"]), (r"spring4shell", ["CVE-2022-22965"]),
    (r"bluekeep", ["CVE-2019-0708"]), (r"text4shell", ["CVE-2022-42889"]), (r"dirty ?cow", ["CVE-2016-5195"]),
]
NICK_RX = [(re.compile(r"(?<![\w-])" + p + r"(?![\w-])", re.I), c) for p, c in NICKNAMES]


def cves_in(text: str) -> list[str]:
    seen: dict[str, None] = {}
    for m in CVE_FIND.finditer(text or ""):
        seen[f"CVE-{m.group(1)}-{m.group(2)}"] = None
    if text and not seen:  # a nickname counts only when the text names no CVE ID itself
        for rx, ids in NICK_RX:
            if rx.search(text):
                for c in ids:
                    seen[c] = None
    return list(seen)


_COUNTRY_RX: list[tuple[str, re.Pattern]] | None = None
_AMBIGUOUS = {"Georgia", "Jordan", "Chad", "Niger", "Guinea", "Turkey", "Dominica", "America", "American",
              "Polish", "Japanese", "Swiss"}


def countries_in(text: str) -> list[str]:
    global _COUNTRY_RX
    if _COUNTRY_RX is None:
        _COUNTRY_RX = []
        for iso2, names in geo.ALIASES.items():
            words = [n for n in names if n not in _AMBIGUOUS and len(n) > 2] or []
            if words:
                _COUNTRY_RX.append((iso2, re.compile(r"(?<![\w.])(?:" + "|".join(re.escape(w) for w in words)
                                                     + r")(?![\w])")))
    found = [iso2 for iso2, rx in _COUNTRY_RX if rx.search(text or "")]
    return found[:6]


def region_of(countries: list[str]) -> str:
    return "US" if countries == ["US"] else "Global"


class ActorIndex:
    """Match threat-actor names (MITRE ATT&CK groups + aliases, ransomware group names) in free text."""

    STOP = {"Equation", "Ember", "Moses", "Dust", "Storm", "Ghost", "Gold", "Silence", "Lead", "Cobalt", "Turbine",
            "Magic", "Shark", "Stone", "Phantom", "Night", "Play", "Royal", "Hive", "Nova", "Inc", "Lynx", "Cicada",
            "Ransom", "Darkside", "Dragon", "Spider", "Scattered", "Medusa", "Trigona", "Money", "Mallard"}

    def __init__(self, groups: Iterable[tuple[str, str, list[str]]], extra: Iterable[str] = ()):
        self.canon: dict[str, tuple[str, str | None]] = {}
        for gid, name, aliases in groups:
            for n in [name, *aliases]:
                if isinstance(n, str) and len(n) >= 4 and n not in self.STOP:
                    self.canon.setdefault(n.lower(), (name, gid))
        for n in extra:
            if isinstance(n, str) and len(n) >= 5 and n.title() not in self.STOP:
                self.canon.setdefault(n.lower(), (n, None))
        names = sorted(self.canon, key=len, reverse=True)
        self.rx = re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in names) + r")(?![\w-])", re.I) \
            if names else None

    def find(self, text: str) -> list[tuple[str, str | None]]:
        if not self.rx or not text:
            return []
        out: dict[str, str | None] = {}
        for m in self.rx.finditer(text):
            name, gid = self.canon[m.group(1).lower()]
            out.setdefault(name, gid)
        return list(out.items())[:4]


def _clean(t: Any, n: int = 600) -> str:
    s = html.unescape(re.sub(r"<[^>]+>", " ", str(t or "")))
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 1].rsplit(" ", 1)[0] + "…"


def _norm_victim(v: str) -> str:
    v = re.sub(r"https?://|www\.", "", (v or "").lower())
    v = re.sub(r"\.(com|net|org|gov|edu|co|io|de|fr|uk|it|es|ca|au|br|in|jp)(\.[a-z]{2})?\b", "", v)
    v = re.sub(r"\b(inc|llc|ltd|corp|corporation|company|co|gmbh|s\.?a\.?|plc|group|the)\b", "", v)
    return re.sub(r"[^a-z0-9]", "", v)


def _id(dataset: str, key: str) -> str:
    return f"INC-{dataset[:3].upper()}-{hashlib.sha1(f'{dataset}|{key}'.encode()).hexdigest()[:10]}"


def _date(y: Any, m: Any = None, d: Any = None) -> tuple[str | None, str]:
    try:
        y = int(y)
        if not 1980 <= y <= 2100:
            return None, "unknown"
        if m:
            m = int(m)
            if d:
                return date(y, m, int(d)).isoformat(), "day"
            return f"{y:04d}-{m:02d}", "month"
        return f"{y:04d}", "year"
    except (TypeError, ValueError):
        return None, "unknown"


def _parse_any_date(s: Any) -> tuple[str | None, str]:
    s = str(s or "").strip()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return _date(*m.groups())
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", s)
    if m:
        return _date(m.group(3), m.group(1), m.group(2))
    m = re.match(r"(\d{1,2})\.(\d{1,2})\.(\d{4})", s)
    if m:
        return _date(m.group(3), m.group(2), m.group(1))
    m = re.match(r"(\d{4})/(\d{1,2})/(\d{1,2})", s)
    if m:
        return _date(*m.groups())
    m = re.match(r"(\d{4})-(\d{2})$", s)
    if m:
        return _date(*m.groups())
    m = re.match(r"([A-Za-z]+)\.? (\d{1,2}),? (\d{4})", s)
    if m and m.group(1).lower() in MONTHS:
        return _date(m.group(3), MONTHS[m.group(1).lower()], m.group(2))
    for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z", "%d %b %Y"):
        try:
            return datetime.strptime(s, fmt).date().isoformat(), "day"
        except ValueError:
            pass
    m = re.match(r"(\d{4})$", s)
    return _date(m.group(1)) if m else (None, "unknown")


def make(dataset: str, key: str, *, date_: str | None, dp: str, title: str, summary: str = "",
         victim: str | None = None, countries: list[str] | None = None, sector: str | None = None,
         type_: str | None = None, actor: str | None = None, actor_id: str | None = None,
         actor_type: str | None = None, motive: str | None = None, cves: list[str] | None = None,
         records: int | None = None, status: str = "reported", sources: list[dict] | None = None,
         vectors: list[str] | None = None) -> dict | None:
    if not date_ or not title:
        return None
    countries = [c for c in (countries or []) if c in geo.NAMES][:8]
    if actor and re.fullmatch(r"\s*(?:not attributed|unattributed|unknown|undetermined|n/?a|none|nan|null|"
                              r"not available|no attribution|-)\s*", str(actor), re.I):
        actor = actor_id = None  # placeholders are not actor names
    text = f"{title}. {summary}"
    rec = {
        "id": _id(dataset, key),
        "date": date_, "dp": dp,
        "title": _clean(title, 200),
        "summary": _clean(summary, 600) or None,
        "victim": _clean(victim, 160) or None,
        "countries": countries,
        "region": region_of(countries),
        "sector": sector if sector in SECTORS else (classify_sector(text) or ("Other" if sector else None)),
        "type": type_ if type_ in TYPES else classify_type(text, "Data breach" if dataset == "vcdb" else None),
        "actor": _clean(actor, 120) or None,
        "actorId": actor_id,
        "actorType": actor_type,
        "motive": motive,
        "cves": sorted({c.upper() for c in (cves or []) + cves_in(text)})[:25],
        "records": records if isinstance(records, int) and records > 0 else None,
        "vectors": vectors or None,
        "status": status if status in STATUSES else "reported",
        "datasets": [dataset],
        "sources": [{**s, "url": safe_url(s["url"])} for s in (sources or [])
                    if isinstance(s, dict) and safe_url(s.get("url"))][:6],
    }
    return {k: v for k, v in rec.items() if v not in (None, [], "")} | {"id": rec["id"], "date": rec["date"],
                                                                         "title": rec["title"]}


def _src(publisher: str, url: Any, title: str | None = None) -> dict:
    u = safe_url(str(url or "").strip())
    return {"publisher": publisher, "url": u, **({"title": _clean(title, 200)} if title else {})} if u else {}


# ------------------------------------------------------------------ collectors
def collect_vcdb(raw_zip: bytes | None = None, raw_json: Any = None) -> list[dict]:
    if raw_json is None:
        zf = zipfile.ZipFile(io.BytesIO(raw_zip))
        name = next(n for n in zf.namelist() if n.endswith(".json"))
        raw_json = json.loads(zf.read(name))
    out = []
    for inc in raw_json:
        if not isinstance(inc, dict):
            continue
        t = inc.get("timeline", {}).get("incident", {})
        d, dp = _date(t.get("year"), t.get("month"), t.get("day"))
        victim = inc.get("victim") or {}
        action = inc.get("action") or {}
        actor = inc.get("actor") or {}
        attr = inc.get("attribute") or {}
        conf = attr.get("confidentiality") or {}
        mal = action.get("malware") or {}
        hack = action.get("hacking") or {}
        cves = cves_in(json.dumps(action))
        varieties = set(mal.get("variety") or []) | set(hack.get("variety") or [])
        motives = sorted({m for a in actor.values() if isinstance(a, dict) for m in a.get("motive") or []}
                         - {"Unknown", "NA"})
        ext = actor.get("external") or {}
        if "Ransomware" in varieties:
            typ = "Ransomware"
        elif "DoS" in varieties:
            typ = "DDoS"
        elif cves or "Exploit vuln" in varieties:
            typ = "Vulnerability exploitation"
        elif "Espionage" in motives:
            typ = "Intrusion / espionage"
        elif str(conf.get("data_disclosure", "")).lower() in ("yes", "potentially"):
            typ = "Error / physical loss" if set(action) <= {"error", "physical"} else "Data breach"
        elif set(action) <= {"error", "physical"}:
            typ = "Error / physical loss"
        elif "availability" in attr:
            typ = "Outage"
        else:
            typ = "Data breach" if "social" in action or "misuse" in action else "Intrusion / espionage"
        if "Financial" in motives and "social" in action and typ in ("Data breach", "Intrusion / espionage"):
            typ = "Fraud / theft"
        victim_name = victim.get("victim_id") if isinstance(victim.get("victim_id"), str) else None
        if victim_name and (re.fullmatch(r"[\d\W_]+", victim_name) or len(victim_name) < 3
                            or victim_name.lower() in ("unknown", "not applicable", "none")):
            victim_name = None  # internal VCDB ids and placeholders are not victim names
        summary = inc.get("summary") or ""
        refs = [r.strip() for r in re.split(r"[;\s]+", str(inc.get("reference") or "")) if r.strip()]
        sources = [s for s in (_src("VCDB reference", r) for r in refs[:3]) if s]
        sources.append({"publisher": "VERIS Community Database",
                        "url": f"https://github.com/vz-risk/VCDB/blob/master/data/json/validated/"
                               f"{inc.get('incident_id', '').upper()}.json"} if inc.get("incident_id") else {})
        title = (f"{victim_name}: " if victim_name else "") + (summary.split(". ")[0] if summary else typ)
        records = conf.get("data_total") if isinstance(conf.get("data_total"), int) else None
        rec = make("vcdb", str(inc.get("incident_id") or summary[:80]), date_=d, dp=dp, title=title,
                   summary=summary, victim=victim_name,
                   countries=[c for c in victim.get("country") or [] if isinstance(c, str)],
                   sector=naics_sector(victim.get("industry")), type_=typ,
                   actor=(ext.get("name") if isinstance(ext.get("name"), str) else None),
                   actor_type=", ".join(sorted(k for k in actor if k in ("external", "internal", "partner"))) or None,
                   motive=", ".join(motives) or None, cves=cves, records=records, status="reported",
                   sources=[s for s in sources if s],
                   vectors=sorted((set(hack.get("vector") or []) | set(mal.get("vector") or [])) - {"Unknown"})[:5])
        if rec:
            out.append(rec)
    return out


def collect_ransomwatch(posts: list) -> list[dict]:
    out = []
    for p in posts:
        if not isinstance(p, dict) or not p.get("post_title") or not p.get("group_name"):
            continue
        d, dp = _parse_any_date(p.get("discovered"))
        victim = _clean(p["post_title"], 160)
        rec = make("ransomwatch", f"{p['group_name']}|{_norm_victim(victim)}", date_=d, dp=dp,
                   title=f"{victim} listed on {p['group_name']} leak site", victim=victim, type_="Ransomware",
                   actor=p["group_name"], actor_type="criminal (ransomware)", motive="Financial", status="claimed",
                   sources=[{"publisher": "ransomwatch (leak-site monitor)",
                             "url": "https://github.com/joshhighet/ransomwatch"}])
        if rec:
            out.append(rec)
    return out


def _first(d: dict, *keys: str) -> Any:
    for k in keys:
        v = d.get(k)
        if v not in (None, "", []):
            return v
    return None


_EXACT_COUNTRY: dict[str, str] | None = None
_ISO_NAMES = {"korea (the republic of)": "KR", "republic of korea": "KR", "korea, republic of": "KR",
              "korea (the democratic people's republic of)": "KP", "korea (the democratic people’s republic of)": "KP",
              "democratic people's republic of korea": "KP", "viet nam": "VN", "lao people's democratic republic": "LA",
              "united states of america": "US", "russian federation": "RU", "iran (islamic republic of)": "IR",
              "syrian arab republic": "SY", "türkiye": "TR", "turkey": "TR", "moldova (the republic of)": "MD",
              "tanzania, the united republic of": "TZ", "bolivia (plurinational state of)": "BO",
              "venezuela (bolivarian republic of)": "VE", "taiwan (province of china)": "TW",
              "united kingdom of great britain and northern ireland": "GB", "czech republic": "CZ",
              "netherlands (the)": "NL", "philippines (the)": "PH", "united arab emirates (the)": "AE"}


def _country_code(v: Any) -> list[str]:
    """Structured country field (one or more names / ISO2 codes) -> ISO2 list. Exact names first, including names
    that are ambiguous in free text (Georgia, Jordan, Niger, Turkey)."""
    global _EXACT_COUNTRY
    if _EXACT_COUNTRY is None:
        _EXACT_COUNTRY = {n.lower(): iso2 for iso2, names in geo.ALIASES.items() for n in names}
        _EXACT_COUNTRY.update(_ISO_NAMES)
    s = str(v or "").strip()
    if len(s) == 2 and s.upper() in geo.NAMES:
        return [s.upper()]
    if s.upper() == "UK":
        return ["GB"]
    if s.lower() in _EXACT_COUNTRY:
        return [_EXACT_COUNTRY[s.lower()]]
    parts = [p.strip().lower() for p in re.split(r"[;|]", s) if p.strip()]
    if len(parts) > 1 and all(p in _EXACT_COUNTRY for p in parts):
        return list(dict.fromkeys(_EXACT_COUNTRY[p] for p in parts))
    return countries_in(s)


def rl_victim(v: dict) -> dict | None:
    victim = _clean(_first(v, "victim", "post_title", "name"), 160)
    group = _first(v, "group", "group_name")
    if not victim or not group:
        return None
    d, dp = _parse_any_date(_first(v, "attackdate", "discovered", "published"))
    sector = None
    act = str(_first(v, "activity", "sector") or "")
    if act and act.lower() not in ("not found", "unknown"):
        sector = classify_sector(act) or "Other"
    press = [s for s in (_src("Press", p.get("url") if isinstance(p, dict) else p) for p in (v.get("press") or [])) if s]
    url = safe_url(str(_first(v, "url", "permalink") or ""))
    return make("ransomware_live", f"{group}|{_norm_victim(victim)}", date_=d, dp=dp,
                title=f"{victim} listed on {group} leak site", summary=_clean(v.get("description"), 400),
                victim=victim, countries=_country_code(v.get("country")), sector=sector, type_="Ransomware",
                actor=group, actor_type="criminal (ransomware)", motive="Financial", status="claimed",
                sources=([{"publisher": "Ransomware.live", "url": url}] if url else
                         [{"publisher": "Ransomware.live", "url": f"https://www.ransomware.live/group/{group}"}])
                + press)


def rl_attack(a: dict) -> dict | None:
    title = _clean(_first(a, "title", "victim", "name"), 200)
    if not title:
        return None
    d, dp = _parse_any_date(_first(a, "date", "published", "added", "discovered"))
    summary = _clean(_first(a, "summary", "description"), 600)
    url = _first(a, "url", "link", "source")
    text = f"{title}. {summary}"
    return make("ransomware_live", f"attack|{title}|{d}", date_=d, dp=dp, title=title, summary=summary,
                victim=_clean(_first(a, "victim", "domain"), 160) or None,
                countries=_country_code(a.get("country")) or countries_in(text),
                type_=classify_type(text, "Intrusion / espionage"), status="reported",
                sources=[s for s in [_src("Press (via Ransomware.live)", url)] if s])


def collect_eurepoc(csv_text: str) -> list[dict]:
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    if not rows:
        raise SourceError("EuRepoC CSV is empty")
    cols = {c.lower(): c for c in rows[0].keys() if c}

    def col(*names: str) -> str | None:
        for n in names:
            if n in cols:
                return cols[n]
        for n in names:
            hit = next((c for lc, c in cols.items() if n in lc), None)
            if hit:
                return hit
        return None

    c_id, c_name, c_desc = col("incident_id", "id"), col("name", "title"), col("description")
    c_start = col("start_date", "start date", "date")
    c_type = col("incident_type", "type")
    c_rc, c_rcat = col("receiver_country"), col("receiver_category", "receiver_category_subcode")
    c_rname = col("receiver_name")
    c_ia, c_ic, c_icat = col("initiator_name", "attributed_initiator"), col("initiator_country"), \
        col("initiator_category")
    c_src = col("source_url", "sources_url", "source")
    if not (c_name and c_start):
        raise SourceError(f"EuRepoC CSV columns not recognised: {list(cols)[:20]}")
    out, skipped = [], []
    for r in rows:
        d, dp = _parse_any_date(r.get(c_start))
        text = " ".join(str(v) for v in r.values() if v)
        itype = str(r.get(c_type) or "")
        if re.search(r"ransomware", text, re.I):
            typ = "Ransomware"
        elif re.search(r"ddos|denial", itype, re.I):
            typ = "DDoS"
        elif re.search(r"data theft|data breach|leak", itype, re.I):
            typ = "Data breach"
        elif re.search(r"disruption|wiper|destruct", itype, re.I):
            typ = "Outage"
        elif re.search(r"hijack|espionage|theft", itype, re.I):
            typ = "Intrusion / espionage"
        else:
            typ = classify_type(text, "Intrusion / espionage")
        rc = [c for part in re.split(r"[;,]", str(r.get(c_rc) or "")) for c in _country_code(part.strip())]
        urls = re.findall(r"https://[^\s;,'\"]+", str(r.get(c_src) or ""))[:3] if c_src else []
        ia = str(r.get(c_ia) or "").split(";")[0].strip() if c_ia else ""
        rec = make("eurepoc", str(r.get(c_id) or r.get(c_name)), date_=d, dp=dp, title=r.get(c_name) or "",
                   summary=r.get(c_desc) or "", victim=(str(r.get(c_rname) or "").split(";")[0] or None)
                   if c_rname else None, countries=rc,
                   sector=classify_sector(str(r.get(c_rcat) or "")) if c_rcat else None, type_=typ,
                   actor=ia if ia and ia.lower() not in ("not available", "unknown", "nan") else None,
                   actor_type=(str(r.get(c_icat) or "").split(";")[0] or None) if c_icat else None,
                   motive=None, cves=cves_in(text), status="confirmed",
                   sources=[{"publisher": "EuRepoC", "url": "https://eurepoc.eu/database/"}]
                   + [s for s in (_src("EuRepoC source", u) for u in urls) if s])
        if not rec:
            skipped.append(r)
            continue
        if rec:
            if c_ic and r.get(c_ic):
                rec["actorCountry"] = [c for c in _country_code(str(r[c_ic]).split(";")[0])][:1] or None
                if not rec["actorCountry"]:
                    rec.pop("actorCountry")
            out.append(rec)
    if not out:
        sample = {k: str(v)[:40] for k, v in list((skipped or rows)[0].items())[:12]}
        raise SourceError(f"EuRepoC: 0 of {len(rows)} rows parsed; name={c_name!r} start={c_start!r}; "
                          f"columns={list(cols)[:30]}; first row={sample}")
    return out


def collect_csis(page_html: str, actors: ActorIndex | None = None) -> list[dict]:
    text = html.unescape(re.sub(r"<(?:/p|br\s*/?|/li|/div|/h\d)>", "\n", page_html, flags=re.I))
    text = re.sub(r"<[^>]+>", " ", text)
    out = []
    pat = re.compile(r"(January|February|March|April|May|June|July|August|September|October|November|December)"
                     r"\s+(\d{4})\s*[:.]\s*(?:\(\d+/\d+\)\s*)?(.+?)(?=\n\s*\n|\n\s*(?:January|February|March|April|"
                     r"May|June|July|August|September|October|November|December)\s+\d{4}\s*[:.]|\Z)", re.S)
    for m in pat.finditer(text):
        body = _clean(m.group(3), 900)
        if len(body) < 30:
            continue
        d, dp = _date(m.group(2), MONTHS[m.group(1).lower()])
        found = actors.find(body) if actors else []
        rec = make("csis", f"{d}|{body[:120]}", date_=d, dp=dp, title=body.split(". ")[0][:200], summary=body,
                   countries=countries_in(body), type_=classify_type(body, "Intrusion / espionage"),
                   actor=found[0][0] if found else None, actor_id=found[0][1] if found else None,
                   status="reported",
                   sources=[{"publisher": "CSIS Significant Cyber Incidents", "url": CSIS_URL}])
        if rec:
            out.append(rec)
    if len(out) < 20:
        raise SourceError(f"CSIS page parsed only {len(out)} incidents; layout may have changed")
    return out


def collect_attack(stix: dict, cve_intel: dict | None = None) -> list[dict]:
    objs = {o["id"]: o for o in stix.get("objects", []) if isinstance(o, dict) and "id" in o}
    by_campaign_group: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for o in objs.values():
        if o.get("type") == "relationship" and o.get("relationship_type") == "attributed-to":
            src, tgt = objs.get(o.get("source_ref")), objs.get(o.get("target_ref"))
            if src and tgt and src.get("type") == "campaign" and tgt.get("type") == "intrusion-set":
                gid = next((r.get("external_id") for r in tgt.get("external_references", [])
                            if r.get("source_name") == "mitre-attack"), None)
                by_campaign_group[src["id"]].append((tgt.get("name"), gid))
    camp_cves: dict[str, list[str]] = defaultdict(list)
    for cve, info in (cve_intel or {}).items():
        for c in info.get("campaigns") or []:
            camp_cves[c.get("id")].append(cve)
    out = []
    for o in objs.values():
        if o.get("type") != "campaign" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        cid = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        d, dp = _parse_any_date((o.get("first_seen") or "")[:10])
        if dp == "day":
            dp = "month"
            d = d[:7]
        desc = re.sub(r"\[([^\]]+)\]\(https://attack\.mitre\.org/[^)]+\)", r"\1", o.get("description") or "")
        desc = re.sub(r"\(Citation:[^)]+\)", "", desc)
        groups = by_campaign_group.get(o["id"], [])
        rec = make("attack", cid or o["id"], date_=d, dp=dp, title=f"{o.get('name')} (MITRE ATT&CK {cid})",
                   summary=desc, countries=countries_in(desc), type_=classify_type(desc, "Intrusion / espionage"),
                   actor=groups[0][0] if groups else None, actor_id=groups[0][1] if groups else None,
                   cves=camp_cves.get(cid, []) + cves_in(desc), status="attributed",
                   sources=[{"publisher": "MITRE ATT&CK", "url": f"https://attack.mitre.org/campaigns/{cid}"}]
                   if cid else [])
        if rec:
            if o.get("last_seen"):
                rec["lastSeen"] = o["last_seen"][:10]
            out.append(rec)
    return out


def parse_feed(xml_text: str) -> list[dict]:
    """RSS 2.0 / Atom / RSS 1.0 -> [{title, link, date, summary}]."""
    xml_text = re.sub(r"^[^<]+", "", xml_text.strip())
    try:
        root = ET.fromstring(xml_text.encode("utf-8"))
    except ET.ParseError:
        fixed = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text)
        fixed = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", fixed)
        root = ET.fromstring(fixed.encode("utf-8"))
    items = []
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        get = {c.tag.rsplit("}", 1)[-1]: c for c in el}
        title = (get.get("title").text if get.get("title") is not None else "") or ""
        link = ""
        if get.get("link") is not None:
            link = get["link"].text or get["link"].get("href") or ""
        for c in el:
            if c.tag.rsplit("}", 1)[-1] == "link" and c.get("rel", "alternate") == "alternate" and c.get("href"):
                link = c.get("href")
                break
        dt = next((get[k].text for k in ("pubDate", "published", "updated", "date") if get.get(k) is not None
                   and get[k].text), "")
        summ = next((get[k].text for k in ("description", "summary", "content", "encoded") if get.get(k) is not None
                     and get[k].text), "")
        items.append({"title": _clean(title, 300), "link": (link or "").strip(), "date": dt.strip(),
                      "summary": _clean(summ, 1200)})
    return items


def news_item(feed: dict, it: dict, actors: ActorIndex | None) -> dict | None:
    text = f"{it['title']}. {it['summary']}"
    if not EVENT_RE.search(text):
        return None
    d, dp = _parse_any_date(it.get("date"))
    if not d:
        return None
    url = safe_url(it.get("link") or "")
    if not url:
        return None
    found = actors.find(text) if actors else []
    typ = classify_type(text)
    if not typ:
        return None
    rec = make("news", url, date_=d, dp=dp, title=it["title"], summary=it["summary"][:600],
               countries=countries_in(text), type_=typ, actor=found[0][0] if found else None,
               actor_id=found[0][1] if found else None, status="reported",
               sources=[{"publisher": feed.get("name", "News"), "url": url, "title": it["title"][:200]}])
    if rec:
        rec["feed"] = feed.get("id")
        rec["feedKind"] = feed.get("kind")
    return rec


IMPORT_COLS = {
    "date": ("event_date", "date", "start_date", "incident_date", "date_of_attack", "reported_date"),
    "title": ("title", "event_title", "name", "incident"),
    "summary": ("description", "summary", "event_description", "notes"),
    "victim": ("organization", "victim", "target", "receiver_name", "affected_organization"),
    "country": ("country", "victim_country", "target_country", "receiver_country"),
    "sector": ("industry", "sector", "target_sector", "receiver_category"),
    "naics": ("industry_code", "naics", "naics_code"),
    "type": ("event_type", "type", "attack_type", "incident_type", "attack"),
    "subtype": ("event_subtype", "subtype"),
    "actor": ("actor", "threat_actor", "author", "initiator_name", "sponsor"),
    "actorType": ("actor_type", "actor_category"),
    "actorCountry": ("actor_country", "initiator_country"),
    "motive": ("motive", "motivation"),
    "url": ("source_url", "url", "link", "source", "reference"),
    "key": ("slug", "id", "event_id", "incident_id"),
}
# University of Maryland Cyber Events Database (cybereventsdatabase.org) codes event_type as
# Disruptive / Exploitive / Mixed and names the effect in event_subtype.
CEDB_SUBTYPE = [
    (re.compile(r"external denial of service", re.I), "DDoS"),
    (re.compile(r"internal denial of service", re.I), "Outage"),
    (re.compile(r"data attack", re.I), None),               # destruction / encryption: decided by the text
    (re.compile(r"message manipulation", re.I), "Intrusion / espionage"),
    (re.compile(r"exploitation of", re.I), None),           # theft vs espionage: decided by motive and text
    (re.compile(r"physical attack", re.I), "Outage"),
]
IMPACT_COLS = (("magnitude", "Impact"), ("duration", "Duration"), ("scope", "Scope"), ("org_data", "Organisation data"),
               ("cust_data", "Customer data"), ("ip", "Intellectual property"))
_UNKNOWN = {"", "undetermined", "unknown", "n/a", "na", "none", "nan", "null", "not available"}


def _rows_from(text: str, fmt: str) -> list[dict]:
    if fmt == "json":
        data = json.loads(text)
        if isinstance(data, dict):
            data = next((v for k in ("data", "events", "records", "items", "results") if isinstance(
                v := data.get(k), list)), [])
        return [{str(k): ("" if v is None else str(v) if not isinstance(v, (list, dict)) else
                          "; ".join(map(str, v)) if isinstance(v, list) else json.dumps(v))
                 for k, v in r.items()} for r in data if isinstance(r, dict)]
    return list(csv.DictReader(io.StringIO(text)))


def collect_import(name: str, text: str, fmt: str = "csv") -> list[dict]:
    rows = _rows_from(text, fmt)
    if not rows:
        return []
    keys = {k for r in rows[:50] for k in r if k}
    lower = {c.lower().strip(): c for c in keys}
    pick = {k: next((lower[c] for c in cands if c in lower), None) for k, cands in IMPORT_COLS.items()}
    if not pick["date"] or not (pick["title"] or pick["summary"] or pick["victim"]):
        raise SourceError(f"{name}: needs a date column and a title/description/victim column "
                          f"(found: {sorted(lower)[:25]})")
    out = []
    for i, r in enumerate(rows):
        def g(k: str) -> str:
            v = (r.get(pick[k]) or "").strip() if pick[k] else ""
            return "" if v.lower() in _UNKNOWN else v
        d, dp = _parse_any_date(g("date"))
        text_all = " ".join(v for v in r.values() if isinstance(v, str))
        victim, sub, motive = g("victim"), g("subtype"), g("motive")
        title = g("title") or (f"{victim}: {sub}" if victim and sub else victim) or g("summary")[:150]
        typ = g("type")
        if typ not in TYPES:
            mapped = None
            for rx, t in CEDB_SUBTYPE:
                if sub and rx.search(sub):
                    mapped = t
                    break
            if mapped is None:
                if re.search(r"espionage", motive, re.I):
                    mapped = classify_type(f"{g('summary')} {g('title')}") if re.search(
                        r"ransom", text_all, re.I) else "Intrusion / espionage"
                else:
                    mapped = classify_type(f"{typ} {sub} {g('summary')} {g('title')}",
                                           "Outage" if re.search(r"data attack|disruptive", f"{sub} {typ}", re.I)
                                           else "Data breach")
            typ = mapped or "Intrusion / espionage"
            if typ == "Policy / advisory":  # incident datasets record attacks; "arrest" / "warns" in the text
                typ = "Outage" if re.search(r"data attack|disruptive", f"{sub} {g('type')}", re.I) else "Data breach"
        naics = g("naics")
        sector = None if naics == "51" else (naics_sector(naics) if naics else None)
        if naics == "51":  # NAICS 51 "Information" spans software, telecom and media: decide from the text
            sector = classify_sector(f"{victim}. {g('summary')}") or "Technology & cloud"
        if not sector or sector == "Other":
            sector = classify_sector(g("sector")) or sector or classify_sector(f"{victim}. {g('summary')}")
        key = g("key") or f"{i}|{title}|{d}"
        rec = make(f"import:{name}", key, date_=d, dp=dp, title=title, summary=g("summary"),
                   victim=victim or None, countries=_country_code(g("country")) or countries_in(g("summary")),
                   sector=sector, type_=typ, actor=g("actor") or None, actor_type=g("actorType") or None,
                   motive=motive or None, cves=cves_in(text_all), status="reported",
                   sources=[s for s in [_src(name, g("url"))] if s])
        if rec:
            rec["datasets"] = [f"import:{name}"]
            rec["importFile"] = name
            ac = _country_code(g("actorCountry"))
            if ac:
                rec["actorCountry"] = ac[:1]
            low = {k.lower(): k for k in r}
            effect = [f"{label}: {_clean(r[low[c]], 200)}" for c, label in IMPACT_COLS
                      if c in low and str(r[low[c]]).strip().lower() not in _UNKNOWN]
            if effect:
                rec["effect"] = "; ".join(effect)[:600]
            out.append(rec)
    return out


# ------------------------------------------------------------------ merge / dedupe
def event_key(r: dict) -> str:
    """Records with the same key describe the same event: same month, same normalised victim, same type."""
    v = _norm_victim(r.get("victim", ""))
    return f"{r['date'][:7]}|{v}|{r.get('type')}" if v and len(v) >= 4 else r["id"]


def dedupe(records: list[dict]) -> list[dict]:
    """Merge records that describe the same event: same month, same normalised victim and same type, across
    datasets. Leak-site posts of one victim by one group collapse to one record. Sources and datasets union."""
    out: dict[str, dict] = {}
    rank = {"confirmed": 3, "attributed": 2, "reported": 1, "claimed": 0}
    for r in records:
        key = event_key(r)
        if key not in out:
            out[key] = r
            continue
        a = out[key]
        if rank.get(r.get("status"), 0) > rank.get(a.get("status"), 0):
            a, r = r, a
            out[key] = a
        a["datasets"] = sorted(set(a.get("datasets", [])) | set(r.get("datasets", [])))
        urls = {s["url"] for s in a.get("sources", [])}
        a["sources"] = (a.get("sources", []) + [s for s in r.get("sources", []) if s["url"] not in urls])[:8]
        a["cves"] = sorted(set(a.get("cves", [])) | set(r.get("cves", []))) or a.get("cves")
        for k in ("sector", "actor", "actorId", "summary", "records", "countries", "region"):
            if not a.get(k) and r.get(k):
                a[k] = r[k]
        if not a.get("cves"):
            a.pop("cves", None)
    return list(out.values())


# ------------------------------------------------------------------ correlation
def _top(c: Counter, n: int = 8) -> list[list]:
    return [[k, v] for k, v in c.most_common(n) if k]


class Correlator:
    """Join incidents to CVEs, and through the CVE catalog to weakness types (CWE) and vendor/product."""

    def __init__(self, catalog: dict[str, dict], cwe_names: dict[str, str],
                 listable: Callable[[dict], bool] = lambda r: True):
        self.catalog = catalog          # cve -> {vendor, product, cwes, kev{dateAdded, ransomware}, cvss, epss, ...}
        self.cwe_names = cwe_names
        # Incidents from restricted datasets (e.g. a licensed research export) are counted in the aggregates but
        # never listed individually: no title, victim, text or link of theirs leaves the private store.
        self.listable = listable

    def product_index(self) -> tuple[re.Pattern | None, dict[str, str]]:
        """Distinctive KEV product names for text matching (e.g. 'MOVEit Transfer', 'NetScaler')."""
        generic = {"windows", "office", "server", "kernel", "linux", "chrome", "android", "ios", "macos", "firefox",
                   "edge", "exchange", "internet explorer", "multiple products", "framework", "browser", "router",
                   "firmware", "java", "flash player", "acrobat and reader", "safari", "webkit", "win32k", "word",
                   "excel", "outlook", "sharepoint", "multiple routers"}
        names: dict[str, str] = {}
        for rec in self.catalog.values():
            if not rec.get("kev"):
                continue
            prod = (rec.get("product") or "").strip()
            vendor = (rec.get("vendor") or "").strip()
            big = {"microsoft", "apache", "google", "apple", "oracle", "adobe", "cisco", "ibm", "mozilla", "samsung",
                   "android", "linux", "vmware", "intel", "amazon", "meta", "facebook"}
            if prod.lower() == vendor.lower() and vendor.lower() in big:
                continue  # "Microsoft" as a product says nothing about which product was involved
            if len(prod) >= 6 and prod.lower() not in generic and not prod.lower().startswith("multiple"):
                names.setdefault(prod.lower(), f"{vendor}|{prod}")
        if not names:
            return None, {}
        rx = re.compile(r"(?<![\w-])(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
                        + r")(?![\w-])", re.I)
        return rx, names

    def build(self, incidents: list[dict], attack_intel: dict, today: date) -> dict[str, Any]:
        prx, pnames = self.product_index()
        by_cve: dict[str, list[dict]] = defaultdict(list)
        by_prod: dict[str, list[tuple[dict, str]]] = defaultdict(list)
        for inc in incidents:
            for c in inc.get("cves", []):
                by_cve[c].append(inc)
            linked = set()
            for c in inc.get("cves", []):
                rec = self.catalog.get(c)
                if rec and rec.get("vendor") and rec.get("product"):
                    linked.add(f"{rec['vendor']}|{rec['product']}")
            for p in linked:
                by_prod[p].append((inc, "cve"))
            if prx and not linked:
                text = f"{inc['title']} {inc.get('summary', '')}"
                for m in {m.group(1).lower() for m in prx.finditer(text)}:
                    vendor = pnames[m].split("|", 1)[0]
                    # a product name alone is too ambiguous ("Client", "Director"): the vendor must be named too
                    if len(vendor) >= 3 and re.search(r"(?<![\w-])" + re.escape(vendor) + r"(?![\w-])", text, re.I):
                        by_prod[pnames[m]].append((inc, "mention"))

        def summarise(items: list[dict]) -> dict:
            types, sectors, countries, actors, ds, statuses = (Counter() for _ in range(6))
            records = 0
            dates = sorted(i["date"] for i in items)
            for i in items:
                types[i.get("type")] += 1
                sectors[i.get("sector")] += 1
                actors[i.get("actor")] += 1
                statuses[i.get("status")] += 1
                for c in i.get("countries", []):
                    countries[c] += 1
                for d in i.get("datasets", []):
                    ds[d] += 1
                records += i.get("records") or 0
            shown = [i for i in items if self.listable(i)]
            samples = sorted(shown, key=lambda i: (i.get("status") == "confirmed", len(i.get("sources", [])),
                                                   i["date"]), reverse=True)[:8]
            return {"incidents": len(items), "firstSeen": dates[0] if dates else None,
                    "lastSeen": dates[-1] if dates else None, "byType": _top(types), "bySector": _top(sectors),
                    "byCountry": _top(countries), "actors": _top(actors, 10), "byStatus": _top(statuses),
                    "datasets": _top(ds), "recordsExposed": records or None,
                    "unlisted": (len(items) - len(shown)) or None,
                    "samples": [{k: s.get(k) for k in ("id", "date", "title", "victim", "type", "sector", "status",
                                                       "actor", "effect") if s.get(k)}
                                | {"url": (s.get("sources") or [{}])[0].get("url")} for s in samples]}

        def impact_line(s: dict) -> str:
            if not s["incidents"]:
                return "No incident linked in the collected datasets."
            parts = [f"{s['incidents']} incident{'s' if s['incidents'] != 1 else ''} "
                     f"({s['firstSeen']} to {s['lastSeen']})"]
            if s["byType"]:
                parts.append("mostly " + ", ".join(f"{t.lower()} ({n})" for t, n in s["byType"][:3]))
            if s["bySector"]:
                parts.append("sectors: " + ", ".join(f"{t} ({n})" for t, n in s["bySector"][:3]))
            if s["recordsExposed"]:
                parts.append(f"{s['recordsExposed']:,} records reported exposed")
            if s.get("unlisted"):
                parts.append(f"{s['unlisted']} from restricted research data (counted, not listed)")
            return "; ".join(parts) + "."

        cve_out: dict[str, dict] = {}
        cves = set(by_cve) | {c for c, r in self.catalog.items() if r.get("kev")} | set(attack_intel)
        for c in sorted(cves):
            rec = self.catalog.get(c) or {}
            s = summarise(by_cve.get(c, []))
            ai = attack_intel.get(c) or {}
            kev = rec.get("kev") or {}
            if not s["incidents"] and not kev and not ai:
                continue
            entry = {"cve": c, "vendor": rec.get("vendor"), "product": rec.get("product"),
                     "cwes": rec.get("cwes") or [], "kev": {"dateAdded": kev.get("dateAdded"),
                                                            "ransomware": kev.get("ransomware")} if kev else None,
                     "attack": {"groups": [g.get("name") for g in ai.get("groups", [])][:8],
                                "campaigns": [g.get("name") for g in ai.get("campaigns", [])][:8]} if ai else None,
                     **s}
            entry["impact"] = impact_line(s)
            if kev.get("ransomware") == "known":
                entry["impact"] += " CISA lists known use of this CVE in ransomware campaigns."
            cve_out[c] = {k: v for k, v in entry.items() if v not in (None, [], {})}

        # Weakness types: every catalog CVE with the CWE, how many were exploited (KEV), and the incidents behind them
        cwe_cves: dict[str, list[str]] = defaultdict(list)
        for c, rec in self.catalog.items():
            for w in rec.get("cwes") or []:
                if re.match(r"^CWE-\d+$", w):
                    cwe_cves[w].append(c)
        recent_cut = (today - timedelta(days=90)).isoformat()
        cwe_out = {}
        for w, cl in cwe_cves.items():
            exploited = [c for c in cl if (self.catalog[c].get("kev"))]
            inc = [i for c in cl for i in by_cve.get(c, [])]
            if not exploited and not inc:
                continue
            uniq = list({i["id"]: i for i in inc}.values())
            s = summarise(uniq)
            ransom = sum(1 for c in exploited if (self.catalog[c].get("kev") or {}).get("ransomware") == "known")
            current = sorted((c for c in cl if (self.catalog[c].get("published") or "") >= recent_cut),
                             key=lambda c: ((self.catalog[c].get("kev") is not None),
                                            self.catalog[c].get("epss") or 0, self.catalog[c].get("cvss") or 0),
                             reverse=True)
            vendors = Counter(self.catalog[c].get("vendor") for c in exploited)
            cwe_out[w] = {"cwe": w, "name": self.cwe_names.get(w), "catalogCves": len(cl),
                          "exploitedCves": len(exploited),
                          "ransomwareCves": ransom, "topExploitedVendors": _top(vendors, 6),
                          "topCves": [[c, len(by_cve.get(c, []))] for c in
                                      sorted(exploited, key=lambda c: len(by_cve.get(c, [])), reverse=True)[:10]],
                          "currentCves": [[c, self.catalog[c].get("cvss"), self.catalog[c].get("epss"),
                                           bool(self.catalog[c].get("kev"))] for c in current[:15]],
                          "recentCount": len(current), **s}
            cwe_out[w]["impact"] = (f"{len(exploited)} of {len(cl)} catalog CVEs of this type are known exploited"
                                    f" ({ransom} with known ransomware use). " + impact_line(s))
        prod_out = {}
        for p, items in by_prod.items():
            uniq = list({i["id"]: i for i, _ in items}.values())
            s = summarise(uniq)
            vendor, product = p.split("|", 1)
            prod_out[p] = {"vendor": vendor, "product": product,
                           "linkedBy": _top(Counter(how for _, how in items)), **s}
            prod_out[p]["impact"] = impact_line(s)
        return {"cves": cve_out, "cwes": cwe_out, "products": prod_out}


def catalog_from_repo(cves_dir: Path, epss_path: Path | None = None) -> dict[str, dict]:
    """Load the ThreatWatch CVE catalog (threatwatch/data/cves/<year>/<cve>.json) into a compact dict."""
    epss = {}
    if epss_path and epss_path.exists():
        raw = json.loads(epss_path.read_text())
        rows = raw.get("scores") or raw.get("data") or raw
        if isinstance(rows, dict):
            for c, v in rows.items():
                if isinstance(v, dict):
                    epss[c] = v.get("score") or v.get("epss")
                elif isinstance(v, (list, tuple)) and v:
                    epss[c] = v[0]
                elif isinstance(v, (int, float)):
                    epss[c] = v
    out = {}
    for f in cves_dir.glob("*/CVE-*.json"):
        try:
            r = json.loads(f.read_text())
        except ValueError:
            continue
        cvss = (r.get("cvss") or {}).get("score")
        out[r["cve"]] = {"vendor": r.get("vendor"), "product": r.get("product"), "cwes": r.get("cwes") or [],
                         "kev": r.get("kev"), "cvss": cvss, "published": (r.get("published") or "")[:10],
                         "epss": epss.get(r["cve"])}
    return out


# ------------------------------------------------------------------ outlet directory feeds
FEED_PATHS = ("/feed", "/rss", "/rss.xml", "/feed.xml", "/atom.xml", "/index.xml", "/feeds/posts/default",
              "/rss/news", "/feed/rss", "/en/rss", "/rss/all")
_ALT_RX = re.compile(r"<link\b[^>]*>", re.I)
_SOCIAL = re.compile(r"facebook\.|twitter\.|x\.com|instagram\.|youtube\.|youtu\.be|linkedin\.|tiktok\.|"
                     r"wikipedia\.|google\.|apple\.com|t\.me|whatsapp|pinterest\.|worldnm\.com|"
                     r"mundifact\.com|cloudflare|gravatar|wp\.com|wordpress\.org|schema\.org|w3\.org", re.I)
# Directory feeds are general news: an item must name a cyber event outright, in any of the main languages.
CYBER_STRICT = re.compile(
    r"cyber[- ]?attack|cyberattaque|ciberataque|ciber-ataque|cyberangriff|attacco informatico|attacco hacker|"
    r"ataque (?:hacker|cibern[eé]tico|inform[aá]tico)|siber sald[ıi]r[ıi]|serangan siber|kibertámad|"
    r"кибератак|хакерск\w* атак|кібератак|網絡攻擊|网络攻击|黑客攻击|サイバー攻撃|사이버 ?공격|هجوم سيبراني|"
    r"اختراق|ransomware|rançongiciel|ransomvirus|data breach|datalek|fuite de données|filtración de datos|"
    r"vazamento de dados|datenleck|violazione dei dati|\bddos\b|\bhacked\b|\bhackers? (?:attack|stole|breach)|"
    r"\bmalware\b|\bphishing campaign|zero[- ]day|CVE-\d{4}-\d+|data leak|leaked (?:data|database)|"
    r"wiper|spyware|espionage campaign", re.I)


def feed_links(page_html: str, base: str) -> list[str]:
    """<link rel=alternate type=rss/atom href=...> on a home page, made absolute and https-only."""
    from urllib.parse import urljoin
    out = []
    for tag in _ALT_RX.findall(page_html or ""):
        if re.search(r"rel=[\"']?alternate", tag, re.I) and re.search(r"type=[\"']?application/(?:rss|atom)\+xml",
                                                                       tag, re.I):
            m = re.search(r"href=[\"']([^\"']+)", tag, re.I)
            if m:
                u = urljoin(base, html.unescape(m.group(1)).strip())
                u = "https://" + u[len("http://"):] if u.startswith("http://") else u
                if safe_url(u) and "comments" not in u.lower():
                    out.append(u)
    return list(dict.fromkeys(out))[:3]


def listing_website(page_html: str) -> str | None:
    """Best guess of an outlet's own website on a directory listing page: the first external link that is not a
    social network, search engine or the directory itself. Returns an https origin or None."""
    from urllib.parse import urlparse
    for m in re.finditer(r"<a\b[^>]*href=[\"'](https?://[^\"'#?]+)[^\"']*[\"'][^>]*>(.*?)</a>", page_html or "",
                         re.I | re.S):
        u = m.group(1)
        if _SOCIAL.search(u):
            continue
        host = urlparse(u).netloc.lower()
        if not host or "." not in host:
            continue
        return f"https://{host}"
    return None


def looks_like_feed(text: str) -> bool:
    head = (text or "")[:2000].lower()
    return "<rss" in head or "<feed" in head or "<rdf:rdf" in head


# ------------------------------------------------------------------ monthly view (Monthly Summary page)
# Business impact categories (AEGIS consolidation of common cyberattack business impacts). Each incident gets
# every category its attack type, industry and report text point to; the page labels them "likely impact".
IMPACTS = {
    "Operational disruption": "Systems go offline, staff switch to manual work, backlogs grow or production stops; "
                              "planned work is delayed while people respond.",
    "Revenue loss and financial theft": "Orders and payments fail or are delayed, sales are cancelled, or attackers "
                                        "divert payments, steal funds or make fraudulent purchases.",
    "Extortion": "Attackers demand payment to restore access, to stop disruption or not to publish stolen data.",
    "Data loss or corruption": "Business records are deleted, encrypted or altered; staff rebuild records and "
                               "reconcile transactions.",
    "Data theft and exposure": "Customer, employee, patient or partner information is exposed, or source code, trade "
                               "secrets, designs and plans are stolen.",
    "Supply-chain disruption": "A compromised supplier or service provider interrupts deliveries, payments, logistics "
                               "or shared systems, upstream or downstream.",
    "Safety and physical damage": "Disruption to healthcare, industrial control, transport or utilities can endanger "
                                  "people, damage equipment or interrupt essential services.",
}
IMPACT_NOTE = ("Recovery, legal and reputational costs (investigation and restoration, notification duties, "
               "regulators and litigation, lost customer trust, higher insurance and security spending) follow almost "
               "every incident, so they are not counted separately.")
_TYPE_IMPACTS = {
    "Ransomware": ("Operational disruption", "Extortion"),
    "Outage": ("Operational disruption", "Revenue loss and financial theft"),
    "DDoS": ("Operational disruption", "Revenue loss and financial theft"),
    "Data breach": ("Data theft and exposure",),
    "Fraud / theft": ("Revenue loss and financial theft",),
    "Intrusion / espionage": ("Data theft and exposure",),
    "Supply chain": ("Supply-chain disruption", "Operational disruption"),
    "Error / physical loss": ("Data theft and exposure",),
}
_SAFETY_SECTORS = {"Healthcare", "Energy & utilities", "Transportation"}
_IMPACT_RX = [
    (re.compile(r"\bextort|\bransom", re.I), "Extortion"),
    (re.compile(r"\bwiper\b|\bwiped\b|\bdeleted\b|\bdestroy|\bencrypted\b", re.I), "Data loss or corruption"),
    (re.compile(r"stole (?:funds|\$)|\bheist\b|fraudulent (?:payment|purchase|transfer)|\bdrained\b|"
                r"diverted payment", re.I), "Revenue loss and financial theft"),
    (re.compile(r"trade secret|source code|intellectual property|stolen data|data (?:leak|theft|exposed)", re.I),
     "Data theft and exposure"),
    (re.compile(r"supplier|third[- ]party|vendor breach|supply chain|service provider", re.I), "Supply-chain disruption"),
    (re.compile(r"offline|outage|shut ?down|disrupt|manual operations|paper[- ]only|halted", re.I),
     "Operational disruption"),
]


def impacts_of(r: dict) -> list[str]:
    """Likely business impact categories for one incident, in IMPACTS order."""
    t = r.get("type") or ""
    if t == "Ransomware" and r.get("status") == "claimed":
        # A leak-site post proves only the attacker's claim of stolen data; disruption or encryption must be
        # stated in the report text before it is counted.
        got = {"Extortion", "Data theft and exposure"}
    else:
        got = set(_TYPE_IMPACTS.get(t, ()))
    text = f"{r.get('title', '')}. {r.get('summary', '')}"
    for rx, cat in _IMPACT_RX:
        if rx.search(text):
            got.add(cat)
    if r.get("sector") in _SAFETY_SECTORS and "Operational disruption" in got:
        got.add("Safety and physical damage")
    return [c for c in IMPACTS if c in got]


MONTH_LIST_CAP = 2500


_STOP = {"the", "a", "an", "of", "in", "on", "to", "for", "and", "after", "by", "with", "as", "at", "from", "says",
         "said", "amid", "over", "its", "is", "are", "hit", "hits"}


def _story_key(title: str) -> str:
    """Headline reduced to its first significant words, so one story syndicated by several outlets matches."""
    words = [w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in _STOP]
    return " ".join(words[:7])


_GENERIC = {"data", "breach", "breaches", "cyber", "cyberattack", "cyberattacks", "attack", "attacks", "hackers", "hacker",
            "hacked", "hack", "ransomware", "security", "government", "police", "minister", "ministry", "national",
            "federal", "state", "council", "city", "county", "university", "hospital", "bank", "group", "company",
            "customers", "passengers", "patients", "users", "million", "thousands", "report", "reports", "new",
            "warning", "warns", "alert", "update", "breaking", "exclusive", "news", "today", "week", "how", "why",
            "what", "who", "this", "that", "these", "after", "amid", "over", "says", "said", "confirms", "confirmed",
            "january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
            "november", "december", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
            "europe", "european", "america", "american", "africa", "asia", "global", "world", "international",
            "microsoft", "google", "apple", "amazon", "meta", "windows", "android", "ios", "chrome", "linux", "cisco",
            "fortinet", "ivanti", "oracle", "ai", "chatgpt", "openai", "dark", "web", "leak", "leaked", "scam",
            "scams", "fraud", "phishing", "malware", "trojan", "spyware", "botnet", "outage", "ddos", "zero", "day"}


def _names(title: str) -> set[str]:
    """Distinctive capitalised names in a headline (organisations, places, groups), lower-cased."""
    out = set()
    for w in re.findall(r"\b[A-Z][\w&'’.-]{3,}", title):
        k = unicodedata.normalize("NFKD", w.strip(".'’")).encode("ascii", "ignore").decode().lower()
        if k not in _GENERIC and k not in _STOP and not k.isdigit() and k.upper() not in geo.NAMES and \
                k.title() not in geo.NAMES.values():
            out.add(k)
    return out


# Headlines that discuss cyber security rather than report a specific incident: newsletters, roundups,
# statistics, advice, analysis and opinion. Kept as leads in the store, not counted as incidents.
_COMMENTARY = re.compile(
    r"\b(?:bulletin|newsletter|roundup|round-up|recap|week in review|weekly|podcast|webinar|webcast|episode|"
    r"lessons?|how to|tips?\b|guide|explained|explainer|what we know|what to know|q&a|interview|opinion|op-ed|"
    r"analysis|deep dive|report finds|survey|study|research shows|statistics|stats|trends?|forecast|"
    r"predictions?|outlook for|market|funding|raises \$|acquires|acquisition|launches|partnership|award|"
    r"best practices|checklist|why\b|should\b|could\b|would\b|up \d+%|down \d+%|\d+% of)", re.I)


def is_commentary(r: dict) -> bool:
    """A news or outlet item whose headline is commentary rather than an incident report."""
    return set(r.get("datasets") or []) <= {"news", "directory"} and bool(_COMMENTARY.search(r.get("title") or ""))


def _cluster_news(rows: list[dict], days: int = 4, max_df: int = 15) -> list[dict]:
    """News and outlet reports without a named victim that name the same organisation within `days` of each
    other describe one event: keep the earliest report and count the rest as further coverage. A name that
    appears in more than `max_df` reports of the month is too common to identify one event."""
    news = [r for r in rows if not r.get("victim") and set(r.get("datasets") or []) <= {"news", "directory"}]
    other = [r for r in rows if r not in news]
    df = Counter(n for r in news for n in _names(r.get("title") or ""))

    def day(r):
        d = r.get("date") or ""
        return date.fromisoformat(d) if len(d) >= 10 else None
    # Star clustering: a report joins a group only if it shares a distinctive name with the group's FIRST
    # report and falls within `days` of it, so unrelated stories never chain together.
    groups: dict[int, list[dict]] = {}
    seeds: list[tuple[int, set[str], date | None]] = []
    for r in sorted(news, key=lambda r: (r.get("date") or "", r["id"])):
        names = {n for n in _names(r.get("title") or "") if df[n] <= max_df}
        d = day(r)
        home = None
        for gid, sn, sd in seeds:
            if names & sn and d and sd and abs((d - sd).days) <= days:
                home = gid
                break
        if home is None:
            home = len(seeds)
            seeds.append((home, names, d))
            groups[home] = []
        groups[home].append(r)
    kept = []
    for g in groups.values():
        g.sort(key=lambda r: (r.get("date") or "", r["id"]))
        first = dict(g[0])
        if len(g) > 1:
            first["_reports"] = len(g)
        kept.append(first)
    return other + kept


# ------------------------------------------------------------------ actual incidents vs claims vs non-incidents
# The Monthly Summary counts actual cyber incidents: an attack on, or compromise of, an identifiable organisation,
# reported by the victim, an authority, a research dataset or the press. Ransomware leak-site posts are attacker
# claims: counted on their own, never in the incident total, and folded into the incident when a report names the
# same victim. News items that discuss cyber security without reporting an incident are excluded and counted.
_CURATED_ONLY = {"news", "directory", "ransomware_live"}  # datasets whose items need the incident test
_NON_INCIDENT = [
    ("roundup", re.compile(
        r"threat intelligence report|\bpost archive\b|\bdigest\b|this week in|week in (?:review|security)|"
        r"\b(?:daily|weekly|monthly) (?:brief|briefing|report|update)\b|\bnewsletter\b|\bbulletin\b|round-?up|recap", re.I)),
    ("trend or statistics", re.compile(
        r"\b(?:surge|surges|surged|spike|rise|rises|soar|soars|drop|drops|decline|declines)\b.*\b(?:attacks?|ransomware|incidents?)\b|"
        r"\b(?:attacks?|ransomware|incidents?)\b.*\b(?:surge|surges|spike|rise|rises|soar|soars|up|down)\b \d|"
        r"\b\d+(?:\.\d+)?\s?%|\bstate of (?:ransomware|cyber|security)|\bq[1-4] 20\d\d\b|\brecord (?:quarter|year|month)\b|"
        r"\baverage\b|\bkosten\b|\bcost(?:s)? (?:companies|businesses|firms)", re.I)),
    ("research or analysis", re.compile(
        r"\bwho runs\b|\binside (?:the|a)\b|\btracking\b|\bteaches\b|\blessons?\b|\bframework\b|\bplatforms?\b|"
        r"\btoolkit\b|\btechniques?\b|\btactics\b|\bresearchers? (?:find|found|uncover|discover|spot)|"
        r"\bnew (?:malware|ransomware strain|backdoor|rat|botnet|loader|variant|attack path|technique|family)\b|"
        r"\bhow (?:attackers|hackers|criminals)\b|\bexposed server reveals\b|\bset to\b|\bforecast|\bpredict", re.I)),
    ("warning or advice", re.compile(
        r"\bscams?\b|\bred flags\b|\btoo[- ]good\b|\bbeware\b|\bhow to\b|\btips?\b|\bguidance\b|\burges?\b|"
        r"\bwarns? of (?:new|ai|rising|growing|potential|possible)\b|\bwithin (?:two|\d+) years\b|"
        r"\bfacing\b.*\battacks\b|\bcould\b|\bshould\b|\bsecurity risks? to\b", re.I)),
    ("law enforcement or policy", re.compile(
        r"\bindict|\bcharged\b|\bsentenc|\barrest|\bextradit|\bpleads? guilty|\bconvicted\b|\bdismantle|\btakedown\b|"
        r"\bseiz(?:e|ed|es)\b|\bsanction|\bblames?\b|\barrest warrants?\b|\bnominee\b|\bpick\b|\bappoint|"
        r"\bcyber director\b|\blegislation\b|\bbill\b|\bregulat|\blawsuit\b|\bsettle(?:s|d|ment)\b", re.I)),
    ("commentary", re.compile(
        r"\bunderscores\b|\bhighlights\b|\bshows? how\b|\bwhat we missed\b|\bstop blaming\b|\bgetting cheaper\b|"
        r"\bidentifies growing\b|\bsoars?\b|\brecord (?:monthly |weekly )?high\b|\bevolution of\b|\bwatched\b|"
        r"\bbetween two nerds\b|\buses? (?:a )?(?:new|custom)\b.*\btool|\blatest victim in (?:a )?global\b|"
        r"^[^:]{3,60}:\s*[\"“‘']|\bban\b.*\bpay|\bstop paying\b|\bpayments? ban\b|\bprotecting your\b", re.I)),
    ("not a cyberattack", re.compile(
        r"\bnot (?:a |caused by (?:a )?)?cyber ?attack\b|\bno evidence of (?:a )?cyber|\bnot (?:a )?hack\b", re.I)),
    ("follow-up or politics", re.compile(
        r"\baccuses?\b|\bscrutiny\b|\bcover-?up\b|\btestimony\b|\bwatchdog finds\b|\bdismisses\b|"
        r"\burged to\b|\bcalls for\b|\bkey questions\b|\blikely carried out\b|\bfilm\b|\bpoll finds\b", re.I)),
    ("patch or vulnerability release", re.compile(
        r"\bpatch(?:es)? tuesday\b|\bfix(?:es|ed)? (?:nearly |over |more than )?[\d,]+\b|\bpatches\b|"
        r"\bsecurity updates?\b|\b\d+ zero-day findings\b|\bdebuts\b|\blaunch(?:es)?\b|\bunveils?\b", re.I)),
]
# Vulnerability write-ups: a flaw disclosed, with no attack reported (ThreatWatch tracks these as CVEs).
_VULN = re.compile(r"\bflaws?\b|\bvulnerabilit|\bzero-?days?\b|\bbugs?\b|\bCVE-\d", re.I)
_EXPLOITED = re.compile(r"exploit(?:ed|ing|s)? (?:in|by|to)|exploited|in the wild|under attack|in attacks|"
                        r"actively|attacks on|confirm attacks|breach|hack(?:ed|ers? (?:breach|stole|hit))", re.I)
# Headline words that say a cyber attack or compromise happened (English feeds must say so in the headline).
_TITLE_CUE = re.compile(
    r"cyber|hack|breach|leak|ransom|attack|intrus|incident|compromis|unauthori[sz]ed|ddos|malware|spyware|"
    r"phish|stolen|steal|stole|heist|exploit|extort|data (?:theft|exposed|exposure)|expos(?:es|ed|ing) .*data|"
    r"zero-?day|wiper|botnet|espionage|apt\b|threat actor|outage after|offline after", re.I)
# Cue words that an item reports a cyber incident, in the languages the feeds carry. An item from a news feed
# with none of them in its headline or summary is not an incident report (scraping errors, company news).
_INCIDENT_CUE = re.compile(
    r"cyber|ciber|kyber|κυβερν|hack|breach|leak|ransom|attack|attaque|angriff|aanval|ataque|attacco|\batak|атак|"
    r"кибер|violazion|datalek|datenleck|vazamento|fuga de datos|intrus|incident|incidente|vorfall|compromis|"
    r"unauthori[sz]ed|outage|offline|disrupt|störung|ddos|malware|phish|fraud|theft|heist|stolen|steal|exploit|"
    r"zero-day|サイバー|攻撃|不正アクセス|漏洩|流出|ランサム|网络攻击|網路攻擊|网络安全事件|資安|外泄|外洩|해킹|유출|"
    r"사이버|tấn công|siber|útok|kybern", re.I)
_AFFECTED_CUE = re.compile(
    r"\bhit\b|\bhits\b|breach|attack on|attacked|targeted in|disrupt|offline|shut|stolen|leak|compromis|expos|"
    r"confirms|discloses|reveals|investigat|notif|takes? .* offline|outage|ransomware attack|cyberattack|"
    r"cyber[- ]attack|cyber incident|hacked|heist|exploited", re.I)


def incident_test(r: dict) -> str | None:
    """None if the record reports an actual cyber incident (or is a leak-site claim); otherwise why it is not
    counted as one. Research datasets (VCDB, EuRepoC, CSIS, CEDB) are curated incidents and always pass."""
    if r.get("type") == "Policy / advisory":
        return "warning or advice"
    if r.get("status") == "claimed" or not set(r.get("datasets") or []) <= _CURATED_ONLY:
        return None
    title = r.get("title") or ""
    text = f"{title}. {r.get('summary') or ''}"
    victim_named = bool(r.get("victim"))
    for reason, rx in _NON_INCIDENT:
        if rx.search(title) and not (victim_named and reason in ("trend or statistics", "research or analysis")):
            # A headline that reports a specific organisation affected stays an incident even when it uses a
            # trend word ("... after 23% of systems went offline").
            if reason in ("trend or statistics", "research or analysis") and _AFFECTED_CUE.search(title) and \
                    not re.search(r"ransomware attacks|attacks (?:surge|rise)|state of", title, re.I):
                continue
            return reason
    if r.get("type") == "Outage" and not re.search(r"cyber|hack|attack|ddos|ransom|malware|intrus|incident", title, re.I):
        return "not a cyberattack"
    if _VULN.search(title) and not _EXPLOITED.search(title) and not re.search(
            r"\bhit\b|\bhits\b|breached\b|attack on|attacked|targeted in|stolen|compromised|hacked|heist|"
            r"confirms|discloses|investigat", title, re.I):
        return "vulnerability disclosure"
    if not _INCIDENT_CUE.search(text):
        return "not an incident report"
    # A headline in a Latin script must itself say an attack happened; the summary of a general news feed
    # mentions "breach" or "cyber" in passing far too often. Other scripts rely on the multilingual cue above.
    latin = sum(ch.isascii() for ch in title) >= 0.8 * max(1, len(title))
    if latin and not _TITLE_CUE.search(title) and not re.search(
            r"ciber|kyber|κυβερν|attaque|angriff|aanval|ataque|attacco|atak|violazion|datalek|datenleck|vazamento|"
            r"fuga de datos|vorfall|incidente|tấn công|siber|útok", title, re.I):
        return "not an incident report"
    return None


_CORP = re.compile(r"\b(?:inc|llc|ltd|limited|corp|corporation|company|co|gmbh|ag|s\.?a\.?|s\.?p\.?a\.?|plc|group|"
                   r"holdings?|the|bv|nv|srl|sas|kk|pty|pvt)\b")


def victim_key(v: str) -> str:
    """Organisation name or domain reduced to a comparable key: 'aafaq.ae' and 'Aafaq Islamic Finance' -> 'aafaq'
    only for domains; names keep all their words ('Acme Corp.' -> 'acme')."""
    v = unicodedata.normalize("NFKD", (v or "").lower()).encode("ascii", "ignore").decode()
    v = re.sub(r"https?://|www\.", "", v).strip()
    if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+/?", v):
        v = v.split(".")[0]
    v = _CORP.sub(" ", v)
    return re.sub(r"[^a-z0-9]", "", v)


def _title_keys(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", unicodedata.normalize("NFKD", (title or "").lower()).encode("ascii", "ignore").decode())
    return {"".join(words[i:i + n]) for n in (1, 2, 3) for i in range(len(words) - n + 1)}


def _days(a: str, b: str) -> int | None:
    try:
        return abs((date.fromisoformat(a[:10]) - date.fromisoformat(b[:10])).days)
    except ValueError:
        return None


_NUMWORD = {"half a million": 500000, "quarter of a million": 250000}
_SIG_STOP = _STOP | _GENERIC | {"data", "customers", "people", "systems", "after", "over", "more", "than", "about",
                                "least", "says", "said", "report", "reported", "reportedly", "attack", "attacks",
                                "cyberattack", "cyberattacks", "breach", "breached", "hacked", "hackers", "stolen",
                                "exposed", "exposes", "expose", "affected", "impacts", "impact", "personal",
                                "information", "details", "latest", "major", "massive", "suspected", "possible",
                                "potentially", "million", "millions", "thousands", "hundreds", "online"}


def _features(title: str) -> tuple[set[str], set[str], set[str]]:
    """(distinctive names, big numbers, significant words) of a headline, for matching reports of one event."""
    t = title or ""
    nums = set()
    low = t.lower()
    for w, n in _NUMWORD.items():
        if w in low:
            nums.add(str(n))
    for m in re.finditer(r"(\d[\d,.]*)\s*(million|m\b|k\b|thousand)?", low):
        try:
            v = float(m.group(1).replace(",", ""))
        except ValueError:
            continue
        v *= {"million": 1e6, "m": 1e6, "k": 1e3, "thousand": 1e3}.get(m.group(2) or "", 1)
        if v >= 1000 and not (1990 <= v <= 2100):
            nums.add(str(int(round(v, -3))))
    words = {w.rstrip("s") for w in re.findall(r"[a-z]{4,}", unicodedata.normalize("NFKD", low).encode("ascii", "ignore").decode())
             if w not in _SIG_STOP}
    acr = {a.lower() for a in re.findall(r"\b[A-Z]{2,3}\b", t) if a not in {"AI", "US", "UK", "EU", "IT", "CEO", "FBI",
                                                                           "CVE", "APT", "RCE", "DNS", "VPN", "API"}}
    return _names(t) | acr, nums, words


def _cluster_coverage(rows: list[dict], days: int = 4) -> tuple[list[dict], int]:
    """Second pass over reports without a named victim: one event told with different headlines ('Airlines say
    data of half a million customers compromised', '575,000 passengers' data stolen as European airlines suffer
    cyberattacks') shares a distinctive name, a large figure, or most of its significant words."""
    free = [r for r in rows if not r.get("victim") and set(r.get("datasets") or []) <= _CURATED_ONLY]
    fixed = [r for r in rows if r not in free]
    feats = {r["id"]: _features(r.get("title") or "") for r in free}
    # A name is too common to identify one event only if it turns up on many different days (Microsoft, Google);
    # a burst of coverage on one or two days is exactly one big event.
    name_days: dict[str, set] = defaultdict(set)
    for r in free:
        for n in feats[r["id"]][0]:
            name_days[n].add((r.get("date") or "")[:10])
    wdf = Counter(w for f in feats.values() for w in f[2])
    groups: list[dict] = []
    merged = 0
    for r in sorted(free, key=lambda r: (r.get("date") or "", r["id"])):
        names, nums, words = feats[r["id"]]
        names = {n for n in names if len(name_days[n]) <= 6}
        home = None
        for g in groups:
            dd = _days(g["date"], r.get("date") or "")
            if dd is None or dd > days or g["type"] != r.get("type") and not (names & g["names"]):
                continue
            shared = words & g["words"]
            share_w = len(shared)
            weight = sum(2 if wdf[w] <= 4 else 1 for w in shared)  # rare words identify a story
            big = any(int(n) >= 10000 for n in nums & g["nums"])
            if names & g["names"] or big or (nums & g["nums"] and share_w >= 1) or \
                    (share_w >= 2 and weight >= 3 and share_w >= 0.4 * min(len(words), len(g["words"]))):
                home = g
                break
        if home is None:
            groups.append({"rec": dict(r), "date": r.get("date") or "", "type": r.get("type"),
                           "names": set(names), "nums": set(nums), "words": set(words)})
            continue
        home["names"] |= names
        home["nums"] |= nums
        home["words"] |= words
        home["rec"]["_reports"] = home["rec"].get("_reports", 1) + r.get("_reports", 1)
        merged += 1
    # groups started before the group they belong to had gathered the shared name or figure: merge them now
    changed = True
    while changed:
        changed = False
        for i, a in enumerate(groups):
            for b in groups[i + 1:]:
                dd = _days(a["date"], b["date"])
                if dd is None or dd > days:
                    continue
                if (a["names"] & b["names"]) or any(int(n) >= 10000 for n in a["nums"] & b["nums"]):
                    a["rec"]["_reports"] = a["rec"].get("_reports", 1) + b["rec"].get("_reports", 1)
                    a["names"] |= b["names"]
                    a["nums"] |= b["nums"]
                    a["words"] |= b["words"]
                    groups.remove(b)
                    merged += 1
                    changed = True
                    break
            if changed:
                break
    # a report that names an incident's victim in its headline is more coverage of that incident
    out_fixed = [dict(r) for r in fixed]
    by_key: dict[str, list[dict]] = defaultdict(list)
    for r in out_fixed:
        k = victim_key(r.get("victim") or "")
        if len(k) >= 5:
            by_key[k].append(r)
    rest = []
    for g in groups:
        rec = g["rec"]
        hit = None
        flat = victim_key(rec.get("title") or "")
        for k, fs in by_key.items():
            if len(k) >= 6 and k in flat:
                for f in fs:
                    dd = _days(f.get("date") or "", rec.get("date") or "")
                    if dd is not None and dd <= days:
                        hit = f
                        break
            if hit:
                break
        if hit:
            hit["_reports"] = hit.get("_reports", 1) + rec.get("_reports", 1)
            if rank_of(rec) > rank_of(hit):
                hit["status"] = rec.get("status")
            merged += 1
        else:
            rest.append(rec)
    return out_fixed + rest, merged


def rank_of(r: dict) -> int:
    return {"confirmed": 3, "attributed": 2, "reported": 1, "claimed": 0}.get(r.get("status"), 1)


def resolve_events(rows: list[dict], prior_claims: list[dict], window: int = 45, repeat_days: int = 90
                   ) -> tuple[list[dict], list[dict], dict]:
    """Split one month's records into (incidents, new leak-site claims, stats). Incidents naming the same victim
    merge whatever their attack type; a claim whose victim is named by an incident within `window` days folds
    into that incident; a claim of a victim already claimed within `repeat_days` (a repost, or another group) is
    a repeat. `prior_claims` are the claims of earlier months, oldest first."""
    stats = Counter()
    excluded: Counter = Counter()
    incidents: list[dict] = []
    claims: list[dict] = []
    for r in rows:
        why = incident_test(r)
        if why:
            excluded[why] += 1
        elif r.get("status") == "claimed":
            claims.append(r)
        else:
            incidents.append(r)
    rank = {"confirmed": 3, "attributed": 2, "reported": 1, "claimed": 0}
    by_victim: dict[str, dict] = {}
    merged_incidents: list[dict] = []
    for r in sorted(incidents, key=lambda r: (r.get("date") or "", r["id"])):
        k = victim_key(r.get("victim") or "")
        if len(k) >= 4 and k in by_victim:
            a = by_victim[k]
            if rank.get(r.get("status"), 1) > rank.get(a.get("status"), 1):
                for f in ("status", "type"):
                    a[f] = r.get(f) or a.get(f)
            a["datasets"] = sorted(set(a.get("datasets") or []) | set(r.get("datasets") or []))
            a["_reports"] = a.get("_reports", 1) + r.get("_reports", 1)
            for f in ("sector", "actor", "records", "summary"):
                if not a.get(f) and r.get(f):
                    a[f] = r[f]
            stats["incidentsMerged"] += 1
            continue
        r = dict(r)
        if len(k) >= 4:
            by_victim[k] = r
        merged_incidents.append(r)
    merged_incidents, n_cov = _cluster_coverage(merged_incidents)
    stats["incidentsMerged"] += n_cov
    # index incidents by victim key and by the names in their headline
    idx: dict[str, list[dict]] = defaultdict(list)
    for r in merged_incidents:
        keys = _title_keys(r.get("title") or "")
        vk = victim_key(r.get("victim") or "")
        if len(vk) >= 4:
            keys.add(vk)
        for k in keys:
            if len(k) >= 5:
                idx[k].append(r)
    last_claim: dict[str, str] = {}
    for c in prior_claims:
        k = victim_key(c.get("victim") or "")
        if len(k) >= 4:
            last_claim[k] = c.get("date") or ""
    new_claims = []
    for c in sorted(claims, key=lambda r: (r.get("date") or "", r["id"])):
        k = victim_key(c.get("victim") or "")
        hit = None
        if len(k) >= 5:
            for r in idx.get(k, []):
                dd = _days(r.get("date") or "", c.get("date") or "")
                if dd is not None and dd <= window:
                    hit = r
                    break
        if hit is not None:
            hit.setdefault("claimedBy", [])
            if c.get("actor") and c["actor"] not in hit["claimedBy"]:
                hit["claimedBy"].append(c["actor"])
            if not hit.get("actor") and c.get("actor"):
                hit["actor"] = c["actor"]
            if hit.get("type") in (None, "Intrusion / espionage", "Data breach", "Outage"):
                hit["type"] = "Ransomware"
            hit["datasets"] = sorted(set(hit.get("datasets") or []) | set(c.get("datasets") or []))
            stats["claimsMerged"] += 1
            if len(k) >= 4:
                last_claim[k] = c.get("date") or ""
            continue
        if len(k) >= 4 and k in last_claim:
            dd = _days(last_claim[k], c.get("date") or "")
            if dd is not None and dd <= repeat_days:
                stats["claimsRepeat"] += 1
                last_claim[k] = c.get("date") or ""
                continue
        if len(k) >= 4:
            last_claim[k] = c.get("date") or ""
        new_claims.append(c)
    stats["excluded"] = sum(excluded.values())
    return merged_incidents, new_claims, {**stats, "excludedByReason": dict(excluded.most_common())}


def _week(d: str) -> str | None:
    return f"Wk {min(5, (int(d[8:10]) + 6) // 7)}" if len(d) >= 10 else None


def monthly(records: list[dict], listable: Callable[[dict], bool], catalog: dict[str, dict], today: date,
            months: int = 12) -> tuple[dict, dict[str, dict]]:
    """Per-month view of every incident in the store for the last `months` months (current month included):
    counts by attack type, industry, country, threat actor, business impact and week, the technology vendors
    whose products were exploited (CISA KEV additions that month and CVEs named by the month's incidents), and
    the listable incidents themselves. Records from restricted datasets are counted, never listed.
    Returns (index, {"YYYY-MM": month document})."""
    first = date(today.year, today.month, 1)
    keys = []
    y, m = first.year, first.month
    for _ in range(months):
        keys.append(f"{y:04d}-{m:02d}")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    want = set(keys)
    by_month: dict[str, list[dict]] = defaultdict(list)
    seen_story: dict[str, dict] = {}
    today_s = today.isoformat()
    lookback = (date.fromisoformat(keys[-1] + "-01") - timedelta(days=90)).isoformat()
    pre_claims: list[dict] = []  # leak-site claims of the 90 days before the window, to spot reposts
    for r in records:
        d = r.get("date") or ""
        if d > today_s:  # a feed in a time zone ahead of ours: count it today, never in the future
            r = dict(r, date=today_s)
            d = today_s
        if r.get("status") == "claimed" and lookback <= d < keys[-1]:
            pre_claims.append(r)
        if len(d) < 7 or d[:7] not in want:
            continue
        if is_commentary(r):
            by_month["_excluded_" + d[:7]].append(r)
            continue
        # The same news story from several outlets, with no named victim, is one incident (the store merges
        # only records that name the same victim).
        if not r.get("victim") and set(r.get("datasets") or []) <= {"news", "directory"}:
            k = d[:7] + "|" + _story_key(r.get("title") or "")
            if k in seen_story:
                continue
            seen_story[k] = r
        by_month[d[:7]].append(r)
    kev_by_month: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for cve, c in catalog.items():
        added = str(((c.get("kev") or {}).get("dateAdded")) or "")[:7]
        if added in want and c.get("vendor"):
            kev_by_month[added].append((cve, c["vendor"]))

    for k in list(by_month):
        if not k.startswith("_"):
            by_month[k] = _cluster_news(by_month[k])
    # oldest month first, so a claim can be recognised as a repost of an earlier month's claim
    resolved: dict[str, tuple[list[dict], list[dict], dict]] = {}
    prior = sorted(pre_claims, key=lambda r: r.get("date") or "")
    for key in reversed(keys):
        inc, cl, st = resolve_events(by_month.get(key, []), prior)
        n_comm = len(by_month.get("_excluded_" + key, []))
        if n_comm:
            st["excluded"] = st.get("excluded", 0) + n_comm
            st["excludedByReason"] = dict(Counter(st.get("excludedByReason") or {}) + Counter({"commentary": n_comm}))
        resolved[key] = (inc, cl, st)
        prior = prior + sorted((r for r in by_month.get(key, []) if r.get("status") == "claimed"),
                               key=lambda r: r.get("date") or "")

    def top(counter: Counter, n: int) -> list[list]:
        return [[k, v] for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]

    # Research datasets (VCDB, CEDB, EuRepoC, CSIS) publish with a lag of weeks to months. A month newer than the
    # latest month they cover is provisional: its count rests on news reporting alone and will rise.
    research = [k for k in keys if any(not set(r.get("datasets") or []) <= _CURATED_ONLY for r in resolved[k][0])]
    covered_to = max(research) if research else None
    docs: dict[str, dict] = {}
    index_months = []
    for key in keys:
        rows, claims, rstats = resolved[key]
        provisional = covered_to is None or key > covered_to
        types, sectors, countries, actors, impact, status, weeks, dsets = (Counter() for _ in range(8))
        exposed = 0
        vend: dict[str, dict] = {}
        for r in rows:
            t = r.get("type") or "Unclassified"
            types[t] += 1
            sectors[r.get("sector") or "Unknown"] += 1
            for c in r.get("countries") or ["Unknown"]:
                countries[geo.NAMES.get(c, c)] += 1
            if r.get("actor"):
                actors[r["actor"]] += 1
            for cat in impacts_of(r) or ["Not established"]:
                impact[cat] += 1
            status[r.get("status") or "reported"] += 1
            w = _week(r.get("date") or "")
            if w:
                weeks[w] += 1
            for ds in r.get("datasets") or []:
                dsets[ds] += 1
            if isinstance(r.get("records"), int):
                exposed += r["records"]
            for cve in r.get("cves") or []:
                v = (catalog.get(cve) or {}).get("vendor")
                if v:
                    e = vend.setdefault(v, {"incidents": set(), "kev": set()})
                    e["incidents"].add(r["id"])
        for cve, v in kev_by_month.get(key, []):
            vend.setdefault(v, {"incidents": set(), "kev": set()})["kev"].add(cve)
        vendors = sorted(([v, len(e["incidents"]) + len(e["kev"]), len(e["incidents"]), len(e["kev"])]
                          for v, e in vend.items()), key=lambda x: (-x[1], x[0]))[:20]
        def ev(r: dict) -> dict:
            src = (r.get("sources") or [{}])[0]
            return {k: v for k, v in {
                "date": r.get("date"), "title": r.get("title"), "victim": r.get("victim"), "type": r.get("type"),
                "sector": r.get("sector"), "countries": [geo.NAMES.get(c, c) for c in r.get("countries") or []],
                "actor": r.get("actor"), "claimedBy": r.get("claimedBy"),
                "status": r.get("status"), "records": r.get("records"), "impact": impacts_of(r),
                "cves": r.get("cves"), "source": src.get("url"), "publisher": src.get("publisher"),
                "reports": r.get("_reports"),
            }.items() if v not in (None, [], "")}
        order = lambda r: (r.get("date") or "", r["id"])  # noqa: E731
        listed = sorted((r for r in rows if listable(r)), key=order, reverse=True)
        events = [ev(r) for r in listed[:MONTH_LIST_CAP]]
        c_listed = sorted((r for r in claims if listable(r)), key=order, reverse=True)
        claim_events = [ev(r) for r in c_listed[:MONTH_LIST_CAP]]
        c_actor, c_sector, c_country = Counter(), Counter(), Counter()
        for r in claims:
            if r.get("actor"):
                c_actor[r["actor"]] += 1
            c_sector[r.get("sector") or "Unknown"] += 1
            for c in r.get("countries") or ["Unknown"]:
                c_country[geo.NAMES.get(c, c)] += 1
        complete = key != keys[0]
        doc = {
            "schemaVersion": SCHEMA_VERSION, "month": key, "complete": complete, "provisional": provisional,
            "researchCoveredTo": covered_to,
            "total": len(rows), "listed": len(events), "listedAvailable": len(listed),
            "countedNotListed": len(rows) - len(listed),
            "claims": len(claims), "claimsListed": len(claim_events),
            "claimsMerged": rstats.get("claimsMerged", 0), "claimsRepeat": rstats.get("claimsRepeat", 0),
            "incidentsMerged": rstats.get("incidentsMerged", 0),
            "excluded": rstats.get("excluded", 0), "excludedByReason": top(Counter(rstats.get("excludedByReason") or {}), 10),
            "byType": top(types, 20), "bySector": top(sectors, 20), "byCountry": top(countries, 30),
            "byActor": top(actors, 20), "byImpact": top(impact, 12), "impactNote": IMPACT_NOTE, "byStatus": top(status, 6),
            "byWeek": [[w, weeks.get(w, 0)] for w in ("Wk 1", "Wk 2", "Wk 3", "Wk 4", "Wk 5")],
            "byDataset": top(dsets, 20), "recordsExposed": exposed or None,
            "vendors": vendors, "kevAdded": len(kev_by_month.get(key, [])),
            "claimsByActor": top(c_actor, 20), "claimsBySector": top(c_sector, 20), "claimsByCountry": top(c_country, 30),
            "events": events, "claimEvents": claim_events,
        }
        docs[key] = doc
        index_months.append({"month": key, "complete": complete, "provisional": provisional, "total": len(rows),
                             "listed": len(events),
                             "claims": len(claims), "excluded": doc["excluded"], "byType": dict(types)})
    index = {"schemaVersion": SCHEMA_VERSION, "months": index_months, "impacts": IMPACTS, "impactNote": IMPACT_NOTE}
    return index, docs
