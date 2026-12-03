"""Threat hunting & investigation data: ATT&CK techniques, log sources, detection rules, search entities.

Everything here is public reference material, normalised with stable IDs and provenance. A detection
rule is a *starting point*: each one records its upstream status and is labelled "not validated by
AEGIS". Rule logic is republished only where the source licence allows redistribution; otherwise
the record carries metadata and a link to the source.
"""
from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any, Callable

from . import yamlite

TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,7})", re.I)
UUIDISH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$")
HTTPS = re.compile(r"^https://[^\s\"'<>]+$")
MAX_QUERY = 3500
VERIFY_NOTE = "Not validated by AEGIS: test in your environment before relying on it."

# Source registry. mode "query" = the licence permits republishing rule logic (with attribution);
# "metadata" = only title, mappings and a link are published.
SOURCES: dict[str, dict] = {
    "sigma": {"name": "SigmaHQ", "repo": "https://github.com/SigmaHQ/sigma", "branch": "master",
              "licence": "Detection Rule License 1.1", "licenceUrl": "https://github.com/SigmaHQ/Detection-Rule-License",
              "mode": "query", "sparse": "/rules/** /rules-emerging-threats/** /rules-threat-hunting/** /LICENSE",
              "attribution": "Rule by its listed author(s), SigmaHQ project, DRL 1.1"},
    "splunk": {"name": "Splunk Security Content", "repo": "https://github.com/splunk/security_content", "branch": "develop",
               "licence": "Apache-2.0", "licenceUrl": "https://github.com/splunk/security_content/blob/develop/LICENSE",
               "mode": "query", "sparse": "/detections/** /LICENSE", "attribution": "Splunk Threat Research Team, Apache-2.0"},
    "sentinel": {"name": "Microsoft Sentinel", "repo": "https://github.com/Azure/Azure-Sentinel", "branch": "master",
                 "licence": "MIT", "licenceUrl": "https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE",
                 "mode": "query", "sparse": "/Detections/** /Hunting?Queries/** /Solutions/*/Analytic?Rules/** /Solutions/*/Hunting?Queries/** /LICENSE", "attribution": "Microsoft and contributors, MIT"},
    "elastic": {"name": "Elastic detection-rules", "repo": "https://github.com/elastic/detection-rules", "branch": "main",
                "licence": "Elastic License 2.0", "licenceUrl": "https://github.com/elastic/detection-rules/blob/main/LICENSE.txt",
                "mode": "metadata", "sparse": "/rules/** /LICENSE.txt", "attribution": "Elastic, Elastic License 2.0 (metadata and link only)"},
    "car": {"name": "MITRE CAR", "repo": "https://github.com/mitre-attack/car", "branch": "master",
            "licence": "Apache-2.0", "licenceUrl": "https://github.com/mitre-attack/car/blob/master/LICENSE.txt",
            "mode": "query", "sparse": "/analytics/** /LICENSE*", "attribution": "The MITRE Corporation, Apache-2.0"},
    "lolbas": {"name": "LOLBAS Project", "repo": "https://github.com/LOLBAS-Project/LOLBAS", "branch": "master",
               "licence": "GPL-3.0", "licenceUrl": "https://github.com/LOLBAS-Project/LOLBAS/blob/master/LICENSE",
               "mode": "metadata", "sparse": "/yml/** /LICENSE", "attribution": "LOLBAS Project (names, mappings and links only)"},
    "atomic": {"name": "Atomic Red Team", "repo": "https://github.com/redcanaryco/atomic-red-team", "branch": "master",
               "licence": "MIT", "licenceUrl": "https://github.com/redcanaryco/atomic-red-team/blob/master/LICENSE.txt",
               "mode": "metadata", "sparse": "/atomics/Indexes/Indexes-CSV/** /LICENSE*",
               "attribution": "Red Canary, MIT (test names and links: run only with authorisation, in a lab)"},
}
RULE_SOURCES = ("sigma", "splunk", "sentinel", "elastic", "car")

# Methodology and tool references (linked, never copied).
REFERENCES = [
    {"name": "MITRE ATT&CK", "url": "https://attack.mitre.org/", "use": "Techniques, detection strategies, analytics and log sources", "licence": "ATT&CK Terms of Use"},
    {"name": "OTRF ThreatHunter-Playbook", "url": "https://github.com/OTRF/ThreatHunter-Playbook", "use": "Hunting methodology and notebooks", "licence": "See repository"},
    {"name": "Hayabusa", "url": "https://github.com/Yamato-Security/hayabusa", "use": "Windows event log fast forensics (runs Sigma rules on EVTX)", "licence": "AGPL-3.0 (tool)"},
    {"name": "Velociraptor", "url": "https://github.com/Velocidex/velociraptor", "use": "Endpoint artifact collection at scale", "licence": "AGPL-3.0 (tool)"},
    {"name": "Velociraptor Artifact Exchange", "url": "https://docs.velociraptor.app/exchange/", "use": "Community collection artifacts", "licence": "See each artifact"},
    {"name": "Atomic Red Team", "url": "https://github.com/redcanaryco/atomic-red-team", "use": "Authorised detection validation tests", "licence": "MIT"},
]

PLATFORM_WORDS = {
    "windows": "Windows", "linux": "Linux", "macos": "macOS", "aws": "AWS", "azure": "Azure", "gcp": "Google Cloud",
    "m365": "Microsoft 365", "okta": "Okta", "github": "GitHub", "google_workspace": "Google Workspace",
    "kubernetes": "Kubernetes", "network": "Network", "esxi": "ESXi", "cisco": "Network", "zeek": "Network",
    "identity": "Identity", "saas": "SaaS", "container": "Containers", "application": "Application",
}


def _s(v: Any, n: int = 400) -> str | None:
    if v is None:
        return None
    t = re.sub(r"\s+", " ", str(v)).strip()
    if not t:
        return None
    return t if len(t) <= n else t[: n - 1].rstrip() + "…"


def _list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _techs(values: Any) -> list[str]:
    out = []
    for v in _list(values):
        t = str(v).strip().upper().replace("ATTACK.", "")
        if TECH_RE.match(t) and t not in out:
            out.append(t)
    return out


def _cves(*texts: Any) -> list[str]:
    out = []
    for t in texts:
        for m in CVE_RE.finditer(str(t or "")):
            c = f"CVE-{m.group(1)}-{m.group(2)}"
            if c not in out:
                out.append(c)
    return out


def _refs(v: Any) -> list[str]:
    return [str(u) for u in _list(v) if isinstance(u, str) and HTTPS.match(u)][:2]


def _query(text: Any) -> str | None:
    if not isinstance(text, str) or not text.strip():
        return None
    t = text.rstrip()
    return t if len(t) <= MAX_QUERY else t[:MAX_QUERY] + "\n# … truncated: open the source for the full rule"


def _date(v: Any) -> str | None:
    m = re.match(r"^(\d{4})[-/](\d{2})[-/](\d{2})", str(v or ""))
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else None


def _rule(source: str, rid: str, title: Any, url: str, **kw) -> dict:
    r = {"id": f"{source}:{rid}", "source": source, "title": _s(title, 200), "url": url,
         "description": _s(kw.get("description"), 300), "platform": kw.get("platform") or [],
         "logsource": _s(kw.get("logsource"), 160), "language": kw.get("language"),
         "status": _s(kw.get("status"), 30), "level": _s(kw.get("level"), 20),
         "techniques": kw.get("techniques") or [], "cves": kw.get("cves") or [],
         "falsePositives": [x for x in (_s(f, 200) for f in _list(kw.get("falsePositives"))) if x][:5],
         "references": kw.get("references") or [], "author": _s(kw.get("author"), 160),
         "date": _date(kw.get("date")), "modified": _date(kw.get("modified")),
         "query": kw.get("query") if SOURCES[source]["mode"] == "query" else None,
         "prerequisites": _s(kw.get("prerequisites"), 220),
         "processes": kw.get("processes") or [], "cmd": kw.get("cmd") or []}
    return {k: v for k, v in r.items() if v not in (None, [], "")}


def validate_rule(r: dict) -> list[str]:
    """Reasons a normalised rule must be quarantined (empty when publishable)."""
    errs = []
    if r.get("source") not in SOURCES:
        errs.append("unknown source")
    if not isinstance(r.get("id"), str) or not UUIDISH.match(r["id"].split(":", 1)[-1]):
        errs.append("bad id")
    if not r.get("title"):
        errs.append("no title")
    if not isinstance(r.get("url"), str) or not HTTPS.match(r["url"]):
        errs.append("bad url")
    if not r.get("techniques") and not r.get("cves"):
        errs.append("no ATT&CK technique or CVE mapping")
    if any(not TECH_RE.match(t) for t in r.get("techniques", [])):
        errs.append("bad technique id")
    if r.get("query") is not None and (not isinstance(r["query"], str) or len(r["query"]) > MAX_QUERY + 80):
        errs.append("bad query")
    if r.get("query") and SOURCES.get(r.get("source"), {}).get("mode") != "query":
        errs.append("query published for a metadata-only source")
    return errs


# ------------------------------------------------------------------ Sigma
_PROC_KEYS = re.compile(r"^(Image|ParentImage|OriginalFileName|NewProcessName|ParentProcessName|SourceImage|TargetImage)(\|.*)?$")
_CMD_KEYS = re.compile(r"^(CommandLine|ParentCommandLine|ScriptBlockText|Payload)(\|.*)?$")
_EXE = re.compile(r"([A-Za-z0-9_.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|msc|cpl|scr|sh|py))$", re.I)


def _walk_detection(det: Any, procs: list, cmds: list) -> None:
    if isinstance(det, dict):
        for k, v in det.items():
            if _PROC_KEYS.match(str(k)):
                for x in _list(v):
                    m = _EXE.search(str(x).replace("\\", "/").split("/")[-1])
                    if m and m.group(1).lower() not in procs:
                        procs.append(m.group(1).lower())
            elif _CMD_KEYS.match(str(k)):
                for x in _list(v):
                    s = str(x).strip().lower()
                    if 3 <= len(s) <= 48 and s not in cmds:
                        cmds.append(s)
            else:
                _walk_detection(v, procs, cmds)
    elif isinstance(det, list):
        for x in det:
            _walk_detection(x, procs, cmds)


def _raw_sections(text: str, keys: tuple[str, ...]) -> str:
    """Return the raw top-level YAML sections named in keys, verbatim (the rule's logic)."""
    out, take = [], False
    for line in text.replace("\r\n", "\n").split("\n"):
        if line and not line[0].isspace() and not line.startswith("#"):
            take = line.split(":", 1)[0].strip() in keys
        if take:
            out.append(line.rstrip())
    return "\n".join(out).strip()


def sigma_rule(rel: str, text: str) -> dict | None:
    y = yamlite.loads(text)
    if not isinstance(y, dict) or not y.get("id") or not y.get("detection"):
        raise yamlite.YamlError("not a Sigma rule")
    if str(y.get("status", "")).lower() in ("deprecated", "unsupported"):
        return None
    tags = [str(t).lower() for t in _list(y.get("tags"))]
    ls = y.get("logsource") or {}
    prod = str(ls.get("product") or "").lower()
    plat = [PLATFORM_WORDS[prod]] if prod in PLATFORM_WORDS else ([prod.title()] if prod else [])
    procs, cmds = [], []
    _walk_detection(y.get("detection"), procs, cmds)
    return _rule("sigma", str(y["id"]), y.get("title"), f"{SOURCES['sigma']['repo']}/blob/master/{rel}",
                 description=y.get("description"), platform=plat,
                 logsource=" / ".join(str(ls[k]) for k in ("product", "service", "category") if ls.get(k)),
                 language="Sigma", status=y.get("status"), level=y.get("level"),
                 techniques=_techs([t for t in tags if t.startswith("attack.t")]),
                 cves=_cves(" ".join(t for t in tags if t.startswith("cve.")).replace("cve.", "CVE-"), y.get("title")),
                 falsePositives=y.get("falsepositives"), references=_refs(y.get("references")), author=y.get("author"),
                 date=y.get("date"), modified=y.get("modified"),
                 query=_query(_raw_sections(text, ("logsource", "detection"))),
                 prerequisites=("Requires " + " / ".join(str(ls[k]) for k in ("product", "service", "category") if ls.get(k))
                                + (" logging: " + str(ls.get("definition")) if ls.get("definition") else "")) if ls else None,
                 processes=procs[:10], cmd=cmds[:12])


# ------------------------------------------------------------------ Splunk
def splunk_rule(rel: str, text: str) -> dict | None:
    y = yamlite.loads(text)
    if not isinstance(y, dict) or not y.get("id") or not y.get("search"):
        raise yamlite.YamlError("not a Splunk detection")
    if "deprecated" in rel.split("/") or str(y.get("status", "")).lower() == "deprecated":
        return None
    tags = y.get("tags") if isinstance(y.get("tags"), dict) else {}
    tags = {**tags, **{k: y[k] for k in ("mitre_attack_id", "cve", "security_domain") if y.get(k)}}
    dom = str(tags.get("security_domain") or y.get("category") or "").lower()
    ds = " ".join(str(x) for x in _list(y.get("data_source")))
    plat = []
    for word, lab in (("windows", "Windows"), ("sysmon", "Windows"), ("linux", "Linux"), ("auditd", "Linux"), ("macos", "macOS"),
                      ("osquery", "macOS"), ("aws", "AWS"), ("azure", "Azure"), ("gcp", "Google Cloud"), ("o365", "Microsoft 365"),
                      ("okta", "Okta"), ("github", "GitHub"), ("kubernetes", "Kubernetes")):
        if word in (ds + " " + rel).lower() and lab not in plat:
            plat.append(lab)
    if not plat and dom == "network":
        plat = ["Network"]
    return _rule("splunk", str(y["id"]), y.get("name"), f"{SOURCES['splunk']['repo']}/blob/develop/{rel}",
                 description=y.get("description"), platform=plat, logsource=ds or None, language="SPL",
                 status=y.get("status"), level=y.get("type"), techniques=_techs(tags.get("mitre_attack_id")),
                 cves=_cves(" ".join(str(c) for c in _list(tags.get("cve"))), y.get("name")),
                 falsePositives=y.get("known_false_positives"), references=_refs(y.get("references")), author=y.get("author"),
                 date=y.get("date") or y.get("creation_date"), modified=y.get("modification_date"), query=_query(y.get("search")),
                 prerequisites=y.get("how_to_implement"))


# ------------------------------------------------------------------ Microsoft Sentinel
_TACTIC_T = re.compile(r"^T\d{4}(\.\d{3})?$")


def sentinel_rule(rel: str, text: str) -> dict | None:
    y = yamlite.loads(text)
    if not isinstance(y, dict) or not y.get("id"):
        raise yamlite.YamlError("not a Sentinel rule")
    if not y.get("query"):
        return None   # migration stubs that only point to the rule's new location
    techs = _techs(_list(y.get("relevantTechniques")) + _list(y.get("techniques")) + _list(y.get("subTechniques")))
    conns = []
    for c in _list(y.get("requiredDataConnectors")):
        if isinstance(c, dict):
            conns += [str(d) for d in _list(c.get("dataTypes"))]
    path = rel.replace(" ", "%20")
    return _rule("sentinel", str(y["id"]), y.get("name"), f"{SOURCES['sentinel']['repo']}/blob/master/{path}",
                 description=y.get("description"), platform=["Microsoft Sentinel"], logsource=", ".join(conns[:4]) or None,
                 language="KQL", status=y.get("status") or ("hunting" if rel.startswith("Hunting") else "community"),
                 level=y.get("severity"), techniques=techs, cves=_cves(y.get("name"), y.get("description")),
                 references=[], author=((y.get("metadata") or {}).get("author") or {}).get("name") if isinstance(y.get("metadata"), dict) else None,
                 query=_query(y.get("query")), prerequisites=("Data: " + ", ".join(conns[:6])) if conns else None)


# ------------------------------------------------------------------ Elastic (metadata only)
def elastic_rule(rel: str, data: dict) -> dict | None:
    meta, rule = data.get("metadata") or {}, data.get("rule") or {}
    if not rule.get("rule_id") or str(meta.get("maturity", "")).lower() == "deprecated" or "_deprecated" in rel:
        return None
    techs = []
    for th in _list(rule.get("threat")):
        for t in _list((th or {}).get("technique")):
            techs.append(t.get("id"))
            techs += [s.get("id") for s in _list(t.get("subtechnique"))]
    tags = [str(t) for t in _list(rule.get("tags"))]
    plat = [t.split(":", 1)[1].strip() for t in tags if t.lower().startswith("os:")]
    plat += [t.split(":", 1)[1].strip() for t in tags if t.lower().startswith("data source:")][:2]
    return _rule("elastic", str(rule["rule_id"]), rule.get("name"), f"{SOURCES['elastic']['repo']}/blob/main/{rel}",
                 description=rule.get("description"), platform=plat[:4], logsource=", ".join(str(i) for i in _list(rule.get("index"))[:3]) or None,
                 language={"kuery": "KQL (Kibana)", "eql": "EQL", "esql": "ES|QL", "lucene": "Lucene"}.get(rule.get("language"), rule.get("language")),
                 status=meta.get("maturity"), level=rule.get("severity"), techniques=_techs(techs),
                 cves=_cves(rule.get("name"), " ".join(tags)), falsePositives=rule.get("false_positives"),
                 references=_refs(rule.get("references")), author=", ".join(str(a) for a in _list(rule.get("author"))),
                 date=meta.get("creation_date"), modified=meta.get("updated_date"))


# ------------------------------------------------------------------ MITRE CAR
def car_rule(rel: str, text: str) -> dict | None:
    y = yamlite.loads(text)
    if not isinstance(y, dict) or not y.get("id"):
        raise yamlite.YamlError("not a CAR analytic")
    techs = []
    for c in _list(y.get("coverage")):
        if isinstance(c, dict):
            techs += [c.get("technique")] + _list(c.get("subtechniques"))
    impls = [i for i in _list(y.get("implementations")) if isinstance(i, dict) and i.get("code")]
    q = "\n\n".join(f"# {i.get('type', 'implementation')}" + (f" ({i.get('data_model')})" if i.get("data_model") else "") + "\n" + str(i["code"]).rstrip()
                    for i in impls[:3])
    return _rule("car", str(y["id"]), y.get("title"), f"https://car.mitre.org/analytics/{y['id']}/",
                 description=y.get("description"), platform=[str(p) for p in _list(y.get("platforms"))],
                 logsource=", ".join(str(d) for d in _list(y.get("data_model_references"))[:4]) or None,
                 language="CAR pseudocode / " + ", ".join(sorted({str(i.get("type")) for i in impls if i.get("type")}))[:60] if impls else "CAR",
                 status="published", techniques=_techs(techs), author=", ".join(str(a) for a in _list(y.get("contributors"))),
                 date=y.get("submission_date"), query=_query(q))


# ------------------------------------------------------------------ LOLBAS / Atomic Red Team
def lolbas_entry(rel: str, text: str) -> dict | None:
    y = yamlite.loads(text)
    if not isinstance(y, dict) or not y.get("Name"):
        raise yamlite.YamlError("not a LOLBAS entry")
    techs, cats = [], []
    for c in _list(y.get("Commands")):
        if isinstance(c, dict):
            techs += _techs(c.get("MitreID"))
            if c.get("Category") and c["Category"] not in cats:
                cats.append(str(c["Category"]))
    name = str(y["Name"])
    slug = re.sub(r"[^A-Za-z0-9]", "", name.rsplit(".", 1)[0])
    kind = rel.split("/")[1] if "/" in rel else ""
    return {"name": name, "lower": name.lower(), "techniques": sorted(set(techs)), "categories": cats[:6],
            "description": _s(y.get("Description"), 200), "kind": kind,
            "url": f"https://lolbas-project.github.io/lolbas/{kind}/{slug}/" if kind else SOURCES["lolbas"]["repo"]}


def atomic_tests(csv_text: str, platform: str) -> list[dict]:
    out = []
    for row in csv.DictReader(io.StringIO(csv_text)):
        t = (row.get("Technique #") or "").strip().upper()
        if not TECH_RE.match(t):
            continue
        out.append({"technique": t, "name": _s(row.get("Test Name"), 160), "guid": (row.get("Test GUID") or "").strip(),
                    "platform": platform, "executor": (row.get("Executor Name") or "").strip(),
                    "url": f"https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/{t}/{t}.md"})
    return out


# ------------------------------------------------------------------ MITRE ATT&CK
def _ext(o: dict) -> dict:
    for r in o.get("external_references") or []:
        if r.get("source_name") == "mitre-attack":
            return r
    return {}


def _live(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


_CITE = re.compile(r"\(Citation:[^)]*\)|</?[a-zA-Z][^>]*>")


def _clean(text: Any, n: int) -> str | None:
    return _s(_CITE.sub("", str(text or "")).replace("[", "").replace("]", ""), n)


def build_attack(bundle: dict) -> dict:
    """Techniques with tactics, detection strategies, analytics (log sources), mitigations; groups and software."""
    objs = bundle.get("objects") or []
    by = {o["id"]: o for o in objs if "id" in o}
    tactics = []
    short_name = {}
    for o in objs:
        if o.get("type") == "x-mitre-tactic" and _live(o):
            e = _ext(o)
            short_name[o.get("x_mitre_shortname")] = o.get("name")
            tactics.append({"id": e.get("external_id"), "short": o.get("x_mitre_shortname"), "name": o.get("name"), "url": e.get("url")})
    order = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
             "defense-evasion", "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement",
             "collection", "command-and-control", "exfiltration", "impact"]
    tactics.sort(key=lambda t: order.index(t["short"]) if t["short"] in order else 99)
    techs: dict[str, dict] = {}
    sid = {}
    for o in objs:
        if o.get("type") == "attack-pattern" and _live(o):
            e = _ext(o)
            tid = e.get("external_id")
            if not tid or not TECH_RE.match(tid):
                continue
            sid[o["id"]] = tid
            techs[tid] = {"id": tid, "name": o.get("name"), "url": e.get("url"), "description": _clean(o.get("description"), 600),
                          "tactics": [p["phase_name"] for p in o.get("kill_chain_phases") or [] if p.get("kill_chain_name") == "mitre-attack"],
                          "platforms": o.get("x_mitre_platforms") or [], "detection": [], "mitigations": [], "logKeys": []}
    groups, software = {}, {}
    for o in objs:
        if not _live(o):
            continue
        e = _ext(o)
        if o.get("type") == "intrusion-set":
            groups[o["id"]] = {"id": e.get("external_id"), "name": o.get("name"), "aliases": [a for a in o.get("aliases") or [] if a != o.get("name")][:12],
                               "url": e.get("url"), "techniques": [], "software": []}
        elif o.get("type") in ("malware", "tool"):
            software[o["id"]] = {"id": e.get("external_id"), "name": o.get("name"), "type": o["type"],
                                 "aliases": [a for a in o.get("x_mitre_aliases") or [] if a != o.get("name")][:8],
                                 "url": e.get("url"), "techniques": []}
    for r in objs:
        if r.get("type") != "relationship" or not _live(r):
            continue
        s, t, rt = r.get("source_ref"), r.get("target_ref"), r.get("relationship_type")
        if rt == "uses" and t in sid:
            if s in groups:
                groups[s]["techniques"].append(sid[t])
            elif s in software:
                software[s]["techniques"].append(sid[t])
        elif rt == "uses" and s in groups and t in software:
            groups[s]["software"].append(software[t]["id"])
        elif rt == "mitigates" and t in sid and s in by and _live(by[s]):
            e = _ext(by[s])
            if (e.get("external_id") or "").startswith("M"):
                techs[sid[t]]["mitigations"].append({"id": e["external_id"], "name": by[s].get("name"), "url": e.get("url"),
                                                     "how": _clean(r.get("description"), 300)})
        elif rt == "detects" and t in sid and s in by and _live(by[s]):
            ds = by[s]
            e = _ext(ds)
            ans = []
            for aref in ds.get("x_mitre_analytic_refs") or []:
                a = by.get(aref)
                if not a or not _live(a):
                    continue
                ae = _ext(a)
                logs = []
                for l in a.get("x_mitre_log_source_references") or []:
                    nm, ch = str(l.get("name") or ""), str(l.get("channel") or "")
                    logs.append({"name": nm, "channel": _s(ch, 160)})
                    m = re.search(r"EventCode=(\d+)", ch)
                    key = f"{nm}:{m.group(1)}" if m else nm
                    if key not in techs[sid[t]]["logKeys"]:
                        techs[sid[t]]["logKeys"].append(key)
                ans.append({"id": ae.get("external_id"), "url": ae.get("url"), "platforms": a.get("x_mitre_platforms") or [],
                            "description": _clean(a.get("description"), 500), "logSources": logs[:8],
                            "tunable": [m.get("field") for m in a.get("x_mitre_mutable_elements") or [] if m.get("field")][:6]})
            techs[sid[t]]["detection"].append({"id": e.get("external_id"), "name": ds.get("name"), "url": e.get("url"), "analytics": ans})
    for t in techs.values():
        t["tactics"] = [short_name.get(x, x) for x in t["tactics"]]
        if "." in t["id"]:
            t["parent"] = t["id"].split(".")[0]
    clean = lambda d: [{**v, "techniques": sorted(set(v["techniques"])), **({"software": sorted(set(v["software"]))} if "software" in v else {})}
                       for v in d.values() if v.get("id")]
    return {"tactics": tactics, "techniques": techs, "groups": clean(groups), "software": clean(software),
            "version": next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), None)}


# ------------------------------------------------------------------ assembly
def assemble(attack: dict, rules: list[dict], lolbas: list[dict], atomics: list[dict], events: list[dict]) -> dict:
    """Per-technique shards, CVE rule map, search entities and the summary index."""
    techs = attack["techniques"]
    shards: dict[str, dict] = {}
    for tid, t in techs.items():
        shards[tid] = {**{k: t[k] for k in ("id", "name", "url", "description", "tactics", "platforms", "detection", "mitigations")},
                       **({"parent": t["parent"]} if t.get("parent") else {}),
                       "events": [], "lolbas": [], "atomics": [], "rules": []}
    ev_by_key = {e["key"]: e for e in events}
    log_index: dict[str, set] = {}
    for tid, t in techs.items():
        for k in t["logKeys"]:
            log_index.setdefault(k, set()).add(tid)
            if k in ev_by_key:
                shards[tid]["events"].append(k)
    for r in rules:
        for tid in r.get("techniques", []):
            tgt = tid if tid in shards else tid.split(".")[0] if tid.split(".")[0] in shards else None
            if tgt:
                shards[tgt]["rules"].append(r)
    for l in lolbas:
        for tid in l["techniques"]:
            if tid in shards:
                shards[tid]["lolbas"].append({k: l[k] for k in ("name", "url", "categories", "description") if l.get(k)})
    for a in atomics:
        if a["technique"] in shards and len(shards[a["technique"]]["atomics"]) < 40:
            shards[a["technique"]]["atomics"].append({k: a[k] for k in ("name", "guid", "platform", "executor", "url") if a.get(k)})
    status_rank = {"stable": 0, "production": 0, "published": 0, "test": 1, "community": 2, "hunting": 2, "experimental": 3}
    for s in shards.values():
        s["rules"].sort(key=lambda r: (status_rank.get(str(r.get("status", "")).lower(), 2), r["source"], r["title"].lower()))
    cve_rules: dict[str, list] = {}
    for r in rules:
        for c in r.get("cves", []):
            cve_rules.setdefault(c, []).append(r)
    processes: dict[str, dict] = {}
    cmds: dict[str, set] = {}
    for r in rules:
        for p in r.get("processes", []):
            d = processes.setdefault(p, {"t": set(), "rules": 0})
            d["t"].update(r.get("techniques", []))
            d["rules"] += 1
        for c in r.get("cmd", []):
            cmds.setdefault(c, set()).update(r.get("techniques", []))
    for l in lolbas:
        d = processes.setdefault(l["lower"], {"t": set(), "rules": 0})
        d["t"].update(l["techniques"])
        d["lolbas"] = l["url"]
    entities = {
        "groups": [[g["id"], g["name"], g["aliases"], g["url"], g["techniques"], g.get("software", [])] for g in attack["groups"]],
        "software": [[s["id"], s["name"], s["type"], s["aliases"], s["url"], s["techniques"]] for s in attack["software"]],
        "processes": {p: {"t": sorted(v["t"])[:40], "rules": v["rules"], **({"lolbas": v["lolbas"]} if v.get("lolbas") else {})}
                      for p, v in sorted(processes.items()) if v["t"]},
        "cmd": {c: sorted(v)[:20] for c, v in sorted(cmds.items()) if v},
        "logsources": {k: sorted(v) for k, v in sorted(log_index.items())},
    }
    index_t = {tid: [t["name"], t["tactics"], t["platforms"], len(shards[tid]["rules"]), len(t["detection"]),
                     t.get("parent")] for tid, t in sorted(techs.items())}
    return {"shards": shards, "cveRules": cve_rules, "entities": entities, "techIndex": index_t}


def load_events(raw: Any) -> tuple[list[dict], list[str]]:
    """Curated log/event catalogue (threatwatch/data/validation/log-events.json)."""
    errs, out = [], []
    for i, e in enumerate((raw or {}).get("events") or []):
        w = f"events[{i}]"
        for k in ("key", "provider", "channel", "event", "title", "platform", "fields", "prerequisites", "falsePositives", "reference"):
            if not e.get(k):
                errs.append(f"{w}: missing {k}")
        if e.get("reference") and not HTTPS.match(str(e["reference"])):
            errs.append(f"{w}: reference must be https")
        if not errs or not errs[-1].startswith(w):
            out.append(e)
    return out, errs


def apply_licence(r: dict) -> dict:
    """Defence in depth: strip logic from metadata-only sources even if a normaliser set it."""
    if SOURCES.get(r.get("source"), {}).get("mode") != "query":
        r.pop("query", None)
    return r


def normalise_files(source: str, root: Path, warn: Callable[[str], None]) -> tuple[list[dict], list[dict], int]:
    """Read one source checkout. Returns (records, quarantined, skipped). Skipped = valid rules with no
    ATT&CK technique or CVE mapping (the investigation workflow cannot place them) and duplicate copies."""
    good, bad, skipped = [], [], 0
    if source == "elastic":
        import tomllib
        files = sorted(root.glob("rules/**/*.toml"))
    elif source == "sigma":
        files = sorted(p for d in ("rules", "rules-emerging-threats", "rules-threat-hunting") for p in (root / d).glob("**/*.yml"))
    elif source == "splunk":
        files = sorted(root.glob("detections/**/*.yml"))
    elif source == "sentinel":
        files = sorted(list(root.glob("Detections/**/*.yaml")) + list(root.glob("Hunting Queries/**/*.yaml"))
                       + list(root.glob("Solutions/*/Analytic Rules/**/*.yaml")) + list(root.glob("Solutions/*/Hunting Queries/**/*.yaml")))
    elif source == "car":
        files = sorted(root.glob("analytics/*.yaml"))
    elif source == "lolbas":
        files = sorted(root.glob("yml/**/*.yml"))
    else:
        files = []
    fn = {"sigma": sigma_rule, "splunk": splunk_rule, "sentinel": sentinel_rule, "car": car_rule, "lolbas": lolbas_entry}.get(source)
    for p in files:
        rel = p.relative_to(root).as_posix()
        try:
            if source == "elastic":
                rec = elastic_rule(rel, tomllib.loads(p.read_text(encoding="utf-8", errors="replace")))
            else:
                rec = fn(rel, p.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:   # noqa: BLE001 - any unreadable file is quarantined, never fatal
            bad.append({"source": source, "path": rel, "reason": f"unreadable: {type(exc).__name__}: {str(exc)[:80]}"})
            continue
        if rec is None:
            continue
        if source == "lolbas":
            good.append(rec)
            continue
        rec = apply_licence(rec)
        errs = validate_rule(rec)
        if errs == ["no ATT&CK technique or CVE mapping"]:
            skipped += 1
            continue
        if errs:
            bad.append({"source": source, "path": rel, "reason": "; ".join(errs)})
        else:
            good.append(rec)
    seen, uniq = set(), []
    for r in good:
        k = r.get("id") or r.get("name")
        if k in seen:          # the same rule published in two folders (e.g. Sentinel Detections and Solutions)
            skipped += 1
            continue
        seen.add(k)
        uniq.append(r)
    return uniq, bad, skipped
