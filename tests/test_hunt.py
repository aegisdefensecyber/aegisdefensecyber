"""Threat hunting & investigation: YAML reader, rule normalisers, licence handling, quarantine,
stale fallback, the Investigate action on every CVE surface, and the committed hunt dataset."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw import hunt as H  # noqa: E402
from tw import yamlite  # noqa: E402

SCRIPT = ROOT / "scripts" / "build_hunt.py"
ASSETS = ROOT / "threatwatch" / "assets"
SCOPE_ALL = os.environ.get("AEGIS_TEST_SCOPE", "all") == "all"

SIGMA = """title: Encoded PowerShell Command Line
id: 11111111-2222-3333-4444-555555555555
status: stable
description: Detects powershell started with an encoded command.
references:
    - https://example.com/ref
author: Test Author
date: 2024-01-02
modified: 2025/03/04
tags:
    - attack.execution
    - attack.t1059.001
    - cve.2099-0001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\\\powershell.exe'
        CommandLine|contains:
            - ' -enc '
            - ' -EncodedCommand '
    condition: selection
falsepositives:
    - Admin scripts
level: high
"""
SIGMA_NOMAP = SIGMA.replace("    - attack.t1059.001\n    - cve.2099-0001\n", "").replace("1111", "9999")
SPLUNK = """name: Windows Service Created
id: 22222222-3333-4444-5555-666666666666
version: 3
date: '2024-05-01'
author: Splunk
status: production
type: TTP
description: A new service was installed.
data_source:
- Windows Event Log System 7045
search: '`wineventlog_system` EventCode=7045 | stats count by ServiceName'
how_to_implement: Ingest the System event log.
known_false_positives: Software installs.
references:
- https://example.com/splunk
tags:
  analytic_story:
  - Test
  mitre_attack_id:
  - T1543.003
  cve:
  - CVE-2099-0002
  security_domain: endpoint
"""
SENTINEL = """id: 33333333-4444-5555-6666-777777777777
name: Okta MFA factor removed
description: |
  'Detects removal of an MFA factor.'
severity: Medium
requiredDataConnectors:
  - connectorId: Okta
    dataTypes:
      - Okta_CL
tactics:
  - Persistence
relevantTechniques:
  - T1556
query: |
  Okta_CL
  | where eventType_s == "user.mfa.factor.deactivate"
"""
SENTINEL_STUB = "id: 44444444-4444-5555-6666-777777777777\nname: Moved\ndescription: moved to Solutions\n"
ELASTIC = """[metadata]
creation_date = "2024/01/01"
maturity = "production"
updated_date = "2025/01/01"

[rule]
author = ["Elastic"]
description = "Unusual child process of a web server."
language = "eql"
license = "Elastic License v2"
name = "Web Server Spawned Shell"
rule_id = "55555555-6666-7777-8888-999999999999"
severity = "high"
tags = ["OS: Linux"]
query = '''
process where event.type == "start" and process.parent.name : ("nginx", "httpd")
'''

[[rule.threat]]
framework = "MITRE ATT&CK"
[[rule.threat.technique]]
id = "T1190"
name = "Exploit Public-Facing Application"
"""
CAR = """title: Service Installation
id: CAR-2099-01-001
platforms:
  - Windows
contributors:
  - MITRE
description: New services.
coverage:
  - technique: T1543
    subtechniques:
      - T1543.003
    coverage: Moderate
implementations:
  - type: pseudocode
    code: |
      services = search Service:Create
data_model_references:
  - service/create/exe
"""
LOLBAS = """Name: Certutil.exe
Description: Certificate tool
Commands:
  - Command: certutil.exe -urlcache -split -f {REMOTEURL} out.exe
    Description: Download
    Category: Download
    MitreID: T1105
"""
ATOMIC = "Tactic,Technique #,Technique Name,Test #,Test Name,Test GUID,Executor Name\nexecution,T1059.001,PowerShell,1,Mimikatz,aaaaaaaa-0000-0000-0000-000000000001,powershell\n"


def attack_bundle():
    def ap(i, tid, name, tactic, platforms, parent=None):
        return {"type": "attack-pattern", "id": f"attack-pattern--{i}", "name": name,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid, "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": tactic}], "x_mitre_platforms": platforms,
                "description": "Adversaries may <code>do</code> things.(Citation: X)"}
    objs = [
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Execution", "x_mitre_shortname": "execution",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002", "url": "https://attack.mitre.org/tactics/TA0002"}]},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--2", "name": "Persistence", "x_mitre_shortname": "persistence",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0003", "url": "https://attack.mitre.org/tactics/TA0003"}]},
        {"type": "x-mitre-tactic", "id": "x-mitre-tactic--3", "name": "Initial Access", "x_mitre_shortname": "initial-access",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0001", "url": "https://attack.mitre.org/tactics/TA0001"}]},
        ap(1, "T1059", "Command and Scripting Interpreter", "execution", ["Windows"]),
        ap(2, "T1059.001", "PowerShell", "execution", ["Windows"]),
        ap(3, "T1543.003", "Windows Service", "persistence", ["Windows"]),
        ap(4, "T1190", "Exploit Public-Facing Application", "initial-access", ["Linux", "Windows"]),
        ap(5, "T1556", "Modify Authentication Process", "persistence", ["Identity Provider"]),
        ap(6, "T1105", "Ingress Tool Transfer", "execution", ["Windows"]),
        {"type": "attack-pattern", "id": "attack-pattern--9", "name": "Old", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1000"}]},
        {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT-Test", "aliases": ["APT-Test", "Test Bear"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "G9001", "url": "https://attack.mitre.org/groups/G9001"}]},
        {"type": "malware", "id": "malware--1", "name": "TestLoader", "x_mitre_aliases": ["TestLoader"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "S9001", "url": "https://attack.mitre.org/software/S9001"}]},
        {"type": "course-of-action", "id": "course-of-action--1", "name": "Execution Prevention",
         "external_references": [{"source_name": "mitre-attack", "external_id": "M1038", "url": "https://attack.mitre.org/mitigations/M1038"}]},
        {"type": "x-mitre-analytic", "id": "x-mitre-analytic--1", "x_mitre_platforms": ["Windows"], "description": "Process lineage of powershell.",
         "external_references": [{"source_name": "mitre-attack", "external_id": "AN0001", "url": "https://attack.mitre.org/detectionstrategies/DET0001#AN0001"}],
         "x_mitre_log_source_references": [{"name": "WinEventLog:Security", "channel": "EventCode=4688"}, {"name": "WinEventLog:PowerShell", "channel": "EventCode=4104"}]},
        {"type": "x-mitre-detection-strategy", "id": "x-mitre-detection-strategy--1", "name": "PowerShell abuse", "x_mitre_analytic_refs": ["x-mitre-analytic--1"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "DET0001", "url": "https://attack.mitre.org/detectionstrategies/DET0001"}]},
        {"type": "relationship", "id": "r1", "relationship_type": "detects", "source_ref": "x-mitre-detection-strategy--1", "target_ref": "attack-pattern--2"},
        {"type": "relationship", "id": "r2", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--2"},
        {"type": "relationship", "id": "r3", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "malware--1"},
        {"type": "relationship", "id": "r4", "relationship_type": "uses", "source_ref": "malware--1", "target_ref": "attack-pattern--6"},
        {"type": "relationship", "id": "r5", "relationship_type": "mitigates", "source_ref": "course-of-action--1", "target_ref": "attack-pattern--2", "description": "Use app control."},
    ]
    return {"type": "bundle", "objects": objs}


def make_sources(root: Path, *, skip=(), bad=False):
    def w(rel, text):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    if "sigma" not in skip:
        w("sigma/rules/windows/proc_creation_win_enc.yml", SIGMA)
        w("sigma/rules/windows/unmapped.yml", SIGMA_NOMAP)
        if bad:
            w("sigma/rules/windows/broken.yml", "title: Broken\nid: 77777777-0000-0000-0000-000000000000\n  detection: [unclosed\n")
    if "splunk" not in skip:
        w("splunk/detections/endpoint/windows_service_created.yml", SPLUNK)
    if "sentinel" not in skip:
        w("sentinel/Detections/Okta/mfa_removed.yaml", SENTINEL)
        w("sentinel/Detections/Okta/moved.yaml", SENTINEL_STUB)
    if "elastic" not in skip:
        w("elastic/rules/linux/web_shell.toml", ELASTIC)
    if "car" not in skip:
        w("car/analytics/CAR-2099-01-001.yaml", CAR)
    if "lolbas" not in skip:
        w("lolbas/yml/OSBinaries/Certutil.yml", LOLBAS)
    if "atomic" not in skip:
        w("atomic/atomics/Indexes/Indexes-CSV/windows-index.csv", ATOMIC)


class YamlLite(unittest.TestCase):
    def test_subset(self):
        y = yamlite.loads("a: 1\nb: 'x: y'\nc: \"q\\n\"\nd:\n  - one\n  - k: v\n    z: [1, two]\ne: |\n  line1\n  line2\nf: >-\n  folded\n  text\ng: 0042\n")
        self.assertEqual(y, {"a": 1, "b": "x: y", "c": "q\n", "d": ["one", {"k": "v", "z": [1, "two"]}], "e": "line1\nline2\n",
                             "f": "folded text", "g": "0042"})

    def test_never_constructs_objects(self):
        y = yamlite.loads("x: !!python/object:os.system 'id'\n")
        self.assertIsInstance(y["x"], str)

    def test_malformed_raises(self):
        with self.assertRaises(yamlite.YamlError):
            yamlite.loads("a: 'unterminated\nb: [1, 2\n")


class Normalisers(unittest.TestCase):
    def test_sigma(self):
        r = H.sigma_rule("rules/windows/x.yml", SIGMA)
        self.assertEqual(r["id"], "sigma:11111111-2222-3333-4444-555555555555")
        self.assertEqual(r["techniques"], ["T1059.001"])
        self.assertEqual(r["cves"], ["CVE-2099-0001"])
        self.assertEqual(r["processes"], ["powershell.exe"])
        self.assertIn("-enc", r["cmd"])
        self.assertIn("detection:", r["query"])
        self.assertEqual(r["modified"], "2025-03-04")
        self.assertEqual(H.validate_rule(r), [])

    def test_splunk_sentinel_car(self):
        s = H.splunk_rule("detections/endpoint/x.yml", SPLUNK)
        self.assertEqual((s["techniques"], s["cves"], s["language"]), (["T1543.003"], ["CVE-2099-0002"], "SPL"))
        k = H.sentinel_rule("Detections/Okta/x.yaml", SENTINEL)
        self.assertEqual((k["techniques"], k["language"]), (["T1556"], "KQL"))
        self.assertIsNone(H.sentinel_rule("Detections/x.yaml", SENTINEL_STUB))
        c = H.car_rule("analytics/x.yaml", CAR)
        self.assertEqual(c["techniques"], ["T1543", "T1543.003"])
        self.assertIn("Service:Create", c["query"])

    def test_metadata_only_sources_never_publish_logic(self):
        import tomllib
        e = H.elastic_rule("rules/linux/x.toml", tomllib.loads(ELASTIC))
        self.assertNotIn("query", e)
        e["query"] = "leaked"
        self.assertIn("query published for a metadata-only source", H.validate_rule(e))
        self.assertNotIn("query", H.apply_licence(e))

    def test_validation_rejects_bad_records(self):
        r = H.sigma_rule("rules/x.yml", SIGMA)
        self.assertIn("bad url", H.validate_rule({**r, "url": "javascript:alert(1)"}))
        self.assertIn("bad technique id", H.validate_rule({**r, "techniques": ["T1059;drop"]}))

    def test_events_catalogue_is_valid(self):
        raw = json.loads((ROOT / "threatwatch/data/validation/log-events.json").read_text())
        events, errs = H.load_events(raw)
        self.assertEqual(errs, [])
        self.assertGreaterEqual(len(events), 30)
        keys = [e["key"] for e in events]
        self.assertEqual(len(keys), len(set(keys)))
        for want in ("WinEventLog:Security:4688", "WinEventLog:PowerShell:4104", "WinEventLog:Security:4698", "WinEventLog:System:7045",
                     "WinEventLog:Sysmon:22", "saas:okta"):
            self.assertIn(want, keys)


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.src = self.tmp / "src"
        self.data = self.tmp / "data"
        (self.data / "validation").mkdir(parents=True)
        shutil.copy(ROOT / "threatwatch/data/validation/log-events.json", self.data / "validation" / "log-events.json")
        self.attack = self.tmp / "attack.json"
        self.attack.write_text(json.dumps(attack_bundle()))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_build(self):
        env = {**os.environ, "TW_DATA_DIR": str(self.data), "TW_HUNT_MIN_TECHNIQUES": "1"}
        p = subprocess.run([sys.executable, str(SCRIPT), "--src", str(self.src), "--attack", str(self.attack)],
                           env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return json.loads((self.data / "hunt/index.json").read_text())

    def shard(self, t):
        return json.loads((self.data / "hunt/t" / f"{t}.json").read_text())

    def test_build_quarantine_and_stale_fallback(self):
        make_sources(self.src, bad=True)
        idx = self.run_build()
        self.assertEqual(idx["sources"]["sigma"]["status"], "ok")
        self.assertEqual(idx["sources"]["sigma"]["skipped"], 1)
        self.assertEqual(idx["counts"]["quarantined"], 1)                       # the broken file only
        self.assertEqual(idx["quarantine"][0]["path"], "rules/windows/broken.yml")
        self.assertNotIn("T1000", idx["techniques"])                            # revoked technique dropped
        ps = self.shard("T1059.001")
        self.assertEqual([r["source"] for r in ps["rules"]], ["sigma"])
        self.assertEqual(ps["detection"][0]["analytics"][0]["logSources"][0]["channel"], "EventCode=4688")
        self.assertIn("WinEventLog:Security:4688", ps["events"])
        self.assertEqual(ps["mitigations"][0]["id"], "M1038")
        self.assertEqual(ps["atomics"][0]["guid"], "aaaaaaaa-0000-0000-0000-000000000001")
        self.assertNotIn("<code>", ps["description"])
        web = self.shard("T1190")["rules"][0]
        self.assertEqual(web["source"], "elastic")
        self.assertNotIn("query", web)                                          # Elastic: metadata and link only
        cve = json.loads((self.data / "hunt/cve-rules.json").read_text())["cves"]
        self.assertIn("CVE-2099-0001", cve)
        self.assertIn("CVE-2099-0002", cve)
        ent = json.loads((self.data / "hunt/entities.json").read_text())
        self.assertIn("powershell.exe", ent["processes"])
        self.assertIn("certutil.exe", ent["processes"])
        self.assertEqual(ent["groups"][0][:2], ["G9001", "APT-Test"])
        self.assertIn("S9001", ent["groups"][0][5])
        self.assertIn("WinEventLog:Security:4688", ent["logsources"])
        # a source disappears: its last valid rules are kept and labelled stale; others are unaffected
        shutil.rmtree(self.src / "splunk")
        shutil.rmtree(self.src / "lolbas")
        idx2 = self.run_build()
        self.assertEqual(idx2["sources"]["splunk"]["status"], "stale")
        self.assertEqual(idx2["sources"]["splunk"]["count"], 1)
        self.assertEqual(idx2["sources"]["splunk"]["lastSuccess"], idx["sources"]["splunk"]["lastSuccess"])
        self.assertTrue(idx2["stale"])
        self.assertIn("splunk", {r["source"] for r in self.shard("T1543.003")["rules"]})
        self.assertEqual(idx2["sources"]["lolbas"]["status"], "stale")
        self.assertEqual(self.shard("T1105")["lolbas"][0]["name"], "Certutil.exe")

    def test_attack_failure_keeps_previous_dataset(self):
        make_sources(self.src)
        self.run_build()
        before = (self.data / "hunt/t/T1059.001.json").read_text()
        self.attack.write_text("{not json")
        idx = self.run_build()
        self.assertTrue(idx["stale"])
        self.assertIn("MITRE ATT&CK unavailable", idx["staleReason"])
        self.assertEqual((self.data / "hunt/t/T1059.001.json").read_text(), before)

    def test_unchanged_sources_do_not_rewrite_shards(self):
        make_sources(self.src)
        self.run_build()
        p = self.data / "hunt/t/T1059.001.json"
        m = p.stat().st_mtime_ns
        self.run_build()
        self.assertEqual(p.stat().st_mtime_ns, m)


class InvestigateAction(unittest.TestCase):
    """Every CVE-rendering surface uses the shared Investigate component (TH-01)."""
    SURFACES = {   # renderer -> number of places it renders CVEs that must carry the action
        "tw-brief.js": 4, "tw-validate.js": 3, "tw-advisories.js": 1, "tw-alerts.js": 1,
        "../../global-intelligence/js/gi-assessment.js": 1, "tw-map.js": 1, "tw-hunt.js": 1,
    }
    PAGES = ["threatwatch/index.html", "threatwatch/monthly.html", "threatwatch/validate.html", "threatwatch/advisories.html",
             "threatwatch/alerts.html", "threatwatch/map.html", "global-intelligence/assessment.html"]

    def test_renderers_use_the_shared_component(self):
        for f, n in self.SURFACES.items():
            src = (ASSETS / f).resolve().read_text()
            uses = len(re.findall(r"TWInv\.button\(|\binv\(|invBtn\(", src))
            self.assertGreaterEqual(uses, n, f)

    def test_pages_load_component_before_renderers(self):
        for p in self.PAGES:
            html = (ROOT / p).read_text()
            i = html.find("tw-investigate.js")
            self.assertGreater(i, 0, p)
            for s in re.findall(r'src="([^"]+\.js)[^"]*" defer', html):
                if "investigate" in s or "subscribe" in s:
                    continue
                self.assertLess(i, html.find(s), f"{p}: {s} loads before tw-investigate.js")

    def test_route_contract(self):
        js = (ASSETS / "tw-investigate.js").read_text()
        self.assertIn('p.set("investigate", c)', js)
        self.assertIn("CVE_RE = /^CVE-\\d{4}-\\d{4,7}$/", js)
        self.assertIn("REF_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/", js)
        for origin in ("brief", "monthly", "validate", "advisories", "alerts", "home", "assessment", "map"):
            self.assertRegex(js, r"\b" + origin + r": \{ label")
        hunt = (ASSETS / "tw-hunt.js").read_text()
        self.assertEqual(len(re.findall(r'\{ key: "[a-z]+", label: ', hunt)), 9)   # nine selectable stages
        for cat in ("cve", "actor", "technique", "process", "cmd", "event", "logsource", "os", "tactic"):
            self.assertIn('["' + cat + '", ', hunt)                                  # nine search categories
        self.assertNotRegex(hunt, r"\.innerHTML\s*=|insertAdjacentHTML|document\.write")
        self.assertNotRegex(js, r"\.innerHTML\s*=|insertAdjacentHTML|document\.write")
        # analyst findings never leave the browser
        self.assertNotRegex(hunt, r"(fetch|XMLHttpRequest|sendBeacon)\([^)]*(notes|finding)")
        self.assertIn('"aegis-inv-findings:"', hunt)


@unittest.skipUnless(SCOPE_ALL, "committed-data checks run on pull requests")
class CommittedHuntData(unittest.TestCase):
    def test_dataset_is_consistent_and_licensed(self):
        d = ROOT / "threatwatch/data/hunt"
        idx = json.loads((d / "index.json").read_text())
        self.assertGreater(idx["counts"]["techniques"], 300)
        for t in list(idx["techniques"])[:400:7]:
            shard = json.loads((d / "t" / f"{t}.json").read_text())
            self.assertEqual(shard["id"], t)
            for r in shard["rules"]:
                self.assertEqual(H.validate_rule(r), [], r.get("id"))
                if H.SOURCES[r["source"]]["mode"] != "query":
                    self.assertNotIn("query", r)


if __name__ == "__main__":
    unittest.main()
