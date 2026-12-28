"""Tests for the seven-section daily report (synthetic CVE-2099 data)."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from tw import report as R  # noqa: E402

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)
FIELDS = ["cve", "vendor", "product", "cvss", "severity", "kev", "detection", "exploitRef", "published", "fixRef",
          "zeroDay", "itw", "poc", "attack"]


def rec(cid, vendor, product, score, pub, cwes=(), kev=None, zero=False, itw=(), poc=0, affected=None,
        groups=(), techniques=()):
    sources = ([{"source": "CISA KEV", "date": kev["dateAdded"], "url": R.KEV_PAGE}] if kev else []) + list(itw)
    return {
        "cve": cid, "vendor": vendor, "product": product, "title": None,
        "description": f"{product} flaw lets a remote attacker do bad things.", "published": pub + "T10:00:00",
        "nvdStatus": "Analyzed", "cvss": {"score": score, "severity": "CRITICAL" if score >= 9 else "HIGH",
                                          "version": "3.1", "attackVector": "NETWORK", "privileges": "NONE",
                                          "userInteraction": "NONE"},
        "cwes": list(cwes), "affected": affected or [], "kev": kev, "fixRefs": [], "vendorRefs": [],
        "exploitRefs": [], "exploitation": {"zeroDay": zero, "inTheWild": bool(sources), "sources": sources},
        "zeroDay": {"rcaUrl": "https://example.com/rca"} if zero else None,
        "pocs": {"count": poc, "metasploit": [{"name": "m"}] * min(poc, 1), "githubTotal": max(poc - 1, 0)},
        "intel": {"groups": list(groups), "campaigns": []}, "attack": {"techniques": list(techniques)},
    }


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        kev = {"dateAdded": "2026-11-21", "dueDate": "2026-12-12", "ransomware": "known",
               "requiredAction": "Apply mitigations per vendor instructions."}
        self.recs = [
            rec("CVE-2099-0001", "ExampleCorp", "Gateway", 9.8, "2026-11-01", ["CWE-78"], kev=kev,
                affected=[{"vendor": "examplecorp", "product": "gateway", "versions": "< 4.2.1", "part": "a"}],
                techniques=[{"id": "T1190", "name": "Exploit Public-Facing Application",
                             "mappingType": "exploitation_technique", "via": "CTID KEV mapping"}]),
            rec("CVE-2099-0002", "MedAI", "Label Server", 9.8, "2026-11-20", ["CWE-22"],
                itw=[{"source": "ENISA EUVD (exploited)", "date": "2026-11-21", "url": "https://euvd.enisa.europa.eu/"}],
                groups=[{"id": "G9999", "name": "Example Panda", "url": "https://attack.mitre.org/groups/G9999"}]),
            rec("CVE-2099-0003", "Lib", "Crypto", 9.1, "2026-11-21", ["CWE-415"], poc=3),
            rec("CVE-2099-0004", "Old", "Thing", 9.9, "2026-08-01"),  # not new
        ]
        self.write_catalog()
        self.brief = {
            "edition": "2026-11-22", "window": {"start": "2026-11-21T11:50:00+00:00", "end": "2026-11-22T11:50:00+00:00"},
            "executive": {"counts": {"kevTotal": 1790}},
            "kevLatest": {"date": "2026-11-21", "dueDate": "2026-12-12", "catalogVersion": "2026.11.21",
                          "items": [{"cve": "CVE-2099-0001", "vendor": "ExampleCorp", "product": "Gateway"}]},
            "cves": [{"cve": "CVE-2099-0001", "vendor": "ExampleCorp", "product": "Gateway", "name": "Gateway RCE",
                      "kev": {"dateAdded": "2026-11-21", "dueDate": "2026-12-12", "ransomware": "known",
                              "requiredAction": "Apply mitigations per vendor instructions."}}],
            "changes": [],
        }

    def write_catalog(self):
        cdir = self.dir / "cves"
        rows = []
        for r in self.recs:
            p = cdir / r["cve"].split("-")[1] / f"{r['cve']}.json"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(r))
            rows.append([r["cve"], r["vendor"], r["product"], r["cvss"]["score"], r["cvss"]["severity"],
                         1 if r["kev"] else 0, 0, 0, r["published"][:10], 0, 1 if r["exploitation"]["zeroDay"] else 0,
                         1 if r["exploitation"]["inTheWild"] else 0, r["pocs"]["count"], 0])
        (cdir / "index.json").write_text(json.dumps({"fields": FIELDS, "items": rows}))
        (cdir / "epss.json").write_text(json.dumps({"scores": {"CVE-2099-0001": [0.91, 0.99]}}))

    def compose(self, track=None, editorial=None, brief=None):
        return R.compose(brief or self.brief, R.Catalog(self.dir), track or {}, editorial, NOW)

    def text(self, rep, sid):
        sec = next(s for s in rep["sections"] if s["id"] == sid)
        return json.dumps(sec["blocks"])

    def test_structure_and_selection(self):
        rep, track = self.compose()
        self.assertEqual(R.validate_report(rep), [])
        self.assertEqual([s["title"] for s in rep["sections"]][0], "Executive Intelligence Summary")
        self.assertEqual(rep["dateLabel"], "Sunday, November 22, 2026")
        self.assertEqual(rep["window"], "Reporting window: November 21-22, 2026")
        self.assertEqual(rep["footer"], "Enterprise Cyber Threat Intelligence | 22 Nov 2026")
        self.assertEqual(set(rep["prioritized"]), {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"})
        s1 = self.text(rep, "summary")
        self.assertIn("1,790", s1)
        self.assertIn("Top five actions", s1)
        self.assertIn("New zero-day / in-the-wild reports", s1)
        s2 = self.text(rep, "critical")
        self.assertIn("OS command injection (CVSS 9.8)", s2)
        self.assertIn("gateway 4.2.1", s2)          # fixed version from NVD range
        self.assertIn("91.0% probability", s2)
        self.assertIn("unvetted GitHub", s2)
        s3 = self.text(rep, "exploitation")
        self.assertIn("December 12, 2026", s3)
        self.assertIn("Example Panda (G9999)", s3)
        self.assertIn("Defensive hunting", s3)
        s4 = self.text(rep, "industry")
        self.assertIn("Healthcare / medical imaging", s4)
        s5 = self.text(rep, "actors")
        self.assertIn("T1190", s5)
        s6 = self.text(rep, "remediation")
        self.assertIn("Isolate immediately", s6)
        self.assertIn("2026-11-22", track["editions"])

    def test_changes_next_day(self):
        rep1, track = self.compose()
        # next day: the EUVD CVE lands in KEV and gains a PoC
        r = self.recs[1]
        r["kev"] = {"dateAdded": "2026-11-23", "dueDate": "2026-12-14", "ransomware": "unknown", "requiredAction": None}
        r["pocs"]["count"] = 1
        self.write_catalog()
        b2 = dict(self.brief, edition="2026-11-23", cves=[],
                  window={"start": "2026-11-22T11:50:00+00:00", "end": "2026-11-23T11:50:00+00:00"})
        rep2, track2 = self.compose(track, brief=b2)
        s7 = self.text(rep2, "changes")
        self.assertIn("Added to CISA KEV on 2026-11-23", s7)
        self.assertIn("public exploit code now referenced", s7)
        self.assertIn("No significant new development established since November 22", s7)
        self.assertNotIn("CVE-2099-0002", rep2["prioritized"])  # tracked, not re-prioritized
        # refreshing the same edition is idempotent
        rep3, _ = self.compose(track2, brief=b2)
        self.assertEqual(rep3["sections"], rep2["sections"])

    def test_editorial_override(self):
        ed = {"reviewedBy": "M. Dera", "report": R.safe_report_editorial({
            "window": "Reporting window: November 21-22, 2026",
            "sections": {"summary": [{"type": "p", "text": "Analyst **summary**."}]},
            "references": [{"label": "Advisory", "url": "https://example.com/a"}]})}
        rep, _ = self.compose(editorial=ed)
        self.assertEqual(rep["sections"][0]["source"], "editorial")
        self.assertEqual(rep["sections"][1]["source"], "generated")
        self.assertEqual(rep["references"], [{"label": "Advisory", "url": "https://example.com/a"}])
        self.assertEqual(rep["prepared"], "Analyst-reviewed edition")

    def test_editorial_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            R.safe_report_editorial({"sections": {"bogus": [{"type": "p", "text": "x"}]}})
        with self.assertRaises(ValueError):
            R.safe_report_editorial({"sections": {"summary": [{"type": "table", "columns": ["a", "b"], "rows": [["x"]]}]}})
        with self.assertRaises(ValueError):
            R.safe_report_editorial({"sections": {}, "references": [{"label": "x", "url": "javascript:alert(1)"}]})

    def test_empty_day(self):
        for r in self.recs:
            r["published"] = "2026-08-01T00:00:00"
            r["exploitation"] = {"zeroDay": False, "inTheWild": False, "sources": []}
            r["kev"] = None
        self.write_catalog()
        rep, _ = self.compose(brief=dict(self.brief, cves=[]))
        self.assertEqual(R.validate_report(rep), [])
        self.assertIn("No CVE met ThreatWatch prioritization criteria", self.text(rep, "summary"))
        self.assertIn("No new CISA KEV additions were verified", self.text(rep, "exploitation"))

    def test_monthly_summary(self):
        doc = {"month": "2026-11", "complete": False, "metrics": [{"id": "vendors", "value": 1}, {"id": "ransomware", "value": 1},
               {"id": "epss90", "value": 1}],
               "events": [{"date": "2026-11-21", "cve": "CVE-2099-0001", "vendor": "ExampleCorp", "product": "Gateway",
                           "concern": "Gateway RCE", "ransomware": "known"}]}
        rep = R.compose_month(doc, R.Catalog(self.dir), None, NOW)
        self.assertEqual(R.validate_report(rep, R.M_SECTION_IDS), [])
        self.assertEqual(rep["dateLabel"], "November 2026")
        self.assertIn("month to date", rep["window"])
        self.assertIn("CVE-2099-0002", self.text(rep, "exploitation"))      # EUVD-only, in month
        self.assertIn("ExampleCorp", self.text(rep, "industry"))
        chron = self.text(rep, "chronology")
        self.assertIn("known ransomware use", chron)
        self.assertEqual(rep["footer"], "Enterprise Cyber Threat Intelligence | November 2026")


class ExploitationTextTests(unittest.TestCase):
    """Record text never confirms exploitation; negated wording is not a claim at all (CVE-2026-102769)."""

    def _item(self, text):
        r = rec("CVE-2099-0001", "Acme", "Widget", 9.8, "2026-11-20")
        r["description"] = text
        return R.Item("CVE-2099-0001", r, None, None, "itw")

    def test_negated_text_is_not_a_claim(self):
        i = self._item("A timing side channel leaks data. We have not seen evidence of exploitation in the wild.")
        self.assertFalse(i.text_itw)
        self.assertFalse(i.exploited)
        self.assertNotEqual(i.priority, "Emergency")
        self.assertEqual(i.exploitation_phrase(), "")

    def test_affirmative_text_is_unverified_only(self):
        i = self._item("This vulnerability was actively exploited against the service on 2026-11-23.")
        self.assertTrue(i.text_itw)
        self.assertFalse(i.exploited)
        self.assertNotEqual(i.priority, "Emergency")
        self.assertIn("unverified claim", i.exploitation_phrase())

    def test_other_negations(self):
        from tw.common import affirms
        for t in ("Fortinet is not aware of any exploitation in the wild.", "There is no indication it has been exploited.",
                  "It hasn't been exploited in the wild."):
            self.assertFalse(affirms(R.ITW_TEXT, t), t)
        self.assertTrue(affirms(R.ITW_TEXT, "No patch exists; the flaw is being actively exploited."))

    def test_kev_still_confirms(self):
        r = rec("CVE-2099-0002", "Acme", "Widget", 9.8, "2026-11-20",
                kev={"dateAdded": "2026-11-20", "dueDate": "2026-12-11", "ransomware": "unknown"})
        r["description"] = "We have not seen evidence of exploitation in the wild."
        i = R.Item("CVE-2099-0002", r, None, None, "kev")
        self.assertTrue(i.exploited)
        self.assertEqual(i.priority, "Emergency")


if __name__ == "__main__":
    unittest.main()


class WorldSectionTests(unittest.TestCase):
    """Section 8: critical/high Global Intelligence events from the last 24 hours."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        (self.dir / "cves").mkdir()
        (self.dir / "cves" / "index.json").write_text(json.dumps({"fields": FIELDS, "items": []}))
        self.gi = self.dir / "active-threats.json"
        self.brief = {"edition": "2026-11-22",
                      "window": {"start": "2026-11-21T11:50:00+00:00", "end": "2026-11-22T11:50:00+00:00"},
                      "executive": {"counts": {"kevTotal": 1790}}, "cves": [], "changes": []}

    def ev(self, gid, priority, upd, published=None, **kw):
        return {"id": gid, "title": kw.get("title", f"Event {gid} [x]"), "priority": priority, "status": "active",
                "countries": ["Cuba", "United States"], "ai_generated": True,
                "published_at": published or upd, "last_substantive_update": upd, **kw.get("extra", {})}

    def compose(self, records, demo=False):
        self.gi.write_text(json.dumps({"demo": demo, "records": records}))
        rep, _ = R.compose(self.brief, R.Catalog(self.dir, gi_threats=self.gi), {}, None, NOW)
        return rep

    def test_lists_recent_critical_and_high_only(self):
        rep = self.compose([
            self.ev("GI-2026-0001", "HIGH", "2026-11-22T09:00:00Z"),
            self.ev("GI-2026-0002", "CRITICAL", "2026-11-22T08:00:00Z", published="2026-11-21T20:00:00Z"),
            self.ev("GI-2026-0003", "MEDIUM", "2026-11-22T09:30:00Z"),
            self.ev("GI-2026-0004", "CRITICAL", "2026-11-20T09:00:00Z"),           # older than 24 h
            self.ev("GI-2026-0005", "CRITICAL", "2026-11-22T07:00:00Z", extra={"status": "resolved"}),
        ])
        self.assertEqual(R.validate_report(rep), [])
        self.assertEqual([s["id"] for s in rep["sections"]][-1], "world")
        sec = next(s for s in rep["sections"] if s["id"] == "world")
        self.assertEqual(sec["num"], 8)
        table = next(b for b in sec["blocks"] if b["type"] == "table")
        ids = [r[1].split("[")[-1].split("]")[0] for r in table["rows"]]
        self.assertEqual(ids, ["GI-2026-0002", "GI-2026-0001"])               # critical first
        self.assertTrue(table["rows"][0][3].startswith("Updated "))
        self.assertTrue(table["rows"][1][3].startswith("New "))
        self.assertIn(R.GI_ASSESSMENT + "GI-2026-0002", table["rows"][0][1])
        self.assertIn("Event GI-2026-0002 (x)", table["rows"][0][1])            # brackets neutralised
        self.assertIn("AI-generated", json.dumps(sec["blocks"]))
        summary = json.dumps(next(s for s in rep["sections"] if s["id"] == "summary")["blocks"])
        self.assertIn("Global security events", summary)
        self.assertIn("2 critical or high events", summary)

    def test_empty_or_missing_or_demo(self):
        for recs, demo in (([], False), ([self.ev("GI-2026-0001", "CRITICAL", "2026-11-22T09:00:00Z")], True)):
            rep = self.compose(recs, demo)
            self.assertEqual(R.validate_report(rep), [])
            self.assertIn("No critical or high global security events", self.text(rep))
        self.gi.unlink()
        rep, _ = R.compose(self.brief, R.Catalog(self.dir, gi_threats=self.gi), {}, None, NOW)
        self.assertIn("No critical or high global security events", self.text(rep))
        self.assertNotIn("Global security events", json.dumps(rep["sections"][0]["blocks"]))

    def text(self, rep):
        return json.dumps(next(s for s in rep["sections"] if s["id"] == "world")["blocks"])


class LegacyReportTests(unittest.TestCase):
    def test_seven_section_reports_still_validate(self):
        rep = {"title": R.TITLE, "dateLabel": "x", "window": "x", "sourceNote": "x", "references": [], "footer": "x",
               "sections": [{"id": sid, "num": i + 1, "title": t, "blocks": [{"type": "p", "text": "ok"}]}
                            for i, (sid, t) in enumerate(R.SECTIONS[:7])]}
        self.assertEqual(R.validate_report(rep), [])
        rep["sections"] = rep["sections"][:6]
        self.assertTrue(R.validate_report(rep))
