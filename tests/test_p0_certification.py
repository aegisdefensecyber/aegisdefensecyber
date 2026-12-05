"""Offline regression checks for the P0 release safeguards."""
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from tw.report import Item
from tw.catalog import _primary, build_record

class P0Regression(unittest.TestCase):
    def item(self, **record):
        return Item("CVE-2026-99999", record, None, None, "test")

    def test_negative_exploitation(self):
        self.assertFalse(self.item(description="We have not seen evidence of exploitation in the wild").exploited)

    def test_poc_is_not_exploitation(self):
        self.assertFalse(self.item(pocs={"count": 3}).exploited)

    def test_unknown_product_not_guessed(self):
        self.assertEqual(self.item(description="A vulnerability in Example Product").product, "CVE-2026-99999")

    def test_candidate_not_verified_fix(self):
        i = self.item(affected=[{"product":"example","versions":"< 2.0"}])
        self.assertIn("verify against vendor advisory", i.fixed_phrase())

    def test_unknown_fix(self):
        self.assertIn("unknown", self.item().fixed_phrase())

    def test_kev_confirms(self):
        self.assertTrue(self.item(kev={"dateAdded":"2026-11-28"}).exploited)

    def test_ambiguous_cpe_identity(self):
        self.assertEqual(_primary([{"vendor":"a","product":"x"}, {"vendor":"b","product":"y"}]), (None,None))

    def test_duplicate_cpe_identity(self):
        self.assertEqual(_primary([{"vendor":"a","product":"x"}]*3), ("A","X"))

    def test_publisher_not_product(self):
        r = build_record("CVE-2026-99999", None, None, [], {}, {}, {"vendor":"Publisher","product":"Bulletin"})
        self.assertIsNone(r["vendor"])
        self.assertEqual(r["productIdentity"]["status"], "unresolved")

class P0_05_PublicationControls(unittest.TestCase):
    """P0-05 Automated Editorial Quality Assurance and Publication Controls (docs/PUBLISHING.md).

    Guards against a repeat of the 1 Dec 2026 outage, when unapproved drafts on main stopped every update.
    """

    def setUp(self):
        import tempfile
        from tw import global_intel as G
        self.G = G
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.recs = self.root / "global-intelligence" / "editorial" / "records"
        self.recs.mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def rec(self, rid="GI-2026-0001", **k):
        r = {"id": rid, "record_type": "event", "publication_status": "published", "ai_generated": True,
             "title": "Event", "regions": ["Europe"], "countries": ["Testland"], "primary_category": "Military",
             "priority": "HIGH", "evidence_status": "Reported", "event_date": "2026-12-01",
             "published_at": "2026-12-01T12:00:00Z", "last_verified": "2026-12-01T12:00:00Z",
             "last_substantive_update": "2026-12-01T12:00:00Z", "trend": "Stable", "summary": "S.",
             "reported_claims": [{"text": "Claim.", "sources": [0], "attributed_to": "Officials"}],
             "impact_assessment": "I.", "priority_rationale": "R.", "monitoring_actions": ["Watch."],
             "sources": [{"publisher": "Pub", "title": "T", "published": "2026-12-01", "type": "news",
                          "url": "https://a.example/1", "accessed": "2026-12-01"}],
             "update_history": [{"date": "2026-12-01T12:00:00Z", "type": "published", "summary": "Published."}]}
        r.update(k)
        return r

    def put(self, r):
        import json
        (self.recs / f"{r['id']}.json").write_text(json.dumps(r))

    def test_P0_05_drafts_on_main_never_block_the_build(self):
        self.put(self.rec())
        self.put(self.rec("GI-2026-0002", publication_status="verification_pending"))
        out, errs = self.G.build(self.root, write=False, strict=True)
        self.assertEqual(errs, [])
        self.assertEqual(len(out["active-threats.json"]["records"]), 1)

    def test_P0_05_failing_record_is_quarantined_not_fatal(self):
        self.put(self.rec())
        self.put(self.rec("GI-2026-0002", priority="SEVERE"))
        q = []
        out, errs = self.G.build(self.root, write=False, quarantine=q)
        self.assertEqual(errs, [])
        self.assertEqual([r["id"] for r in out["active-threats.json"]["records"]], ["GI-2026-0001"])
        self.assertEqual([x["id"] for x in q], ["GI-2026-0002"])

    def test_P0_05_approval_optional_but_ai_disclosure_required(self):
        self.G.validate_record(self.rec())                       # HIGH priority, no human approval: allowed
        with self.assertRaisesRegex(self.G.RecordError, "ai_generated"):
            self.G.validate_record(self.rec(ai_generated=False))

    def test_P0_05_scheduled_runs_are_decoupled(self):
        tw = (ROOT / ".github/workflows/publish-threatwatch.yml").read_text()
        gi = (ROOT / ".github/workflows/global-intelligence.yml").read_text()
        self.assertIn("AEGIS_TEST_SCOPE: ${{ github.event_name == 'pull_request' && 'all' || 'code' }}", tw)
        self.assertIn("--scope ${{ github.event_name == 'pull_request' && 'all --strict' || 'threatwatch' }}", tw)
        self.assertIn("AEGIS_TEST_SCOPE: code", gi)
        self.assertLess(gi.index("scripts/autopublish_global.py"), gi.index("scripts/build_global.py"))
        self.assertNotIn("--strict", gi)                          # scheduled builds quarantine, never block

    def test_P0_05_pull_requests_validate_strictly(self):
        pr = (ROOT / ".github/workflows/global-intelligence-pr.yml").read_text()
        self.assertIn("name: Records pass validation", pr)
        self.assertIn("autopublish_global.py --dry-run --strict", pr)
        self.assertIn("build_global.py --check --strict", pr)

    def test_P0_05_twice_daily_eastern_schedule(self):
        import build_brief
        import slot_gate
        self.assertEqual([lab for _, lab in build_brief.SLOTS_ET], ["07:00", "19:00"])
        self.assertEqual(slot_gate.SLOTS, build_brief.SLOTS_ET)
        self.assertEqual(str(slot_gate.ET), "America/New_York")

    def test_P0_05_email_never_blocks_the_website(self):
        tw = (ROOT / ".github/workflows/publish-threatwatch.yml").read_text()
        commit = tw.index("name: Commit generated data")
        for step in ("name: Email the morning brief", "name: Email significant alerts"):
            i = tw.index(step)
            self.assertGreater(i, commit)                         # the website is committed first
            self.assertIn("continue-on-error: true", tw[i:tw.index("run:", i)])


if __name__ == "__main__":
    unittest.main()
