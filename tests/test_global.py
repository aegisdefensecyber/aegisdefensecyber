"""Editorial-integrity tests for the Global Threat Intelligence build."""
import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw import global_intel as G  # noqa: E402
import autopublish_global as A  # noqa: E402

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)


def base(**k):
    r = {
        "id": "GI-2026-0001", "record_type": "event", "publication_status": "published", "ai_generated": True,
        "title": "Test event", "regions": ["Europe"], "countries": ["Testland"], "primary_category": "Cybersecurity",
        "priority": "MODERATE", "evidence_status": "Reported", "event_date": "2026-11-20",
        "published_at": "2026-11-20T10:00:00Z", "last_verified": "2026-11-22T10:00:00Z",
        "last_substantive_update": "2026-11-20T10:00:00Z", "trend": "Stable", "summary": "Summary.",
        "reported_claims": [{"text": "A claim.", "sources": [0], "attributed_to": "Someone"}],
        "impact_assessment": "Impact.", "priority_rationale": "Why.", "monitoring_actions": ["Watch."],
        "sources": [{"publisher": "Pub A", "title": "T", "published": "2026-11-20", "url": "https://a.example/1",
                     "type": "news", "accessed": "2026-11-21"}],
        "update_history": [{"date": "2026-11-20T10:00:00Z", "type": "published", "summary": "First published."}],
    }
    r.update(k)
    return r


class RecordRules(unittest.TestCase):
    def test_valid_record(self):
        self.assertEqual(G.validate_record(base())["id"], "GI-2026-0001")

    def test_human_approval_is_optional(self):
        G.validate_record(base(priority="HIGH"))
        G.validate_record(base(priority="HIGH", approved_by="Editor", approved_at="2026-11-21T10:00:00Z"))
        with self.assertRaisesRegex(G.RecordError, "go together"):
            G.validate_record(base(approved_by="Editor"))

    def test_unreviewed_publication_must_disclose_ai(self):
        with self.assertRaisesRegex(G.RecordError, "ai_generated"):
            G.validate_record(base(ai_generated=False))
        # a human-reviewed record need not be AI-generated; a draft is not checked until it publishes
        G.validate_record(base(ai_generated=False, approved_by="Editor", approved_at="2026-11-21T10:00:00Z"))
        G.validate_record(base(ai_generated=False, publication_status="verification_pending"))

    def test_automated_records_keep_facts_and_claims_apart(self):
        two = base()["sources"] + [dict(base()["sources"][0], publisher="Pub B", url="https://b.example/1")]
        wire = base()["sources"] + [dict(base()["sources"][0], publisher="Pub B", url="https://b.example/1",
                                         syndicated_from="Pub A")]
        with self.assertRaisesRegex(G.RecordError, "two independent sources"):
            G.validate_record(base(sources=two, confirmed_facts=[{"text": "Fact.", "sources": [0]}]))
        with self.assertRaisesRegex(G.RecordError, "two independent sources"):
            G.validate_record(base(sources=wire, confirmed_facts=[{"text": "Fact.", "sources": [0, 1]}]))
        G.validate_record(base(sources=two, confirmed_facts=[{"text": "Fact.", "sources": [0, 1]}]))
        with self.assertRaisesRegex(G.RecordError, "attributed_to"):
            G.validate_record(base(reported_claims=[{"text": "A claim.", "sources": [0]}]))

    def test_confirmed_needs_two_independent_sources(self):
        rec = base(evidence_status="Confirmed", approved_by="E", approved_at="2026-11-21T10:00:00Z",
                   confirmed_facts=[{"text": "Fact.", "sources": [0, 1]}])
        syndicated = dict(rec["sources"][0], publisher="Pub B", url="https://b.example/1", syndicated_from="Pub A")
        with self.assertRaisesRegex(G.RecordError, "independent"):
            G.validate_record(dict(rec, sources=rec["sources"] + [syndicated]))
        independent = dict(rec["sources"][0], publisher="Pub B", url="https://b.example/1")
        G.validate_record(dict(rec, sources=rec["sources"] + [independent]))

    def test_claims_must_cite_sources(self):
        with self.assertRaisesRegex(G.RecordError, "cite source"):
            G.validate_record(base(reported_claims=[{"text": "x", "sources": [5]}]))

    def test_rejects_unsafe_links_and_bad_enums(self):
        bad = base()
        bad["sources"][0]["url"] = "javascript:alert(1)"
        with self.assertRaisesRegex(G.RecordError, "https"):
            G.validate_record(bad)
        with self.assertRaisesRegex(G.RecordError, "priority"):
            G.validate_record(base(priority="SEVERE"))
        with self.assertRaisesRegex(G.RecordError, "regions"):
            G.validate_record(base(regions=["Mars"]))

    def test_demo_ids(self):
        with self.assertRaisesRegex(G.RecordError, "demonstration"):
            G.validate_record(base(demo=True))
        G.validate_record(base(id="GI-DEMO-2026-001", demo=True))

    def test_signal_keeps_observation_and_interpretation(self):
        with self.assertRaisesRegex(G.RecordError, "observed_action"):
            G.validate_record(base(record_type="signal"))
        G.validate_record(base(record_type="signal", observed_action="Guidance issued.", interpretation="Routine."))


class BuildRules(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.recs = self.root / "global-intelligence" / "editorial" / "records"
        self.recs.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.root)

    def put(self, rec):
        (self.recs / f"{rec['id']}.json").write_text(json.dumps(rec))

    def test_build_outputs_and_drafts_hidden(self):
        self.put(base())
        self.put(base(id="GI-2026-0002", publication_status="verification_pending"))
        out, errs = G.build(self.root, NOW, allow_drafts=True)
        self.assertEqual(errs, [])
        self.assertEqual([r["id"] for r in out["active-threats.json"]["records"]], ["GI-2026-0001"])
        self.assertEqual(out["last-updated.json"]["pending_review"], 1)
        self.assertEqual(out["executive-summary.json"]["counts"]["active"], 1)
        self.assertTrue((self.root / "global-intelligence" / "data" / "last-updated.json").exists())

    def test_history_is_append_only(self):
        rec = base()
        self.put(rec)
        self.assertEqual(G.build(self.root, NOW)[1], [])
        edited = copy.deepcopy(rec)
        edited["update_history"][0]["summary"] = "Rewritten."
        self.put(edited)
        _, errs = G.build(self.root, NOW, write=False, strict=True)
        self.assertTrue(any("changed or removed" in e for e in errs))
        # priority change without a history entry is rejected; with one it passes
        changed = copy.deepcopy(rec)
        changed.update(priority="LOW")
        self.put(changed)
        self.assertTrue(any("without a new update_history" in e
                            for e in G.build(self.root, NOW, write=False, strict=True)[1]))
        changed["update_history"].append({"date": "2026-11-22T10:00:00Z", "type": "priority", "summary": "Lowered."})
        changed["last_substantive_update"] = "2026-11-22T10:00:00Z"
        self.put(changed)
        self.assertEqual(G.build(self.root, NOW, strict=True)[1], [])

    def test_published_record_cannot_vanish(self):
        self.put(base())
        G.build(self.root, NOW)
        (self.recs / "GI-2026-0001.json").unlink()
        self.assertTrue(any("removed" in e for e in G.build(self.root, NOW, write=False, strict=True)[1]))
        # scheduled build: the last good public version stays live and the build still succeeds
        q = []
        out, errs = G.build(self.root, NOW, write=False, quarantine=q)
        self.assertEqual(errs, [])
        self.assertEqual([r["id"] for r in out["active-threats.json"]["records"]], ["GI-2026-0001"])
        self.assertTrue(q[0]["kept_last_good"])

    def test_bad_record_is_quarantined_not_fatal(self):
        self.put(base())
        G.build(self.root, NOW)
        broken = base(summary="Updated summary.")
        broken["sources"][0]["url"] = "http://insecure.example/"
        self.put(broken)                                            # a later bad edit to a public record
        self.put(base(id="GI-2026-0002", title="Second event"))     # an unrelated good record
        self.put(base(id="GI-2026-0003", priority="SEVERE"))        # a new bad record
        q = []
        out, errs = G.build(self.root, NOW, write=False, quarantine=q)
        self.assertEqual(errs, [])
        live = {r["id"]: r for r in out["active-threats.json"]["records"]}
        self.assertEqual(set(live), {"GI-2026-0001", "GI-2026-0002"})
        self.assertEqual(live["GI-2026-0001"]["summary"], "Summary.")    # last known good, not the bad edit
        self.assertEqual({x["id"]: x["kept_last_good"] for x in q}, {"GI-2026-0001": True, "GI-2026-0003": False})
        self.assertEqual(out["last-updated.json"]["quarantined"], 2)

    def test_demo_and_live_never_mix(self):
        self.put(base())
        self.put(base(id="GI-DEMO-2026-001", demo=True))
        self.assertTrue(any("demonstration" in e for e in G.build(self.root, NOW)[1]))

    def test_resolved_goes_to_history(self):
        rec = base(trend="Resolved")
        rec["update_history"].append({"date": "2026-11-21T10:00:00Z", "type": "resolved", "summary": "Resolved."})
        self.put(rec)
        out, errs = G.build(self.root, NOW)
        self.assertEqual(errs, [])
        self.assertEqual(len(out["historical-threats.json"]["records"]), 1)
        self.assertEqual(out["active-threats.json"]["records"], [])

    def test_drafts_are_not_public_and_do_not_block(self):
        self.put(base())
        self.put(base(id="GI-2026-0002", publication_status="verification_pending"))
        out, errs = G.build(self.root, NOW, write=False, strict=True)
        self.assertEqual(errs, [])
        self.assertEqual([r["id"] for r in out["active-threats.json"]["records"]], ["GI-2026-0001"])

    def test_public_records_disclose_review_mode(self):
        self.put(base())
        self.put(base(id="GI-2026-0002", approved_by="Editor", approved_at="2026-11-21T10:00:00Z"))
        out, _ = G.build(self.root, NOW, write=False)
        modes = {r["id"]: (r["review_mode"], r["ai_generated"]) for r in out["active-threats.json"]["records"]}
        self.assertEqual(modes, {"GI-2026-0001": ("automated", True), "GI-2026-0002": ("editor", True)})

    def put_registry(self, sources):
        (self.recs.parent / "sources.json").write_text(json.dumps({"schemaVersion": 1, "sources": sources}))

    def reg(self, **k):
        s = {"id": "comment-site", "name": "Comment", "publisher": "Comment", "role": "perspective", "type": "news",
             "region": "Global", "url": "https://comment.example/", "feed": None,
             "match": ["https://www.comment.example/opinion/"]}
        s.update(k)
        return s

    def test_perspective_source_only_in_perspectives(self):
        self.put_registry([self.reg()])
        src = {"publisher": "Comment", "title": "Op-ed", "published": "2026-11-20", "type": "news",
               "url": "https://comment.example/opinion/1", "accessed": "2026-11-21"}
        self.put(base(sources=[src]))
        _, errs = G.build(self.root, NOW, write=False, strict=True)
        self.assertTrue(any("commentary source" in e for e in errs), errs)
        ok = base(sources=[base()["sources"][0], src],
                  international_perspectives=[{"text": "A view.", "sources": [1], "attributed_to": "Columnist"}])
        self.put(ok)
        _, errs = G.build(self.root, NOW, write=False, strict=True)
        self.assertFalse(any("commentary source" in e for e in errs), errs)

    def test_ground_and_regional_sections(self):
        for field in ("ground_realities", "regional_consequences"):
            rec = G.validate_record(base(**{field: [{"text": "Seen.", "sources": [0], "attributed_to": "Residents"}]}))
            self.assertEqual(rec[field][0]["attributed_to"], "Residents")
            with self.assertRaisesRegex(G.RecordError, field + " entry needs attributed_to"):
                G.validate_record(base(**{field: [{"text": "Seen.", "sources": [0]}]}))
            self.assertEqual(G.validate_record(base())[field], [])   # optional: older records stay valid

    def test_update_links_need_background_and_are_two_way(self):
        upd = [{"id": "GI-2026-0001", "relationship": "update_of", "note": "Ceasefire talks resumed."}]
        with self.assertRaisesRegex(G.RecordError, "needs a background section"):
            G.validate_record(base(id="GI-2026-0002", related_records=upd))
        with self.assertRaisesRegex(G.RecordError, "related to itself"):
            G.validate_record(base(related_records=[{"id": "GI-2026-0001", "relationship": "related"}]))
        with self.assertRaisesRegex(G.RecordError, "relationship"):
            G.validate_record(base(id="GI-2026-0002", background="B.",
                                   related_records=[{"id": "GI-2026-0001", "relationship": "parent"}]))
        self.put(base(title="Original event"))
        self.put(base(id="GI-2026-0002", title="New development", background="What happened before.",
                      related_records=upd + [{"id": "GI-2026-0099", "relationship": "related"}]))
        out, errs = G.build(self.root, NOW, write=False, strict=True)
        self.assertEqual(errs, [])
        recs = {r["id"]: r for r in out["active-threats.json"]["records"]}
        new, old = recs["GI-2026-0002"], recs["GI-2026-0001"]
        # a link to a record that is not public is dropped, not fatal
        self.assertEqual([(x["id"], x["relationship"], x["title"]) for x in new["related_records"]],
                         [("GI-2026-0001", "update_of", "Original event")])
        self.assertEqual(new["background"], "What happened before.")
        # the earlier record points forward to the update without being edited
        self.assertEqual([(x["id"], x["relationship"]) for x in old["related_records"]], [("GI-2026-0002", "updated_by")])
        self.assertEqual(old["background"], "")

    def test_registry_tiers(self):
        self.put(base())
        self.put_registry([self.reg(role="reporting", tier="discovered", last_checked="2026-11-22T10:00:00Z"),
                           self.reg(id="core-site", role="reporting")])
        _, errs = G.build(self.root, NOW, write=False)
        self.assertEqual(errs, [])
        self.put_registry([self.reg(role="reporting", tier="maybe", last_checked="yesterday")])
        _, errs = G.build(self.root, NOW, write=False)
        self.assertTrue(any("tier must be" in e for e in errs), errs)
        self.assertTrue(any("last_checked" in e for e in errs), errs)

    def test_registry_is_validated(self):
        self.put_registry([self.reg(role="opinion", url="http://x.example/")])
        self.put(base())
        _, errs = G.build(self.root, NOW, write=False)
        self.assertTrue(any("role must be" in e for e in errs))
        self.assertTrue(any("url must be https" in e for e in errs))

    # Scheduled workflows set AEGIS_TEST_SCOPE=code: they check the committed data themselves (with
    # quarantine), so one bad record can never stop an unrelated product from publishing.
    @unittest.skipIf(os.environ.get("AEGIS_TEST_SCOPE") == "code", "data checks run in the build step")
    def test_repository_records_build(self):
        _, errs = G.build(ROOT, NOW, write=False, strict=True)
        self.assertEqual(errs, [])


class AutoPublish(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.recs = self.root / "global-intelligence" / "editorial" / "records"
        self.recs.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.root)

    def put(self, rec):
        (self.recs / f"{rec['id']}.json").write_text(json.dumps(rec))

    def load(self, rid):
        return json.loads((self.recs / f"{rid}.json").read_text())

    def test_valid_drafts_publish_and_failing_drafts_are_quarantined(self):
        draft = base(id="GI-2026-0002", publication_status="verification_pending", priority="HIGH")
        draft["update_history"][0]["summary"] = "Draft created for editorial review (not published)"
        self.put(base())
        self.put(draft)
        self.put(base(id="GI-2026-0003", publication_status="verification_pending", ai_generated=False))
        published, quarantined, errs = A.run(self.root, NOW)
        self.assertEqual((published, errs), (["GI-2026-0002"], []))
        self.assertEqual([q["id"] for q in quarantined], ["GI-2026-0003"])
        rec = self.load("GI-2026-0002")
        self.assertEqual(rec["publication_status"], "published")
        self.assertEqual(rec["published_at"], "2026-11-23T12:00:00Z")
        self.assertIn("after passing quality validation", rec["update_history"][0]["summary"])
        self.assertNotIn("approved_by", rec)
        self.assertEqual(self.load("GI-2026-0003")["publication_status"], "verification_pending")  # untouched
        out, errs = G.build(self.root, NOW, write=False, strict=True)
        self.assertEqual(errs, [])
        self.assertEqual(len(out["active-threats.json"]["records"]), 2)

    def test_dry_run_changes_nothing(self):
        self.put(base(publication_status="verification_pending"))
        published, _, _ = A.run(self.root, NOW, dry_run=True)
        self.assertEqual(published, ["GI-2026-0001"])
        self.assertEqual(self.load("GI-2026-0001")["publication_status"], "verification_pending")

    def test_recorded_human_approval_is_kept(self):
        self.put(base(publication_status="approved", approved_by="Editor", approved_at="2026-11-22T10:00:00Z"))
        A.run(self.root, NOW)
        rec = self.load("GI-2026-0001")
        self.assertEqual(rec["approved_by"], "Editor")
        self.assertIn("Published after passing quality validation", rec["update_history"][0]["summary"])


if __name__ == "__main__":
    unittest.main()
