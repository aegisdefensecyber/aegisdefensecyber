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

if __name__ == "__main__":
    unittest.main()
