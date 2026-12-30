"""Analyst-review pull request body and the daily PDF (scripts/open_review_pr.py, scripts/build_brief_pdf.py)."""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import open_review_pr as PR  # noqa: E402

BRIEF = {
    "edition": "2026-12-31",
    "executive": {"counts": {"kevAdded": 2}},
    "report": {
        "version": 2, "title": ["DAILY ENTERPRISE CYBERSECURITY", "THREAT INTELLIGENCE BRIEF"],
        "dateLabel": "Thursday, December 31, 2026", "window": "Reporting window: December 30-31, 2026",
        "prepared": "Automated edition", "sourceNote": "Public sources.", "footer": "f", "prioritized": ["CVE-2099-1"],
        "sections": [
            {"id": "summary", "num": 1, "title": "Executive Summary", "blocks": [
                {"type": "p", "text": "**Overall assessment: Elevated.** Text with a | pipe."},
                {"type": "table", "columns": ["Decision", "Implication"], "rows": [["Patch | now", "Within 24 hours"]]}]},
            {"id": "confidence", "num": 6, "title": "Intelligence Confidence", "blocks": [
                {"type": "p", "text": "See [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) → done."}]}],
        "references": [{"label": "NVD", "url": "https://nvd.nist.gov/"}, {"label": "bad", "url": "javascript:x"}],
    },
}


class ReviewBodyTests(unittest.TestCase):
    def test_title_and_body(self):
        title, body = PR.build_body(BRIEF, "o/r", "brief-review/2026-12-31-0700", "07:00")
        self.assertEqual(title, "Review: daily assessment 2026-12-31 (7:00 AM ET)")
        self.assertIn("Merge this pull request to approve and publish it", body)
        self.assertIn("https://github.com/o/r/blob/brief-review/2026-12-31-0700/threatwatch/pdf/2026-12-31.pdf", body)
        self.assertIn("### 1. Executive Summary", body)
        self.assertIn("| Patch \\| now | Within 24 hours |", body)    # pipes escaped inside tables
        self.assertIn("- [NVD](https://nvd.nist.gov/)", body)
        self.assertNotIn("javascript:", body)
        self.assertIn("2 new KEV additions", body)

    def test_long_report_is_cut_with_pdf_link(self):
        big = dict(BRIEF, report=dict(BRIEF["report"], sections=[
            {"id": "s", "num": 1, "title": "Long", "blocks": [{"type": "p", "text": "x" * 900}] * 120}]))
        _, body = PR.build_body(big, "o/r", "brief-review/x", "19:00")
        self.assertLessEqual(len(body), PR.BODY_LIMIT)
        self.assertIn("the rest of the assessment is in the [PDF]", body)


@unittest.skipUnless(importlib.util.find_spec("reportlab"), "reportlab not installed")
class PdfTests(unittest.TestCase):
    def test_pdf_renders(self):
        import build_brief_pdf as P
        out = Path(tempfile.mkdtemp()) / "x.pdf"
        P.build(BRIEF, out)
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertGreater(len(data), 2000)
        self.assertIn("<b>Overall assessment: Elevated.</b>", P.rich("**Overall assessment: Elevated.**"))
        self.assertIn('<link href="https://a.example/x"', P.rich("[a](https://a.example/x)"))
        self.assertNotIn("<script>", P.rich("<script>"))


if __name__ == "__main__":
    unittest.main()
