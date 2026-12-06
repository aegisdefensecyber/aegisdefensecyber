import json
import os
import sys
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw.cyber_events import EventError, build_cyber_events, validate_event  # noqa: E402

GOOD = {
    "id": "CE-2026-0001", "date": "2026-11-12", "title": "Example outage", "summary": "Service was down for hours.",
    "status": "confirmed", "status_basis": "Provider statement", "type": "Outage", "sector": "Technology & cloud",
    "region": "US", "countries": ["United States"], "actor": None,
    "sources": [{"publisher": "Example", "title": "Outage", "url": "https://example.com/a"}],
}
TODAY = date(2026, 12, 6)


class Validate(unittest.TestCase):
    def test_good(self):
        self.assertEqual(validate_event(GOOD, TODAY)["status"], "confirmed")

    def test_rejects(self):
        for k, v in [("status", "maybe"), ("region", "EU"), ("date", "2026-13-01"), ("id", "X-1"),
                     ("sources", [{"publisher": "a", "title": "b", "url": "http://x"}]), ("summary", "<b>x</b>"),
                     ("countries", [])]:
            with self.subTest(field=k), self.assertRaises(EventError):
                validate_event({**GOOD, k: v}, TODAY)

    def test_claimed_actor_needs_basis(self):
        with self.assertRaises(EventError):
            validate_event({**GOOD, "actor": "Group (claimed)"}, TODAY)
        validate_event({**GOOD, "actor": "Group (claimed)", "status_basis": "Company statement; actor claimed"}, TODAY)


class Build(unittest.TestCase):
    def test_quarantine_keeps_others(self):
        with tempfile.TemporaryDirectory() as d:
            ed = Path(d) / "global-intelligence" / "editorial"
            ed.mkdir(parents=True)
            bad = {**GOOD, "id": "CE-2026-0002", "status": "rumour"}
            (ed / "cyber-events.json").write_text(json.dumps({"events": [GOOD, bad, GOOD]}))
            q = []
            out = build_cyber_events(Path(d), datetime(2026, 12, 6, tzinfo=timezone.utc), q)
            self.assertEqual([e["id"] for e in out["events"]], ["CE-2026-0001"])
            self.assertEqual(len(q), 2)  # invalid status + duplicate id

    def test_future_events_held_not_quarantined(self):
        with tempfile.TemporaryDirectory() as d:
            ed = Path(d) / "global-intelligence" / "editorial"
            ed.mkdir(parents=True)
            (ed / "cyber-events.json").write_text(json.dumps({"events": [GOOD]}))
            q = []
            out = build_cyber_events(Path(d), datetime(2026, 11, 1, tzinfo=timezone.utc), q)
            self.assertEqual((out["events"], q), ([], []))


@unittest.skipIf(os.environ.get("AEGIS_TEST_SCOPE") == "code", "repository data is validated by the build")
class RepoData(unittest.TestCase):
    def test_committed_log_is_valid(self):
        q = []
        build_cyber_events(ROOT, datetime(2026, 12, 31, tzinfo=timezone.utc), q)
        self.assertEqual(q, [])


if __name__ == "__main__":
    unittest.main()
