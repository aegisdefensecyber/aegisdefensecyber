"""validate_data.py --scope: one product's problem must not block the other's workflows.

Regression for 30 Nov 2026, when an unapproved Global Intelligence draft merged to main (PR #16)
failed the shared validation step and stopped ThreatWatch publishing and advisory collection too.
"""
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import validate_data as V  # noqa: E402

GI_ERROR = ["global-intelligence: unreviewed draft records are on the published branch: GI-TEST"]
TW_ERROR = ["briefings/x.json: not human-reviewed"]


def run(scope, tw=(), gi=()):
    with mock.patch.object(V, "threatwatch_errors", return_value=list(tw)) as t, \
         mock.patch.object(V, "global_errors", return_value=list(gi)) as g, \
         redirect_stdout(io.StringIO()) as out:
        code = V.main([] if scope is None else ["--scope", scope])
    return code, t.called, g.called, out.getvalue()


class Scope(unittest.TestCase):
    def test_default_checks_everything(self):
        code, tw, gi, _ = run(None, gi=GI_ERROR)
        self.assertEqual(code, 1)
        self.assertTrue(tw and gi)

    def test_unapproved_draft_does_not_block_threatwatch(self):
        code, tw, gi, out = run("threatwatch", gi=GI_ERROR)
        self.assertEqual(code, 0)
        self.assertTrue(tw)
        self.assertFalse(gi)
        self.assertIn("OK", out)

    def test_global_scope_blocks_unapproved_draft(self):
        code, tw, gi, out = run("global", tw=TW_ERROR, gi=GI_ERROR)
        self.assertEqual(code, 1)
        self.assertFalse(tw)
        self.assertIn("GI-TEST", out)

    def test_threatwatch_errors_still_fail_threatwatch(self):
        self.assertEqual(run("threatwatch", tw=TW_ERROR)[0], 1)

    def test_unknown_scope_rejected(self):
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()), \
             mock.patch("sys.stderr", io.StringIO()):
            V.main(["--scope", "everything"])


if __name__ == "__main__":
    unittest.main()
