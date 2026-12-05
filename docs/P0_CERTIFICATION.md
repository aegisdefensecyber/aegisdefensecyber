# P0 release acceptance

Run `python scripts/certify_p0.py` from the repository root. Existing PR CI also runs the regression suite and data validation. No new recurring workflow is required.

A green test run is not certification. Record the exact commit, CI result, original advisory evidence for each baseline CVE, and reviewer approval. P0-02 product correlation and P0-03 authoritative fixed-version extraction remain open; NVD boundaries are candidates only. P0-04 requires source provenance and derivative-source deduplication. P0-05 is redefined (2 Dec 2026) as Automated Editorial Quality Assurance and Publication Controls; see below. P0-01 requires historical correction and regression verification.

## P0-05: Automated Editorial Quality Assurance and Publication Controls
Redefined on 2 Dec 2026 by the owner's *Automated publishing and update recommendations*. It replaces "verified
branch enforcement" of mandatory human approval. Full rules are in docs/PUBLISHING.md. The other five P0
requirements are unchanged.

It exists to prevent a repeat of the 1 Dec 2026 outage. In that outage, two unapproved Global Intelligence drafts
merged to main stopped both Global Intelligence and ThreatWatch publishing for more than a day. Acceptance
criteria, each covered by an offline check in `tests/test_p0_certification.py` (`P0_05*`):
1. AI-generated assessments publish automatically after validation. Human editorial approval is optional.
2. AI-generated content is disclosed. Records published without a reviewer must carry `ai_generated: true`, and
   automated briefings must disclose AI drafting in `draftedBy`.
3. Source attribution and fact/assessment separation are enforced. Every claim cites sources, every confirmed
   fact in an unreviewed record has two independent sources, and every attributed claim names its source.
4. A record that fails validation is quarantined. It is withheld, or keeps its last good public version, and
   never blocks unrelated records or the other product. Drafts on main never block a build.
5. Scheduled runs test code only and validate only their own product's data. Pull requests run every test and
   strict data validation.
6. Updates run at 7:00 AM and 7:00 PM America/New_York.
7. Failed publication attempts produce actionable logs: warning annotations naming the record file, and a step
   summary with the fix.
Manual evidence for certification: the "Records pass validation" check is required on `main`, plus one
scheduled 7:00 AM and one 7:00 PM run with their logs.

## Approved scope deferrals
Business mailing address and Zoho operational testing are deferred at the owner's direction. Keep missing-address delivery blocking and unconfigured significant alerts disabled. Do not certify email delivery. Public website release is separate.

Do not merge until owner approval and technical acceptance evidence are recorded.
