# P0 release acceptance

Run `python scripts/certify_p0.py` from the repository root. Existing PR CI also runs the regression suite and data validation. No new recurring workflow is required.

A green test run is not certification. Record the exact commit, CI result, original advisory evidence for each baseline CVE, and reviewer approval. P0-02 product correlation and P0-03 authoritative fixed-version extraction remain open; NVD boundaries are candidates only. P0-04 requires source provenance and derivative-source deduplication. P0-05 requires verified branch enforcement. P0-01 requires historical correction and regression verification.

## Approved scope deferrals
Business mailing address and Zoho operational testing are deferred at the owner's direction. Keep missing-address delivery blocking and unconfigured significant alerts disabled. Do not certify email delivery. Public website release is separate.

Do not merge until owner approval and technical acceptance evidence are recorded.
