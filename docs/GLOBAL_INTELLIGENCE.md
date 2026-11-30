# AEGIS Global Threat Intelligence — editorial runbook

Public pages: `global-intelligence/index.html` (dashboard) and `global-intelligence/assessment.html?id=…`.
Spec: *AEGIS Global Threat Intelligence Dashboard — Feature Development Specification v1.0* (Phases 1–2 built).

## How data flows
`global-intelligence/editorial/records/<ID>.json` (one file per event, edited by analysts)
→ `python scripts/build_global.py` (validates every editorial rule; any error blocks the build and leaves
the published data unchanged)
→ `global-intelligence/data/*.json` (generated; never edit by hand) → static dashboard.

The workflow `.github/workflows/global-intelligence.yml` runs the build four times a day (7:00 AM, 12:00 PM, 5:00 PM, 10:00 PM ET) and whenever a
record changes. The dashboard says "not real-time" and shows collection time vs. last editorial verification.

## Workflow states (`publication_status`)
`collected → analyzed → verification_pending → approved → published → updated → archived`.
Only `published`, `updated` and `archived` appear publicly. Drafts never do.

## Rules the build enforces
- Required fields per spec §11; enums for region, category, priority, evidence, trend, source type.
- Every claim (`confirmed_facts`, `reported_claims`, `international_perspectives`) cites source numbers.
- **Confirmed** evidence needs ≥ 2 independent sources. Mark republished copies with `syndicated_from`; they
  count once. **Critical/High** priority or **Confirmed** evidence needs `approved_by` + `approved_at`.
- Signals (`record_type: "signal"`) need `observed_action` and `interpretation`, shown separately.
- `update_history` is append-only. A change to priority, evidence status or trend needs a new history entry
  (`priority`, `evidence_status`, `trend`, `correction` or `resolved`). `published_at` never changes.
  A published record can't be deleted. Set `publication_status: "archived"` instead.
- Links must be https. All text is rendered as plain text (no HTML).
- Demonstration records (`GI-DEMO-…`, `demo: true`) can never be published alongside live records.

## Source registry (monitoring list)
`global-intelligence/editorial/sources.json` lists the outlets analysts monitor when collecting and drafting
records: BBC World, Al Jazeera News and Opinion, Double Down News, Eagle News (Philippines), Africanews, CMC and
Caribbean360, CoinDesk and The Block, Reuters, AP, France 24 and DW. Feed collection (Phase 3) is not built, so
this list guides drafting. Nothing ingests it automatically yet.
- `role: "reporting"` sources may support confirmed facts and reported claims (subject to the usual rules).
- `role: "perspective"` sources (Al Jazeera Opinion, Double Down News) are commentary. The build rejects any
  record that cites them, by `match` URL prefix, in `confirmed_facts` or `reported_claims`. Cite them only in
  `international_perspectives`, attributed to the author or speaker.
- `state_affiliated: true` in the registry is a reminder to set `state_affiliated` on the record's source entry.
- Wire copy republished by a listed outlet still needs `syndicated_from`. Being listed does not make a source
  independent.
- `feed_verified: false` means the feed address has not been confirmed by fetching it.

## Draft review flow (since 28 Nov 2026)
Everything on `main` is served publicly by GitHub Pages, so **drafts never go to main**.
1. The "AEGIS Global Intelligence source scan" scheduled task writes drafts (`publication_status:
   "verification_pending"`; `published_at` and the history entry are reset by approve_global.py on approval)
   on a new branch `gi-drafts/<YYYYMMDD-HHMM>`, runs
   `scripts/review_global.py` there, and opens a pull request into `main` with the review pack.
2. Review each draft against its sources. On the PR branch, delete rejected drafts and run
   `python scripts/approve_global.py --editor "Your Name" <ids>` for the approved ones (one by one).
3. Merge the PR once its **"Global Intelligence review gate / Every draft approved"** check is green.
   That check (`.github/workflows/global-intelligence-pr.yml`) fails while any draft on the branch is
   unapproved. **Merging is not approval**: approve on the branch first. Make the check required in the
   `main` branch protection rule so GitHub refuses the merge while it is red.

If an unapproved draft does reach `main`, only the Global Intelligence build stops (published data stays as
it was). ThreatWatch publishing and advisory collection validate only their own data
(`validate_data.py --scope threatwatch`), so they keep running. Fix it by approving or deleting the draft on
`main`. (On 30 Nov 2026, before this split, PR #16 merged draft GI-2026-0029 unapproved and every workflow
was blocked from 02:16 to 21:27 UTC, including the 07:00 ET edition.)
The 8 drafts written before this change (GI-2026-0014 to 0021) are on branch `gi-drafts/20261128-backlog`.

## Going live
1. Write the first real records as `GI-2026-0001.json` etc. (copy a demo file for the structure).
2. Set every demo record's `publication_status` to `archived`, or delete the demo files *before* the first live
   build (demo records may be removed; live ones may not).
3. Run `python scripts/build_global.py` and commit both the records and `global-intelligence/data/`.

## Phases not built yet (spec §12)
3 Collection (source registry, feeds, scheduled ingestion, dedup, independence checks) · 4 Verification
(claim extraction, preliminary priorities, approval queue) · 5 World map / timeline charts · 6 email digest.
Collected material must be treated as untrusted input, including when passed to AI agents.
