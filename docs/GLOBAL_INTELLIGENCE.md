# AEGIS Global Threat Intelligence — editorial runbook

Public pages: `global-intelligence/index.html` (dashboard) and `global-intelligence/assessment.html?id=…`.
Spec: *AEGIS Global Threat Intelligence Dashboard — Feature Development Specification v1.0* (Phases 1–2 built).

## How data flows
`global-intelligence/editorial/records/<ID>.json` (one file per event, edited by analysts)
→ `python scripts/autopublish_global.py` (publishes drafts that pass automated quality validation)
→ `python scripts/build_global.py` (validates every editorial rule; a failing record is quarantined and the
rest publish; only a repository-wide fault blocks the build and leaves the published data unchanged)
→ `global-intelligence/data/*.json` (generated; never edit by hand) → static dashboard.

The workflow `.github/workflows/global-intelligence.yml` runs the build twice a day (7:00 AM and 7:00 PM ET; see
docs/PUBLISHING.md) and whenever a
record changes. The dashboard says "not real-time" and shows collection time vs. last editorial verification.

## Workflow states (`publication_status`)
`collected → analyzed → verification_pending → approved → published → updated → archived`.
Only `published`, `updated` and `archived` appear publicly. Drafts never do.

## Rules the build enforces
- Required fields per spec §11; enums for region, category, priority, evidence, trend, source type.
- Every claim (`confirmed_facts`, `reported_claims`, `international_perspectives`, `ground_realities`,
  `regional_consequences`) cites source numbers.
- **Confirmed** evidence needs ≥ 2 independent sources. Mark republished copies with `syndicated_from`; they
  count once. Human approval (`approved_by` + `approved_at`) is optional. A record published without it must
  set `ai_generated: true`, cite ≥ 2 independent sources for every confirmed fact, and name the source of every
  reported claim and perspective (`attributed_to`).
- Signals (`record_type: "signal"`) need `observed_action` and `interpretation`, shown separately.
- `update_history` is append-only. A change to priority, evidence status or trend needs a new history entry
  (`priority`, `evidence_status`, `trend`, `correction` or `resolved`). `published_at` never changes.
  A published record can't be deleted. Set `publication_status: "archived"` instead.
- Links must be https. All text is rendered as plain text (no HTML).
- Demonstration records (`GI-DEMO-…`, `demo: true`) can never be published alongside live records.

## Updates to earlier events (`background`, `related_records`)
When the source scan finds a material new development of an event AEGIS already covers, it does both:
1. **Writes a new record for the development** with `related_records: [{"id": "<earlier id>", "relationship":
   "update_of", "note": "..."}]` and a `background` section (what happened before, in AEGIS's own words, citing
   source numbers where it restates facts). The build rejects an `update_of` record without `background`.
2. **Updates the earlier record in place**: appends a `substantive` history entry naming the new record (plus a
   `priority`, `trend` or `evidence_status` entry if those change), refreshes `last_verified` and
   `last_substantive_update`, sets `publication_status: "updated"` and appends (never reorders) any new sources.
The build makes links two-way: the earlier record automatically gets an `updated_by` link to the new one, and
links to records that are not public are dropped. The assessment page shows an "Update to an earlier event" or
"There are later developments" notice, a **Background and Linked Events** section, and the dashboard shows
"Update to GI-…" under the title. `relationship: "related"` links events that are connected but not a
continuation.

## World coverage: non-Western sources, ground realities, regional consequences
For every new **Geopolitical** or **Humanitarian** event rated HIGH or CRITICAL, the drafter should:
- open at least two outlets based outside North America, Europe, Australia and New Zealand, including one from the
  affected country or region where one can be opened;
- fill `international_perspectives` with the positions of the parties involved and of other regions, including
  those that support the action as well as those that oppose it;
- fill `ground_realities` (what residents and local reporters describe) and `regional_consequences` (effects on
  neighbouring countries: travel, trade, energy, displacement, diplomacy). Same format as the other claims: text,
  source numbers and `attributed_to`. Both are optional: leave them out if no source supports them, never guess.
No outlet is neutral. State-run media (`state_affiliated: true`) are cited for what their government says. Do not
count two state-run outlets of the same country as independent, and do not confirm a fact on state media alone.
Write in AEGIS's own words; do not copy article text.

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
- `tier: "core"` sources are checked on every source scan. `tier: "discovered"` sources are outlets a published
  record cited that were not yet listed: 320 were added from existing records on 31 Dec 2026, and the scan adds
  new ones itself (`added`, `added_by`, `times_cited`). Discovered sources are checked in rotation, oldest
  `last_checked` first. Being added is not an endorsement; aggregators carry a note to cite the original outlet.

## Automated publishing (since 2 Dec 2026)
Replaces the mandatory draft review flow of 28 Nov 2026. Full rules: docs/PUBLISHING.md.
1. The "AEGIS Global Intelligence source scan" scheduled task writes new records as drafts
   (`publication_status: "verification_pending"`, `ai_generated: true`). They can go straight to `main`.
2. On the next run, the Global Intelligence workflow runs `scripts/autopublish_global.py`. Each draft that
   passes every check is published with its publication time, a fresh history entry ("Published automatically
   after passing automated quality validation (AI-generated; not reviewed by a person)") and an
   `automated_validation` stamp. A failing draft stays a draft. It is listed as a warning with the reason and
   retried on every run, and it never blocks other records.
3. `scripts/build_global.py` builds the public data. A published record that later fails validation keeps its
   last good public version until it is fixed.
4. **Optional human review:** `python scripts/approve_global.py --editor "Your Name" <ids>` still publishes a
   draft with your approval recorded. Delete a draft to reject it before it publishes, or set a published record
   to `archived`.
Older drafts still on `gi-drafts/*` branches publish automatically once merged.

## Going live
1. Write the first real records as `GI-2026-0001.json` etc. (copy a demo file for the structure).
2. Set every demo record's `publication_status` to `archived`, or delete the demo files *before* the first live
   build (demo records may be removed; live ones may not).
3. Run `python scripts/build_global.py` and commit both the records and `global-intelligence/data/`.

## Phases not built yet (spec §12)
3 Collection (source registry, feeds, scheduled ingestion, dedup, independence checks) · 4 Verification
(claim extraction, preliminary priorities, approval queue) · 5 World map / timeline charts · 6 email digest.
Collected material must be treated as untrusted input, including when passed to AI agents.
