# AEGIS automated publishing (since 2 December 2026)

Implements *AEGIS Automated publishing and update recommendations* (1 December 2026). AEGIS publishes on its
own, twice a day, and automated quality checks take the place of mandatory human approval. A record that fails
a check is held back on its own and never stops anything else from publishing.

## Daily assessment: analyst approval before publication (since 30 December 2026)

The Daily ThreatWatch assessment is the one exception to automatic publishing below: **every edition is published
only after an Aegis analyst approves it.**

| Step | When (ET) | What happens |
|---|---|---|
| Draft | 06:15 / 18:15 (slot opens 45 minutes early) | `publish-threatwatch.yml` builds the edition, the CVE catalog, alerts and the PDF (`scripts/build_brief_pdf.py`), commits them to branch `brief-review/<YYYY-MM-DD-HHMM>` and runs `scripts/open_review_pr.py`. |
| Review | about 06:30 / 18:30 | A pull request into `main` titled "Review: daily assessment …" carries the full assessment as Markdown, the PDF link and a reviewer checklist. |
| Approve | when the analyst merges | Merging publishes the edition (GitHub Pages serves `main`). `publish-approved.yml` then sends the morning email (once per edition, 07:00-09:00 ET; an edition approved before 07:00 waits until 07:00) and the alert emails. |
| Not approved | — | Nothing is published or emailed; the site keeps the last approved edition. A newer draft closes the older pull request and deletes its branch. Closing a pull request rejects that slot's draft; run the workflow manually with *force* for a new one. |

- The gate job does not rebuild a slot while its `brief-review/<slot>` branch or any review pull request for it
  exists (or when that check fails). Superseded and rejected drafts keep their branch for this reason; delete old
  `brief-review/*` branches only after their slot has passed.
- If the build reports an error, the draft still goes to review with a warning banner and a `build-warning` label;
  if no edition was built, only `status.json` (the failure status) is committed to `main`.
- If GitHub does not allow Actions to open pull requests (organization and repository setting *Allow GitHub
  Actions to create and approve pull requests*), the script opens an issue labelled `brief-review` with a
  one-click link to create the pull request instead.
- Only the daily assessment is gated. Global Intelligence, advisories and briefings keep the automatic rules below.
- The assessment follows the six-section executive format (Executive Summary, Global Threat Landscape,
  Vulnerability Risk Assessment, Business Impact, Executive Response Plan, Intelligence Confidence; see
  `scripts/tw/report.py`). Archived editions keep the earlier seven-section layout (report version 1).

## Why this changed
On 1 December 2026, PR #23 merged two Global Intelligence drafts (GI-2026-0034, GI-2026-0035) into `main`
without approval. The Global Intelligence build refused to run with unapproved drafts on `main`. The ThreatWatch
publish job also failed, because its test step ran the repository-data test for Global Intelligence. From
02:45 UTC neither product updated. The rules below remove both failure modes:
- drafts are published or quarantined by the build, and never block it;
- each product's scheduled run tests code only and validates only its own data.

## 1. Schedule: 7:00 AM and 7:00 PM Eastern

| Service | Morning | Evening | Where |
|---|---|---|---|
| Daily ThreatWatch Brief (new edition + email) | 7:00 AM, after analyst approval (draft at 6:15) | 7:00 PM refresh, website only, after approval (draft at 6:15 PM) | `publish-threatwatch.yml`, `publish-approved.yml`, `SLOTS_ET` in `scripts/build_brief.py` |
| CVE database, exploitation, zero-day and threat-actor intelligence, EPSS and CISA KEV, vendor watchlist | 7:00 AM | 7:00 PM | built inside the ThreatWatch publish run (`build_catalog.py`, `build_watch.py`) |
| Vendor security advisories | 5:53 AM | 5:53 PM | `advisories.yml`, collected before each ThreatWatch draft |
| Global Intelligence | 5:45 AM build | 5:45 PM build | `global-intelligence.yml` (`GLOBAL_SLOTS`), before the ThreatWatch draft so section 2 uses fresh records |
| Monthly intelligence summary | refreshed | refreshed | with each ThreatWatch run |

Times are America/New_York, so daylight saving time is handled automatically (`slot_gate.py` uses `zoneinfo`;
the cron hours cover both EST and EDT). A slot opens 15 minutes early (the ThreatWatch draft 45 minutes early)
and runs once. The workflows wake only in the hours around the two slots (ThreatWatch every 15 minutes). A missed
wake-up is caught on the next one. The brief turns **Stale** after 14 hours (one missed slot).

## 2. Automated editorial quality requirements

| Control | Requirement | How it is enforced |
|---|---|---|
| AI-generated analytical assessments | Published automatically after validation | `scripts/autopublish_global.py` (Global Intelligence), `publish_briefing.py --auto` (briefings) |
| Human editorial approval | Optional | `approved_by`/`approved_at` and `approve_global.py` / `approve_briefing.py` still work. No rule requires them. |
| AI-generated content disclosure | Required | GI: a record without a human reviewer must set `ai_generated: true`. Each assessment page shows "AI-generated … not reviewed by a person" or the reviewer. Briefings: `--auto` requires `draftedBy` to disclose AI, and the Alerts page shows it. |
| Source attribution | Required | Every claim cites source numbers. Every reported claim and perspective in an unreviewed record names who makes it (`attributed_to`). |
| Confirmed facts vs. analytical assessments | Clearly distinguished | Separate `confirmed_facts`, `reported_claims`, `international_perspectives` and `impact_assessment` fields. In an unreviewed record each confirmed fact needs ≥ 2 independent sources, and wire copies count once. |
| Exploitation evidence verification | Required | Unchanged exploitation-evidence rule (docs/THREATWATCH.md): only KEV, Project Zero, EUVD, VulnCheck KEV and structured vendor flags count. |
| Vendor and product accuracy | Required | Unchanged catalog checks. P0-02 product correlation continues on the P0 branch. |
| Fabricated remediation versions | Prohibited | Unchanged. P0-03 authoritative fixed-version extraction continues on the P0 branch. |
| Failed quality validation | Block affected content | Only the failing record is withheld (see §3). |
| Last known good intelligence | Retained | A previously published record that now fails keeps its last good public version. Feeds that fail keep their last good copy. |

## 3. Quarantine instead of blocking
- **Global Intelligence** (`scripts/tw/global_intel.py` `build()`): a record that fails validation is left out,
  or keeps its last good public version if it was already public, and every other record still publishes.
  Only repository-wide faults stop the build: an invalid source registry, or demo records mixed with live ones.
  Drafts on `main` are no longer an error. `autopublish_global.py` publishes the ones that pass and leaves the
  rest as drafts. It retries them on every run.
- **CVE catalog** (`scripts/build_catalog.py`): a CVE record that fails validation is quarantined, and its last
  good record is kept if that record is still valid. If more than 5% of records fail at once (minimum 25), the
  cause is a broken source or parser rather than bad records, so the catalog keeps the last good build.
- **Briefings** (`scripts/validate_data.py`): a problem with one briefing, for example one merged while still
  pending review, is a warning on scheduled runs, and ThreatWatch keeps publishing. Pull requests run with
  `--strict`, so the same problem fails the PR check before merge.
- **Email**: delivery failures never block website updates (`continue-on-error`, unchanged). The morning email
  goes out only after the analyst approves the edition (`publish-approved.yml`).
- **Tests**: scheduled runs set `AEGIS_TEST_SCOPE=code`. They test the code, then each product validates its own
  data with quarantine. Pull requests run every test and the strict data checks.

## 4. Actionable error logs
Each quarantined record appears on the run page as a GitHub **warning** annotation pointing at the record file,
and in the run's **step summary**, with the reason and the fix. A run with quarantined records stays green and
publishes everything else. A real failure (repository-wide fault, broken build) is a red run with an `::error::`
annotation, and the last good data stays live. `global-intelligence/data/last-updated.json` also carries
`quarantined` (count).

## 5. What goes through a pull request
- **Intelligence content** (Global Intelligence records, briefings, generated data) publishes automatically after
  validation. The scheduled tasks may commit it to `main`.
- **Software and security-control changes** (scripts, workflows, validation rules, pages) go through a branch and
  a pull request. The PR check **Global Intelligence record validation / Records pass validation** fails if any
  record on the branch would be quarantined. Make it a required check in the `main` branch protection rule.

## 6. P0 quality controls
**P0-05 is redefined as _Automated Editorial Quality Assurance and Publication Controls_:** the controls in §2–§5,
enforced by the code and tests in this change (`tests/test_global.py` `AutoPublish`, quarantine and disclosure
tests, `tests/test_catalog.py` quarantine test, `tests/test_briefing_review.py`). It replaces "verified branch
enforcement" of mandatory human approval. The other five P0 requirements (P0-01 historical correction, P0-02
product correlation, P0-03 fixed versions, P0-04 source provenance, P0-06 alert preferences) are unchanged,
including the deferred mailing-address and Zoho operational-testing exceptions.

## Resource estimate
Full ThreatWatch and Global Intelligence updates drop from 4 to 2 a day each, or 240 to 120 a month (−50%).
Scheduled wake-ups (the short gate jobs) drop from 96 to 28 per workflow per day. Total GitHub Actions savings
depend on run times.
