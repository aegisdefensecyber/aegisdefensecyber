# Aegis ThreatWatch — operations runbook

Free, public cyber threat intelligence at `https://aegisdefensecyber.com/threatwatch/`.
Spec: *Aegis ThreatWatch Complete Project Blueprint* (21 Nov 2026).

## What is built (Phases A–D)

| Area | Status |
|---|---|
| Homepage “Threat Intelligence” link (desktop nav, mobile nav, footer) | Done |
| `/threatwatch/` daily brief — all 9 editorial sections, freshness/stale flag, CVE details | Done |
| Monthly summary — 4 reconciled metrics, collapsible chronology, 6-month archive | Done |
| `/threatwatch/map.html` relationship explorer — filters, keyboard, details, table fallback | Done, **demo data** |
| Publisher: CISA KEV + FIRST EPSS + NVD enrichment, prioritisation, quality gate | Done |
| ET-aware schedule, idempotent, last-good-edition retained on failure | Done |
| Email subscription (Phase E) | **Not started** — signup hidden until `subscription-config.json` is enabled |
| `/threatwatch/validate.html` Vulnerability Validation — Phase 1 (public CVE lookup + guidance) | Done |
| Vulnerability Validation — Phase 2 (authorized active scanning) | **Not built** — needs separate secured backend, legal/ROE approval |

## Files

```
index.html                              homepage (3 lines added)
threatwatch/index.html, map.html        public pages
threatwatch/assets/                     CSS + JS (no third-party JS)
threatwatch/subscription-config.json    public signup URL only — never secrets
threatwatch/data/relationships.json     graph data (status: demo | verified)
threatwatch/data/editorial/YYYY-MM-DD.json  optional reviewed analyst overlay
threatwatch/data/{latest,status,state}.json, briefs/, monthly/   generated — do not hand-edit
scripts/build_brief.py                  publisher entry point
scripts/tw/                             sources, brief composition, validation
scripts/validate_data.py                CI gate for committed data
tests/test_publisher.py                 offline tests (synthetic CVE-2099 fixtures)
.github/workflows/publish-threatwatch.yml
```

## First deployment

1. Create branch `threatwatch`, add these files, open a PR. CI runs the tests.
2. Repo **Settings → Actions → General → Workflow permissions**: allow *Read and write*.
   If `main` is protected, allow `github-actions[bot]` to push or switch publishing to a PR-based flow.
3. Optional: add secret `NVD_API_KEY` (free from NVD) — raises the rate limit from 5 to 50 req/30 s.
4. Optional: add secret `VULNCHECK_API_KEY` (free VulnCheck Community account) — adds VulnCheck KEV exploitation reports and XDB exploit links.
4. Pin `actions/checkout` and `actions/setup-python` to commit SHAs (TODO in workflow).
5. Merge. Then **Actions → Publish ThreatWatch → Run workflow** with *force = true* to create the first edition.
   Until that run succeeds, `/threatwatch/` shows a clear “temporarily unavailable” message.
6. Verify: HTTPS, CNAME still `aegisdefensecyber.com`, homepage ↔ ThreatWatch links on phone and desktop.
   Confirm the bot’s data commit triggered the *pages-build-deployment* run.

## Daily schedule

Cron fires 10:50 and 11:50 UTC (+ 13:35, 15:35 retries). The publisher publishes once per
America/New_York day, never before 06:45 ET. Expect ~06:50–07:30 ET; GitHub cron is best-effort,
so treat 07:00 ET as a target, not an SLA.

## Adding analyst intelligence (campaigns, actors, industries)

Automated feeds never infer actors or sectors from KEV. To publish those sections, commit
`threatwatch/data/editorial/<ET date>.json` **before** the run (or re-run with force):

```json
{
  "reviewedBy": "M. Dera",
  "reviewedAt": "2026-11-22T11:30:00Z",
  "summary": "Optional replacement executive paragraph.",
  "campaigns":  [{"name": "...", "summary": "...", "cves": ["CVE-..."], "techniques": ["T1190"],
                  "confidence": "high", "sources": ["https://..."]}],
  "industries": [{"name": "Healthcare", "relation": "observed_targeting", "regions": ["North America"],
                  "confidence": "moderate", "sources": ["https://..."]}],
  "actors":     [{"name": "...", "aliases": [], "type": "state-linked", "motivation": "...",
                  "sectors": [], "cves": [], "confidence": "moderate", "sources": ["https://..."]}],
  "sources":    [{"name": "Vendor report title", "url": "https://..."}]
}
```

Every item needs `confidence` (high|moderate|low) and at least one https source, or the run is blocked.
This is where a ChatGPT/Claude morning analysis can feed in: generate a draft, check it against its sources, commit it.

## Replacing demo map data

Edit `threatwatch/data/relationships.json`, set `dataset.status` to `"verified"`. Allowed edges:
actor→campaign, campaign→cve/industry/geography/technique, actor→technique. Verified edges need
`evidence.url` and `evidence.reportDate`. `python scripts/validate_data.py` must pass.

## Vulnerability Validation (addendum v1.0, Phase 1)

Public, read-only CVE lookup. It never scans and has no scan button. Phase 2 (authorized assessments) is deliberately absent: GitHub Pages can't safely run scans or hold customer data.

**Coverage:** every CVE published in the last 90 days (`TW_RETAIN_DAYS`; optional floor `TW_MIN_CVSS`, default 0), every CISA KEV CVE, every zero-day in Google Project Zero's "0day In the Wild" tracker, exploited CVEs from ENISA EUVD (and VulnCheck KEV when its key is set), and every CVE featured in a brief. Unknown CVEs show a "not in catalog" page linking to NVD and CVE.org.

**Enrichment per CVE** (`scripts/tw/intel.py`; links and metadata only — nothing is downloaded or executed):

| Section | Sources |
|---|---|
| `exploitation` / `zeroDay` | CISA KEV · Google Project Zero sheet (type, discovered, patched, advisory, analysis, root-cause analysis, reported by) · ENISA EUVD · VulnCheck KEV |
| `pocs` | Metasploit module metadata (rank, `check()`) · Exploit-DB index · nomi-sec/PoC-in-GitHub (top 5 by stars, forks ignored, unvetted) · VulnCheck XDB · NVD Exploit-tagged references |
| `intel` | ATT&CK groups / campaigns / software whose ATT&CK text cites the CVE (campaign → group attribution followed) · ransomware use (KEV, VulnCheck) · VulnCheck exploitation reports |
| `attack.techniques` | ATT&CK procedure examples citing the CVE · Center for Threat-Informed Defense KEV→ATT&CK mappings (exploitation technique, primary / secondary impact) |

Each feed keeps its last good copy in `data/validation/intel-*.json` (rewritten only when content changes). A feed outage is a warning in `status.json`, never a blocked run; per-feed health is in `status.sources.intel`.

**Pipeline** (`scripts/build_catalog.py`, run automatically by `build_brief.py` right after each published edition; set `TW_SKIP_CATALOG=1` to disable). It fetches Nuclei template metadata itself with a sparse git clone, so the workflow needs no extra step:

1. CISA KEV (required — failure blocks the catalog run).
2. NVD incremental sync by `lastModified` window from the cursor in `data/cves/state.json`. The first run backfills 14 days (`TW_NVD_BACKFILL_DAYS`). If NVD fails, cached records are kept and a warning is shown.
   When the coverage rule widens (`SCOPE_VERSION` in `build_catalog.py`), one run backfills every CVE *published* in the window.
3. Per-CVE NVD lookups for KEV / zero-day CVEs not yet enriched (Project Zero first, then KEV, newest first): 40 per run without a key, 400 with `NVD_API_KEY`. The backlog clears over a few runs. Records awaiting NVD show "NVD details not yet collected".
4. EPSS for every catalog CVE, stored in one file, `data/cves/epss.json`. A missing score shows as Unknown, never 0.
5. Nuclei template **metadata** indexed from a sparse checkout of `projectdiscovery/nuclei-templates`. Nothing is executed. The commit is recorded in `data/cves/status.json`.
6. Zero-day, exploit/PoC and ATT&CK enrichment (table above).
7. Quality gate (schema, https-only links in every section, review file) → write changed records only, prune CVEs that fell out of coverage.

**Curating checks:** add entries to `threatwatch/data/validation/reviews.json`, then run the workflow with force.

```json
{"entries": [
  {"cve": "CVE-2024-3400", "method": "nuclei", "path": "http/cves/2024/CVE-2024-3400.yaml",
   "reviewStatus": "reviewed", "invasiveness": "intrusive", "lastReviewed": "2026-11-21",
   "reviewer": "M. Dera", "note": "Uses OAST callback; run only in an approved window."},
  {"cve": "CVE-2024-3400", "method": "authenticated-check", "name": "Check PAN-OS version in the admin console",
   "reviewStatus": "reviewed", "invasiveness": "passive", "lastReviewed": "2026-11-21", "reviewer": "M. Dera",
   "url": "https://security.paloaltonetworks.com/CVE-2024-3400"}
]}
```

`method`: nuclei | nmap-nse | vendor-script | config-check | authenticated-check | manual.
`reviewStatus`: reviewed | unreviewed | rejected (a rejected entry stays visible, marked "Rejected by Aegis").
`invasiveness`: passive | safe-probe | intrusive. A bad entry blocks the run, and the last good catalog stays live.

**Priority rubric** (client-side; the visitor's choices never leave the browser):

| Tier | Rule |
|---|---|
| 1 Immediate | Exploited in the wild (KEV, Project Zero, EUVD or VulnCheck) and not internal-only; or CVSS ≥ 9 + public exploit/PoC + internet-facing |
| 2 High | Exploited in the wild (internal); EPSS ≥ 95th percentile; or CVSS ≥ 9 + internet-facing |
| 3 Planned | CVSS ≥ 7 |
| 4 Monitor | Everything else, including unscored |

High asset criticality raises one tier. Low criticality lowers one tier (never for exploited-in-the-wild CVEs). "Not deployed" means not applicable.

**Controlled test plan** (`validate.html#plan`): visitors pick 1–25 CVEs and the page builds a Nuclei command locked to those templates with `-id`. Defaults: `-etags intrusive,dos,fuzz`, `-ni` (no out-of-band callbacks), `-rl 10 -c 5 -timeout 10`, JSONL output. The visitor must tick four authorization statements and enter a name before any command appears. Targets are checked against a strict hostname/IP/URL pattern and shell-quoted. Everything happens in the browser: only the selected CVE IDs persist (localStorage), never targets or attestations. Aegis runs nothing and receives nothing. A downloadable JSON record captures scope, options, attestations and the template commit for the tester's audit trail. Flags verified against `projectdiscovery/nuclei` `cmd/nuclei/main.go` on 21 Nov 2026.

**Disclaimer** (`validate.html#disclaimer`): authorized use only (CFAA), no scanning by Aegis, operational risk, results are signals, third-party templates, no warranty. Have counsel review it before the live launch.

**Validation playbooks** (CVE pages and test plan). The playbook answers one question: *is this vulnerability really present and reachable on our assets?* It removes false positives before anyone patches or hunts. Whether the vulnerability was *exploited* is the threat hunt's question (Threat Map investigation), and the two hand off to each other. Every CVE page builds five steps:

1. **Read the vendor advisory**: affected product and edition, vulnerable and fixed builds, prerequisites (feature, protocol, role); for Linux, the distribution's fixed package release (backports). Shows the reviewed facts or NVD ranges and the vendor and distribution advisories.
2. **Confirm the installed software**: exact package, build or image digest. Reviewed steps, then open-source tool steps (osquery for host packages and programs, OpenVAS Community Edition as a second scan, Trivy for the deployed image digest, OSV-Scanner for the lockfile of the deployed release; Trivy and OSV-Scanner only for application software), then product-library checks (folded when there are more than six).
3. **Check configuration and exposure**: the component runs, the prerequisite is enabled, the service is reachable; Nmap service detection, curl HTTP/TLS headers (backend or proxy / load balancer?), reviewed configuration checks and remote Nuclei / Nmap NSE checks, which are clues to confirm with the build on the asset.
4. **Record the verdict and set urgency**: per asset: asset, observed build, prerequisites, reachability, business impact, evidence, date, and a verdict (Confirmed / Not affected / Mitigated / Inconclusive). Urgency uses the same rubric as the priority calculator (KEV and other exploitation, EPSS, CVSS, exposure, impact). Verdicts are stored only in the browser (`localStorage` key `aegis-verdicts:<CVE>`, `assets/tw-verdict.js`), downloadable as CSV, never sent or put in a URL. Confirmed, Mitigated or Inconclusive assets get a **Hunt for exploitation** link into the investigation (stage 5, logs and detection rules; back to stage 7 when the playbook was opened from an investigation).
5. **Verify remediation**: fixed build running or mitigation in effect, rerun the step 2 and 3 checks on the same asset, and confirm the restart or redeploy (process start time, Windows last boot after the update, running kernel, pod image digests, every appliance unit including HA peers).

The hunt reads the verdicts in the same browser: the investigation header shows them, stage 3 asks for validation before hunting (and every CVE listed in an entity hunt links to its playbook), stage 5 shows the exploitation indicators from reviewed playbooks (`detection` steps in `playbooks.json` belong to the hunt, not the playbook), stage 7 scopes the conclusion to the assets that need hunting, and stage 8 links to step 5. The printed investigation report includes the verdicts in Part B. Sources of steps:

- `threatwatch/data/validation/playbooks.json`: **Aegis-reviewed, CVE-specific** steps (conditions, fixed versions, config checks, exposure checks, log indicators, mitigations). Requires `reviewedBy`, `lastReviewed` and https `sources`. Stages: inventory|configuration|exposure|detection|mitigation|verification. Platforms: linux|windows|macos|kubernetes|container|appliance-cli|web-ui|network. `{host}` / `{target}` are filled from the analyst's target in the browser.
- `threatwatch/data/validation/products.json`: **product library**, read-only version commands per CPE `vendor:product` (25 products, including the NGINX family, Apache, OpenSSH, OpenSSL, Windows, Exchange, FortiOS, PAN-OS, IOS XE, NetScaler, Ivanti, ESXi/vCenter, Jenkins, GitLab and Confluence). `extract` is a regex the Linux script uses to pull the version and compare it with NVD's affected ranges.
- Public checks: Nuclei templates and **official Nmap NSE scripts** (indexed from `nmap/nmap` `scripts/*.nse` by declared CVE IDs; `intrusive`/`dos`/`exploit`/`brute` categories are marked intrusive).
- Generic fallback for products not in the library (package or program name search, OS release). Suppressed when an Aegis-reviewed playbook exists.

Downloads: checklist (`.md`), **read-only Linux script** (`.sh`: local version, package and config queries only; evaluates versions against affected ranges with `sort -V`; makes no network connections) and **read-only Windows script** (`.ps1`: OS build/UBR evaluated against the fixed build for the host's own release line). The test plan offers combined versions for all selected CVEs.

To add a playbook: copy the CVE-2026-123007 entry in `playbooks.json`, write steps from the vendor advisory, test every command on a lab system, then commit. A malformed entry blocks the run and the last good data stays live.

**Badges:** KEV-listed · High EPSS (≥ 95th percentile) · Critical CVSS (≥ 9.0) · Public exploit reported (NVD reference tagged *Exploit*) · Vendor fix/mitigation (NVD reference tagged *Patch* or *Mitigation*). Each is shown separately; none is treated as proof of another.

## Failure handling

- Feed down, schema change, >5% malformed KEV rows, or any quality-gate error → nothing is published,
  `status.json` records the error, the page keeps the last good edition, the workflow run turns red.
- Edition older than 30 h → page shows a **Stale** badge.
- Rollback: `git revert` the bot commit; the previous `latest.json` comes back.
- Corrections: edit the editorial file and re-run with *force*, or revert.

## Phase E — email (not built)

Blocked on choosing a bulk-mail provider (Zoho Mail is a mailbox, not a campaign platform; Zoho Campaigns
is an option). Required: hosted double-opt-in form, SPF/DKIM/DMARC without breaking Zoho Mail DNS,
physical mailing address and unsubscribe in every email, suppression list. When ready, set
`subscription-config.json` → `{"enabled": true, "signupUrl": "https://..."}` and wire the commented
*Send digest* step (runs only when `published == 'true'`).

## Local testing

```
python -m unittest discover -s tests -v
python scripts/validate_data.py
python -m http.server 8000   # then open http://localhost:8000/threatwatch/
```

## Daily brief document (seven sections, issued 7:00 AM ET)

The brief page renders `brief.report` as a framed document laid out like the reference brief of 2026-11-22:
1 Executive Intelligence Summary · 2 Critical Vulnerability Intelligence · 3 Active Exploitation and Threat Campaigns ·
4 Industry and Market Threat Landscape · 5 Threat Actor Intelligence · 6 Enterprise Risk and Remediation Decisions ·
7 Significant Changes to Previously Reported Issues · Primary Public References.

**Automated each morning** (`scripts/tw/report.py`), from the catalog:
- *Newly prioritized CVEs*: new CISA KEV additions; CVEs newly reported exploited / zero-day by Google Project Zero,
  ENISA EUVD or VulnCheck; and up to 3 newly published, network-reachable CVSS ≥ 9 CVEs (public exploit first, then EPSS, CVSS).
- Priority: **Emergency** = exploited and network-reachable; **Urgent** = exploited otherwise, CVSS ≥ 9 unauthenticated
  network, or public exploit with CVSS ≥ 7; **Routine** otherwise.
- Fixed versions come from NVD CPE ranges (`< X` ⇒ first fixed release X). Hunting guidance comes from the CWE.
  Actor rows come only from MITRE ATT&CK links; technique mappings from ATT&CK / CTID. Unknowns are stated as
  "not established" / "not verified".
- Section 7 follows every CVE prioritized in the last 14 days (`data/report-state.json`) and reports KEV listing,
  new exploitation reports, new public exploits, NVD scoring, fix references and EPSS moves ≥ 0.10.

The publisher composes the report when the brief is published, then **re-composes it after the catalog build** so it
uses that morning's zero-day, PoC and ATT&CK data.

**Analyst edition.** Put reviewed text in `threatwatch/data/editorial/<YYYY-MM-DD>.json` under `"report"`.
Any section you supply replaces the generated one; the rest stay automated.
```json
{ "reviewedBy": "Name", "reviewedAt": "2026-11-22T07:00:00-05:00",
  "report": { "window": "Reporting window: November 21-22, 2026", "sourceNote": "…",
    "sections": { "summary": [ {"type": "p", "text": "Text with **bold**."},
                               {"type": "table", "columns": ["Metric", "Assessment"], "rows": [["…", "…"]]} ] },
    "references": [ {"label": "Vendor advisory", "url": "https://…"} ] } }
```
Section ids: `summary, critical, exploitation, industry, actors, remediation, changes`. Links must be https.
After committing an editorial file for a day already published, run the workflow with **refresh_report** (or
`python scripts/build_brief.py --refresh-report`); this re-composes the latest edition without re-running the KEV diff.

## Monthly summary page (`threatwatch/monthly.html`)

Same framed-document format as the daily brief, one per month for the last six months, recomposed every morning:
1 Executive Intelligence Summary (KEV additions, vendors, ransomware, EPSS ≥ 90th, exploited/zero-day outside KEV,
public exploit count, NVD publications) · 2 Most Significant Vulnerabilities · 3 Exploitation and Zero-Day Activity ·
4 Vendor and Industry Concentration · 5 Threat Actor Intelligence · 6 Enterprise Risk and Remediation Decisions
(incl. upcoming federal due dates) · 7 Monthly Chronology · references.
Analyst override: `threatwatch/data/editorial/monthly-YYYY-MM.json` → `"report"` with section ids
`summary, critical, exploitation, industry, actors, remediation, chronology`.

The daily page shows the last 7 calendar days as an edition strip. Editions published before the document format
existed are reconstructed from catalog data (marked "reconstructed") the next time the report is composed.


## Update schedule and email (since 24 Nov 2026)

- **Two updates a day** (since 2 Dec 2026, docs/PUBLISHING.md) at the 07:00 and 19:00 ET slots
  (`SLOTS_ET` in `scripts/build_brief.py`). The 07:00 slot issues the day's new edition. The 19:00 slot
  re-builds the same edition with fresh KEV, EPSS and NVD data, still measured against the
  previous day's edition (`threatwatch/data/state-base.json`), so "new today" keeps its meaning.
  Each slot runs at most once (`status.json` → `lastSlot`); extra cron fires are no-ops and act
  as retries. The brief shows "Published … · last updated …" and turns **Stale** after 14 hours.
- **Morning email.** After a new edition, `scripts/build_digest.py` writes an email copy of the
  brief to `threatwatch/email/<edition>.html` (14 kept), and the workflow runs
  `scripts/send_digest.py`, which creates and sends a Zoho Campaigns campaign with that page as
  content. The 19:00 update never emails. Email failures never block publishing.
  Secrets: `ZOHO_CLIENT_ID`, `ZOHO_CLIENT_SECRET`, `ZOHO_REFRESH_TOKEN` (the list "ThreatWatch Daily Brief" is found by name; `ZOHO_LIST_KEY` optional);
  variables: `ZOHO_FROM_EMAIL` (and optional `ZOHO_FROM_NAME`, `ZOHO_TOPIC_ID`,
  `ZOHO_ACCOUNTS_URL`, `ZOHO_CAMPAIGNS_URL` for non-US Zoho data centres).
  Resend manually: Actions → Publish ThreatWatch → Run workflow → tick "send_email".
- **Signup** posts the email address to a Zoho Campaigns signup form (double opt-in) configured
  in `threatwatch/subscription-config.json`; this site never stores addresses.

- **Reliable scheduling (since 25 Nov 2026).** GitHub's cron dropped most fires on this
  repository, so both workflows wake every 30 minutes in the hours around the two slots and a gate job
  (`scripts/slot_gate.py`, sparse checkout, seconds) checks whether a slot is due; the full
  test and publish jobs run only then. A missed fire is caught 30 minutes later.

- **Threat Map (since 25 Nov 2026)** is laid out in six horizontal bands: ATT&CK technique →
  threat actor → campaign → CVE → IOC → industry / category. Industries come from the wording of
  ATT&CK campaign descriptions (actor profile as a low-confidence fallback). IOCs come from CISA
  advisory STIX files that ATT&CK cites for the campaign or actor, and from abuse.ch ThreatFox by
  actor tag (needs the `THREATFOX_AUTH_KEY` secret; skipped without it). IOCs are shown defanged
  and never as links. A failing IOC source keeps its previous IOCs.

## Analyst briefings: automated publishing (since 2 Dec 2026)
Briefings (`threatwatch/data/briefings/`) are AI-drafted by the "AEGIS threat intelligence briefing"
scheduled task. Every briefing records `draftedBy` and a `review` object, and the Alerts page shows both.
1. The task runs `scripts/publish_briefing.py --auto <file>`. The script validates the briefing (schema, safe
   links, cited sources, no markup) and requires `draftedBy` to disclose AI drafting. It then publishes it with
   `review.status: "automated"`, shown as "Published automatically after passing quality validation" with the date and time.
2. Human review is optional: `python scripts/approve_briefing.py --editor "Your Name" <date>-<watch>.json`
   records a reviewer. `--draft` still writes a held draft (`pending`) for a briefing you want to review first.
3. `scripts/validate_data.py` (CI) rejects any briefing dated 2026-11-28 or later that reaches main still
   `pending`.
Corrections are added to a briefing's (or brief edition's) `corrections` list with a date. They are shown
in red on the page and never silently overwritten.

## Quarantine of individual CVE records (since 2 Dec 2026)
A CVE record that fails the catalog's validation is quarantined: it keeps its last good record if that is
still valid, or is left out, and every other CVE publishes. If more than 5% of records fail at once, the
whole catalog keeps its last good build. See docs/PUBLISHING.md.

## Catalog completeness and findability gates (since 12 Dec 2026)
Each catalog build now refuses to publish (the last good catalog stays live) when:
- **a CISA KEV CVE is missing** from the catalog, checked by CVE ID rather than by count. A KEV CVE whose own
  record failed validation is quarantined as before and named in the status warnings;
- **a search canary fails**: every entry in `threatwatch/data/validation/search-canaries.json` must still be found
  by its query with the catalog page's matching rules. Add an entry whenever a CVE was hard to find
  (first entry: "IIS" must find CVE-2026-105519, which KEV lists as Microsoft Windows);
- **a KEV CVE has neither vendor nor product**, so nobody could find it by name. A recently exploited
  (30 days) non-KEV CVE without a name is reported as a warning.

Supporting changes: the search index carries `aka` (the component named in the description plus common
abbreviations such as IIS, RDP, SMB) and `exploitedAt` (KEV date added or earliest dated exploitation report).
The catalog lists CVEs first reported exploited in the last 7 days first (until a column is sorted) and has a
"Newly exploited (last 7 days)" filter. NVD lookups now reach exploited CVEs before newly listed ones, and
rejected CVE IDs are not kept: the advisory collector no longer stores CVE List records marked REJECTED (and
removes earlier copies), keeping only a compact ledger (`advisories/rejected.json`: ID, date, replacement CVE for
duplicates). The catalog drops rejected IDs (ledger or NVD status "Rejected") and CVE List records with no title,
vendor or description, except CVEs still under investigation: tracked (Emerging or higher), KEV-listed, reported
exploited or in a brief. A rejected CVE kept for that reason is named in the status warnings for review.
`validate_data.py` runs the same findability checks on committed data.

## Exploitation evidence rule (since 28 Nov 2026)
Only CISA KEV, Google Project Zero, ENISA EUVD, VulnCheck KEV and structured vendor-advisory flags count
as exploitation. CVE description text is shown only as an "unverified claim" and never raises priority;
negated wording ("We have not seen evidence of exploitation in the wild") is not a claim at all
(`tw.common.affirms`). See the correction on the 21-24 Nov 2026 briefs (CVE-2026-102769).

## Morning email rules (since 28 Nov 2026)
`send_digest.py` runs after every successful update but sends only (a) today's edition, (b) once per
edition (`threatwatch/email/digest-state.json`, committed by the workflow) and (c) between 07:00 and
09:00 ET. The workflow input `send_email` sends today's email if it has not gone out yet (still inside
the window); `force_resend` is the only override. Both emails need `legalName` and `postalAddress` in
`threatwatch/subscription-config.json` (CAN-SPAM); with no postal address nothing is sent and the run
shows an error annotation. Privacy notice: `/privacy/`.

## Unified threat hunting & investigation (spec v3.0, since 3 Dec 2026)

The Threat Map (`threatwatch/map.html`) is the investigation workspace. There is no separate hunting dashboard.

**Routes** (validated in `assets/tw-investigate.js`; malformed values are rejected, nothing from them is rendered as HTML):

| Route | Opens |
|---|---|
| `map.html?investigate=CVE-YYYY-NNNN[&stage=1-9][&from=<origin>][&ref=<id>]` | Investigation of a CVE, preselected on the map |
| `map.html?hunt=<type>:<key>[&stage=…]` | Investigation of a searched entity: `technique:T1059.001`, `tactic:persistence`, `actor:G0016`, `software:S0367`, `process:powershell.exe`, `cmd:-enc`, `event:WinEventLog:Security:4688`, `logsource:saas:okta`, `os:Linux` |
| `validate.html?cve=…&inv=…&stage=…&from=…&ref=…` / `advisories.html?q=…&inv=…` | Round trip from stage 3 or 8, with a "Return to the investigation" bar |

`from` is one of `brief`, `monthly`, `validate`, `advisories`, `alerts`, `home`, `assessment`, `map`; `ref` matches `^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$` (edition date, month, advisory or alert ID, GI record ID).

**Shared component.** Every CVE rendered by `tw-brief.js` (daily and monthly), `tw-validate.js`, `tw-advisories.js`, `tw-alerts.js`, `tw-map.js` and `global-intelligence/js/gi-assessment.js` gets `TWInv.button(cve, {from, ref})`. New features must use the same call.

**Lifecycle.** Nine selectable stages (events, actor/campaign, vulnerabilities, techniques, logs/rules, hunt, validate, remediate, monitor) in `assets/tw-hunt.js`. Missing data is shown as missing: no verified event, no attribution, no rule, no vendor fix. Rules show their upstream status and "Not validated by AEGIS". Analyst findings (six outcomes and notes) are kept in the browser's localStorage only and printed as a separate Part B of the report.

**Data** (`threatwatch/data/hunt/`, built by `scripts/build_hunt.py` in the twice-daily workflow, never blocking the brief):

| File | Content |
|---|---|
| `index.json` | Sources (licence, commit, status, last success), tactics, technique index, counts, quarantine sample |
| `t/<technique>.json` | ATT&CK technique, detection strategies and analytics (log source + channel), mitigations, LOLBAS binaries, Atomic tests, detection rules |
| `cve-rules.json` | Rules their source tags with a CVE |
| `entities.json` | Groups, software, processes, command-line fragments and log sources for search |
| `events.json` | Copy of the curated catalogue `data/validation/log-events.json` (provider, channel, event ID, fields, audit prerequisites, false positives, vendor reference) |

| Source | Licence | Published |
|---|---|---|
| MITRE ATT&CK | ATT&CK Terms of Use | Techniques, analytics, log sources, mitigations, groups, software |
| SigmaHQ | DRL 1.1 | Rule logic with author and link |
| Splunk security_content | Apache-2.0 | SPL with link |
| Microsoft Sentinel | MIT | KQL with link |
| MITRE CAR | Apache-2.0 | Pseudocode/implementations with link |
| Elastic detection-rules | Elastic License 2.0 | Metadata and link only |
| LOLBAS | GPL-3.0 | Binary names, techniques and link only |
| Atomic Red Team | MIT | Test names and link only (authorised testing) |
| ThreatHunter-Playbook, Hayabusa, Velociraptor | various | Linked as methodology/tools |

**Failure handling.** A failed or shrunken source (under half its previous count) keeps its last valid rules, read back from the shards, and is labelled stale with its last success date. A malformed rule file is quarantined and listed in `index.json` without affecting other records. If ATT&CK cannot be loaded, the whole previous dataset is kept and marked stale. Shards are rewritten only when their content changes. Run locally with `python scripts/build_hunt.py`, or offline with `--src <dir> --attack <file>`.

## Incident history and CVE enrichment (since 9 Dec 2026)
A private incident store (separate private repository) collects past and present cyber incidents daily: VCDB,
ransomwatch, Ransomware.live, EuRepoC, CSIS, MITRE ATT&CK, 24 cyber news / government / vendor feeds, feeds of the
9,497-outlet news directory, and restricted analyst imports such as the UMD Cyber Events Database. Only the
enrichment is published here (`threatwatch/data/incidents/`): CVE pages show a **Historical use** card and the
Investigation Center's Events stage shows matched incidents. Runbook: docs/INCIDENT_HISTORY.md.
