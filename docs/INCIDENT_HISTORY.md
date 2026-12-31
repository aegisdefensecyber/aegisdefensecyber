# Cyber incident history and CVE enrichment

AEGIS keeps a **private incident store** of past and present cyber incidents and publishes only the **enrichment**
it produces: for each CVE, weakness type (CWE) and product, where it has been used in recorded incidents and with
what result. CVE pages (`validate.html?cve=…`, "Historical use") and the Investigation Center
(`map.html?investigate=CVE-…`, stage 1 "Events") show it. Built daily by `scripts/build_incidents.py`
(module `scripts/tw/incidents.py`) in `.github/workflows/incident-history.yml`.

## Where data lives

| | Location | Visibility | Contents |
|---|---|---|---|
| Incident store | private repository (default `aegisdefensecyber/aegis-intel-backend`), folder `incidents/` | private | `events/<year>.json` every incident record · `imports/` analyst and licensed datasets · `news-latest.json` leads · `feeds-discovered.json` · `datasets.json` publication levels · `state.json` · `index.json` with per-source and per-feed health |
| Public enrichment | this repository, `threatwatch/data/incidents/` | public | `cve-history.json`, `cwe-history.json`, `product-history.json`, `index.json` (counts only), configuration (`feeds.json`, `outlets.json`) |

The workflow checks the private repository out with the `AEGIS_BACKEND_TOKEN` secret (setup steps are in the
workflow header). Without the secret it skips with a notice. Before committing here it refuses to stage any store
file. Locally the store defaults to `.incident-store/` (git-ignored); set `TW_INCIDENTS_STORE` to change it.

## Publication levels

Each dataset is `full` or `aggregate` (`incidents/datasets.json` in the store; imports default to `aggregate`).
* `full`: matching incidents can be listed on CVE pages (date, victim, title, type, sector, evidence level, source).
* `aggregate`: incidents count toward the enrichment (totals, dates, types, sectors, countries, actors, records
  exposed) but are never listed, and none of their titles, victims, descriptions, impact text or links are
  written to this repository. The public text says "N from restricted research data (counted, not listed)".

Restricted records are never merged with public ones. A restricted record that duplicates a public event is counted
once, through the public record, unless it adds a CVE link the public record lacks. `tests/test_incidents.py`
checks that no restricted text or link reaches a public file.

## Sources

| id | Source | Access | Level |
|---|---|---|---|
| `vcdb` | VERIS Community Database | GitHub zip | full |
| `ransomwatch` | ransomwatch leak-site archive 2020–2025 | GitHub raw | full |
| `ransomware_live` | Ransomware.live API v2 (victims month by month, backfilled from `TW_RL_BACKFILL_FROM`, plus press-reported attacks) | api.ransomware.live | full |
| `eurepoc` | European Repository of Cyber Incidents (latest Zenodo version) | CSV | full |
| `csis` | CSIS Significant Cyber Incidents | page parsed | full |
| `attack` | MITRE ATT&CK campaigns | GitHub STIX | full |
| `news` | 24 curated cyber, government and vendor feeds (`feeds.json`) | RSS / Atom | full |
| `directory` | Feeds of the 9,497 outlets in `outlets.json` (Worldwide News Outlet Directory) | see below | full |
| `import:<file>` | Files in the store's `imports/`, e.g. `import:cedb`, the UMD Cyber Events Database export (docs/INCIDENT_IMPORTS.md) | CSV / JSON | aggregate |

**Outlet directory feeds.** Each run (1) resolves up to `TW_RESOLVE_PER_RUN` (450) outlet websites from their
directory listing pages, gently (`TW_RESOLVE_WORKERS` 3 at a time, `TW_RESOLVE_DELAY` 0.5 s apart, stopping after
`TW_RESOLVE_BREAKER` 15 failures in a row). A page that fails to load is retried after 3 days, up to 4 tries; a page
that loads without a website is not. (1b) Outlets still without a website (no website on the listing, 2+ failed
loads, or no listing) are looked up on Wikidata, up to `TW_WIKIDATA_PER_RUN` (250, 0 = off) in at most
`TW_WIKIDATA_MAX_SECONDS` (600): an item whose label or alias equals the outlet name and that names the outlet's
country gives its official website (P856); ambiguous matches are dropped, and misses are asked again after 90 days.
(2) looks for a feed on up to `TW_DISCOVER_PER_RUN` (500) websites (`<link rel=alternate>`,
then common paths), and (3) reads the `TW_POLL_PER_RUN` (700) least recently read feeds. These are general news
outlets, so an item must name a cyber event outright (multilingual filter `CYBER_STRICT`: cyberattack, ransomware,
data breach, DDoS, CVE … in English, Spanish, French, German, Italian, Portuguese, Turkish, Indonesian, Russian,
Ukrainian, Chinese, Japanese, Korean and Arabic) before the usual event classification. A feed that fails five
times is rediscovered after 60 days. Progress (outlets with a website, websites from Wikidata, listings not tried,
failing or without a website, feeds found, polled) is in `index.json → directory`. Polling cycles through every
known feed about every two weeks.

News and directory items stay `reported` leads (`news-latest.json` in the store). Nothing is promoted into the
curated cyber-event log automatically. Feed text is untrusted input: plain text only, https links only, nothing
executed.

## Monthly Summary page

`build_incidents.py` also writes `threatwatch/data/incidents/monthly/index.json` and one file per month
(`YYYY-MM.json`, last 12 months) for `threatwatch/monthly.html`: every incident in the store for the month (after
de-duplication), counted by attack type, industry, country, threat actor, status, week and likely business impact,
plus the vendors whose products were exploited (CISA KEV additions that month and CVEs named by the month's
incidents). Incidents from `full` datasets are listed (up to 2,500 a month); `aggregate` ones are counted only.

Business impact uses seven categories (`IMPACTS` in `scripts/tw/incidents.py`): operational disruption; revenue
loss and financial theft; extortion; data loss or corruption; data theft and exposure; supply-chain disruption;
safety and physical damage. Each incident gets every category its attack type, industry and report text point to,
so the page calls it *likely* impact. Recovery, legal and reputational costs follow almost every incident and are
noted rather than counted.

## Where users see it: "Why remediate: attack precedent"

Built by `threatwatch/assets/tw-precedent.js` from the public enrichment and CISA KEV, so every surface says the same:
* **CVE page** (`validate.html?cve=…`): a "Used in past attacks" risk badge and, under the badges, the panel
  **Why remediate: attack precedent** with a verdict (Used in recorded attacks / Its type of vulnerability has been
  used in attacks / No recorded attack precedent), the CVE's incidents (count, dates, types, sectors, actors, records
  exposed, examples from listable datasets), its weakness type's exploitation record with precedent CVEs, and
  **Copy remediation justification**: a plain-text paragraph for a ticket, change request or risk register.
* **Investigation Center** stage 8 *Remediate* opens with the same panel; stage 1 *Events* lists the incidents.
* **Daily Brief** section 2: an *Attack precedent* row (table) or sentence for each prioritized CVE, so the
  morning brief and email carry the justification too.

## Correlation

| File | Keyed by | What it answers |
|---|---|---|
| `cve-history.json` | CVE | Incidents naming the CVE (ID or well-known nickname such as Log4Shell, Citrix Bleed), first/last seen, types, sectors, countries, actors, records exposed, listed examples (full datasets only), `unlisted` count, KEV ransomware flag, ATT&CK groups/campaigns, impact line |
| `cwe-history.json` | CWE | Known-exploited (KEV) and ransomware-used CVEs of the weakness, the incidents behind them, most exploited vendors, current CVEs of the same type |
| `product-history.json` | `vendor|product` | Incidents linked by CVE, or by naming both the vendor and a distinctive product |

A link means a source associated the CVE or product with the incident, not proof the CVE caused it.

## Running locally

```
TW_INCIDENTS_STORE=/path/to/store python scripts/build_incidents.py            # everything (needs internet)
python scripts/build_incidents.py --only vcdb,attack,imports                     # a subset
python scripts/build_incidents.py --src DIR    # offline: vcdb.json.zip|vcdb.json, ransomwatch.json, rl-*.json,
                                               #   eurepoc.csv, csis.html, enterprise-attack.json, feed-<id>.xml
python -m unittest tests.test_incidents -v
```

## Major-company incidents in general news
Security-trade feeds miss many incidents that only mainstream outlets (Reuters, AP) report, so `feeds.json` also
reads news searches (`kind: aggregator`); the outlet is taken from the end of each headline. Every news and outlet
record, new or stored, is refined on each build (`refine_news`): well-known organisations (`KNOWN_ORGS`) set the
victim and industry; an attack through a vendor or service provider is typed **Supply chain** (third party) even
when an extortion group is named; a headline in which the organisation confirms, discloses or states the incident
is **confirmed**; an alleged or unverified breach is **claimed** and gets no business impact until it is established.
