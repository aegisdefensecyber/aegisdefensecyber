# Cyber incident history and CVE correlation

Past and present cyber incidents, normalised to the AEGIS cyber-event types and joined to CVEs, weakness types
(CWE) and products, so analysts can see where a CVE, or a kind of vulnerability, has been used before and with
what result. Built by `scripts/build_incidents.py` (module `scripts/tw/incidents.py`), daily, by
`.github/workflows/incident-history.yml`.

## Sources

| id | Source | Coverage | Access | Evidence level |
|---|---|---|---|---|
| `vcdb` | VERIS Community Database (Verizon) | ~11k publicly disclosed incidents, mostly 2010 onward, CVE fields | GitHub zip | reported |
| `ransomwatch` | ransomwatch leak-site archive | ~16k victim posts, 2020 – mid 2025 (archived) | GitHub raw | claimed |
| `ransomware_live` | Ransomware.live API v2 (free, no key) | victims month by month (backfills from `TW_RL_BACKFILL_FROM`, 6 months per run) + press-reported attacks | api.ransomware.live | claimed / reported |
| `eurepoc` | European Repository of Cyber Incidents | politically significant incidents 2000 onward, expert-coded | Zenodo latest version (CSV) | confirmed |
| `csis` | CSIS Significant Cyber Incidents | major incidents since 2006 | page parsed ("Month YYYY:" entries) | reported |
| `attack` | MITRE ATT&CK campaigns | dated, attributed campaigns | GitHub STIX | attributed |
| `news` | 24 feeds in `threatwatch/data/incidents/feeds.json` (trade press, CISA, UK NCSC, vendor research) | rolling; items accumulate | RSS / Atom | reported |
| `imports` | analyst CSVs in `threatwatch/data/incidents/imports/` | anything without an API | CSV | reported |

**Needs you:** the University of Maryland Cyber Events Database (≈18k events, 2014 on) needs a sign-in at
https://cybereventsdatabase.org/dashboard (Dataset Download → JSON). The site states no licence and this repository
is public, so check reuse terms with UMD before committing an export to `imports/` (see the README there).
The same works for a CFR Cyber Operations Tracker export or Hackmageddon sheets.

Only items that describe an event are kept from feeds (attack, breach, ransomware, outage, DDoS, exploitation,
espionage, theft, supply chain, advisory). Feed text is untrusted input: it is stored as plain text, links must be
https, and nothing is executed or followed.

## Event types and evidence

Types are the AEGIS cyber-event types (`scripts/tw/cyber_events.py`) plus one history-only type, *Error / physical
loss* (lost devices, misdelivery: VCDB). Status: `confirmed` (EuRepoC), `reported` (news, VCDB, CSIS, imports),
`claimed` (leak-site posts), `attributed` (ATT&CK). News-derived items are **never** promoted into the curated
cyber-event log automatically. `news-latest.json` (last 30 days) is a lead list for the Global Intelligence source
scan; the editorial rules in docs/GLOBAL_INTELLIGENCE.md still apply. The 24 cyber outlets were also added to
`global-intelligence/editorial/sources.json` (`cyber-*`, role `reporting`, `feed_verified: false`).

Records describing the same event (same month, same normalised victim, same type) are merged across datasets;
their sources and dataset list are combined and the strongest evidence level is kept.

## Correlation

| File | Keyed by | What it answers |
|---|---|---|
| `cve-history.json` | CVE | Incidents naming the CVE (VCDB, EuRepoC, CSIS text, ATT&CK, news), first/last seen, types, sectors, countries, actors, records exposed, sample incidents, KEV ransomware flag, ATT&CK groups/campaigns, one-line impact |
| `cwe-history.json` | CWE | How many catalog CVEs of this weakness are known exploited (KEV) and used by ransomware, the incidents behind them, most exploited vendors, and **current** CVEs of the same type (published in the last 90 days, KEV first, then EPSS, CVSS) |
| `product-history.json` | `vendor|product` (KEV names) | Incidents linked by CVE, or by naming both the vendor and a distinctive product name |

The CVE page (`validate.html?cve=…`) shows this as **Historical use: incidents and weakness type**. A link
means the source associated the CVE or product with the incident; it does not prove the CVE caused it.

## Output files (`threatwatch/data/incidents/`)

`events/<year>.json` (incidents, newest first) · `index.json` (counts, per-source health, feed health) ·
`news-latest.json` · the three correlation files · `state.json` (Ransomware.live backfill progress, last run) ·
`feeds.json` (configuration) · `imports/` (configuration). Generated files are rewritten only when content changes.

## Failure handling

Every source is isolated. A failing source keeps its last good records (status `stale` in `index.json → sources`,
a warning annotation on the run, a row in the step summary) and the rest still publish. `news` and
`ransomware_live` accumulate: items that drop out of a feed are kept. The run fails only if no source at all can be
loaded, and then nothing is written.

## Running locally

```
python scripts/build_incidents.py                       # everything (needs internet)
python scripts/build_incidents.py --only vcdb,attack    # a subset
python scripts/build_incidents.py --src DIR             # offline: vcdb.json.zip|vcdb.json, ransomwatch.json,
                                                        #   rl-*.json, eurepoc.csv, csis.html,
                                                        #   enterprise-attack.json, feed-<id>.xml
python -m unittest tests.test_incidents -v
```

Actions → **Incident History** → *Run workflow* rebuilds on demand (optionally only some sources).
