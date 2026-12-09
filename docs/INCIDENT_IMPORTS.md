# Analyst imports (private incident store)

Imports live in the **private backend repository**, folder `incidents/imports/`, never in this public repository.
`scripts/build_incidents.py` reads every `*.csv` and `*.json` there on each run (CSV: UTF-8 with a header row; JSON: a
list of objects or `{"data": [...]}`).

Recognised columns (case-insensitive, first match wins): date (`event_date`, `date`, `start_date`, `reported_date`),
title (`title`, `event_title`, `name`), description, victim (`organization`, `victim`, `target`), country, sector
(`industry`, `sector`), NAICS (`industry_code`), type (`event_type`, `type`, `attack_type`), `event_subtype`, actor,
actor_type, actor_country, motive, url (`source_url`, `url`, `link`), key (`slug`, `id`). CVE IDs and well-known
vulnerability nicknames anywhere in a row are picked up. UMD Cyber Events Database fields `magnitude`, `duration`,
`scope`, `org_data`, `cust_data` and `ip` become the incident's `effect`.

## Publication level
Imports are **restricted by default**: their incidents count toward the public CVE / weakness-type / product
enrichment (totals, types, sectors, actors) but are never listed one by one, and none of their titles, victims,
descriptions or links leave the private store. To change a dataset's level, set it in `incidents/datasets.json` in
the private repository, for example `{"import:cedb": "aggregate"}` or `"full"` once the data owner allows
republication. The dataset id is `import:` plus the file name without extension.

## UMD Cyber Events Database
Sign in at https://cybereventsdatabase.org/dashboard → Dataset Download → JSON, and commit the file to
`incidents/imports/cedb.json` in the private repository (keep the name so the dataset id stays `import:cedb`).
The site states no licence; it stays restricted until UMD confirms reuse terms.
