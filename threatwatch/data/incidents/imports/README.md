# Analyst imports

Drop CSV (UTF-8, header row) or JSON (a list of objects, or {"data": [...]}) exports here. `scripts/build_incidents.py` reads every `*.csv` on each run.
Recognised columns (case-insensitive, first match wins): date (`event_date`, `date`, `start_date`), title
(`title`, `event_title`, `name`), description, victim (`organization`, `victim`, `target`), country, sector
(`industry`, `sector`), type (`event_type`, `type`, `attack_type`), actor, actor_type, motive, url (`source_url`,
`url`, `link`). CVE IDs anywhere in a row are picked up.

Use it for datasets that need registration or have no public API:
- University of Maryland Cyber Events Database: sign in at https://cybereventsdatabase.org/dashboard and use
  Dataset Download → JSON. Its fields (slug, event_date, actor, actor_type, organization, industry_code, motive,
  event_type, event_subtype, magnitude, duration, scope, description, source_url, country, actor_country) are mapped
  automatically; magnitude/duration/scope become the incident's `effect`. The site states no licence: this repository
  is public, so committing an export republishes it. Confirm reuse terms with UMD before committing one.
- CFR Cyber Operations Tracker export
- Hackmageddon timeline sheets
Imported rows are labelled `reported` with the file name as their dataset.

## Private data (never published)
Put licensed or restricted exports in `imports/private/`. That folder is in `.gitignore`, so git will not commit it,
and the build reads only files directly in `imports/`, so nothing in it reaches the public data or the website.
The UMD Cyber Events Database export is used this way: correlated privately, not published.
