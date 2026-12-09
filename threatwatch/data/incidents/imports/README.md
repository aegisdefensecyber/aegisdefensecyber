# Analyst imports

Drop CSV exports here (UTF-8, header row). `scripts/build_incidents.py` reads every `*.csv` on each run.
Recognised columns (case-insensitive, first match wins): date (`event_date`, `date`, `start_date`), title
(`title`, `event_title`, `name`), description, victim (`organization`, `victim`, `target`), country, sector
(`industry`, `sector`), type (`event_type`, `type`, `attack_type`), actor, actor_type, motive, url (`source_url`,
`url`, `link`). CVE IDs anywhere in a row are picked up.

Use it for datasets that need registration or have no public API:
- University of Maryland Cyber Events Database (register at https://cissm.umd.edu/cyber-events-database)
- CFR Cyber Operations Tracker export
- Hackmageddon timeline sheets
Imported rows are labelled `reported` with the file name as their dataset.
