# AEGIS redesign — Version 1: Intelligence Command Center

Prototype branch `redesign/intelligence-command-center`. Design direction: a professional cybersecurity
operations and intelligence workstation for analysts, vulnerability management teams, threat hunters and SOCs.

| Component | Design |
|---|---|
| Navigation | Persistent left sidebar (collapsible), grouped Intelligence / Vulnerabilities / Investigations / Monitoring / Resources |
| Header | Universal search (`/` to focus), live data status, edition, alerts badge |
| Background | Deep Navy `#0B1726`, panels Navy Slate `#142437` |
| Accent | Intelligence Blue `#2563EB`, Sky Blue `#38BDF8` |
| Typography | Inter (interface), IBM Plex Mono (CVE IDs, hashes, identifiers) |
| Density | Moderate to high, with a Comfortable / Compact switch |
| Investigation | Intelligence-record drawer on every CVE and event (details → investigate → validate → advisory → evidence → monitor → share → export) |

Files: `ui-core.js` (shared widgets, data loaders, drawer, shell), `ui.css` (tokens + components + layout),
`world.json` (Natural Earth country outlines, public domain, via world-atlas). All data is read live from
`global-intelligence/data/` and `threatwatch/data/` — no sample data.
