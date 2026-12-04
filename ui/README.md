# AEGIS redesign — Version 3: Unified Intelligence Platform (recommended direction)

Prototype branch `redesign/enterprise-intelligence`. Design direction: the readability of an intelligence
publication combined with the functionality of an enterprise cybersecurity workstation, serving executives,
analysts, researchers and public visitors from one site.

| Component | Design |
|---|---|
| Navigation | Collapsible left sidebar (remembers your choice), grouped by Intelligence / Vulnerabilities / Investigations / Monitoring / Resources |
| Header | Universal search (`/` to focus), system status, density switch, light/dark theme switch, alerts |
| Reading pages | Light, readable content surfaces (default); full dark mode available |
| Investigation pages | Dark analytical workspace (Threat Map) |
| Typography | Inter, unified across the platform; IBM Plex Mono for identifiers |
| Information density | Adjustable (Comfortable / Compact), saved in the browser |
| Experiences | Intelligence Overview · Intelligence Explorer · Investigation Workspace |
| Records | Every CVE and event opens the same intelligence record (progressive disclosure: what happened → why it matters → evidence → what to do) with the universal actions |

All data is read live from `global-intelligence/data/` and `threatwatch/data/` — no sample data.
