# AEGIS redesign — Version 2: Global Intelligence Portal

Prototype branch `redesign/global-intelligence-portal`. Design direction: a premium intelligence
publication combined with cybersecurity research capabilities, emphasising readability, credibility,
executive communication and public accessibility.

| Component | Design |
|---|---|
| Navigation | Horizontal header with grouped menus (Intelligence / Vulnerabilities / Investigations / Monitoring / Resources) |
| Background | Soft Gray `#F5F7FA`, white content surfaces |
| Header | Deep Navy `#0B1726` |
| Accent | Navy and Intelligence Blue |
| Typography | Inter (interface and reading), IBM Plex Mono (identifiers) |
| Content width | Consistent centred 1440px layout; 860px reading column for reports |
| Information density | Low to moderate, editorial hierarchy (lead assessment → numbers → summary → map → developments) |
| Primary audience | Executives, researchers and public visitors |

The Threat Map keeps a dark analytical canvas inside the light portal. All data is read live from
`global-intelligence/data/` and `threatwatch/data/` — no sample data.
