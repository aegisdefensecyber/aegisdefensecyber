# AEGIS Version 2.1 — Variant C: Intelligence Desk

Branch `redesign/enterprise-intelligence`. Implements the *AEGIS Version 2.1 Design Specification* on top of Version 2:
persistent header (AEGIS, universal search, update status, subscription), persistent left navigation, page title /
purpose / freshness, perspective selector (Global · My Region · My Sector · My Interests · My Watchlist, or the
vulnerability and alert sets), context filters, and the three-column workspace — **Understand** (assessment, 25%) ·
**Explore** (workspace, 55%) · **Quantify** (statistics, 20%) — with every existing capability kept below it.

The three panels share one context: selecting a country, CVE, advisory, alert or graph node updates the assessment and the
statistics together. Unknown information is labelled *Unknown*, never zero. Only Overview and Global Intelligence use the
geographic map; vulnerability and monitoring pages use tables; the Investigation Center uses the relationship graph.

Variant C visual treatment: Intelligence Desk. All three 2.1 variants share the same architecture and data; they differ in
header/navigation colour, map style (markers) and panel/statistic styling. Light theme by default, dark mode in the header.
