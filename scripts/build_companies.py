#!/usr/bin/env python3
"""Rebuild threatwatch/data/incidents/companies.json from the public monthly files (the Incident History build
does this on every run; use this to rebuild it on its own)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tw import companies as CO  # noqa: E402
from tw.common import REPO_ROOT, iso, now_utc  # noqa: E402

out = REPO_ROOT / "threatwatch" / "data" / "incidents"
doc = {**CO.build(out / "monthly"), "generatedAt": iso(now_utc())}
(out / "companies.json").write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
print(len(doc["orgs"]), "organisations")
