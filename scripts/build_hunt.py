#!/usr/bin/env python3
"""Build the threat hunting & investigation dataset (threatwatch/data/hunt/).

Runs in the twice-daily workflow after the brief and catalog. It never blocks publishing:

* each source is fetched with a shallow sparse git clone (rule files are read, never executed);
* a source that fails, or returns far fewer records than last time, keeps its last known valid
  records (taken from the published shards) and is labelled stale with its last successful date;
* a malformed or unmappable rule file is quarantined (listed in index.json) without affecting others;
* shard files are rewritten only when their content changes, which limits repository growth.

Usage: build_hunt.py [--src DIR] [--attack FILE]
  --src DIR     use existing checkouts DIR/<source> instead of cloning (offline tests)
  --attack FILE use a local ATT&CK STIX bundle instead of downloading it
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tw import hunt as H  # noqa: E402
from tw import intel as I  # noqa: E402
from tw.common import DATA_DIR, fetch_text, iso, now_utc, read_json, write_json  # noqa: E402

HUNT = DATA_DIR / "hunt"
EVENTS_FILE = DATA_DIR / "validation" / "log-events.json"
MIN_KEEP = 0.5   # a source returning under half its previous rule count is treated as a failed fetch


def dump(data) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=False) + "\n"


def write_if_changed(path: Path, text: str) -> bool:
    try:
        if path.read_text(encoding="utf-8") == text:
            return False
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    return True


def clone(source: str, workdir: Path) -> tuple[Path, str]:
    meta = H.SOURCES[source]
    dest = workdir / source
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", meta["repo"] + ".git", str(dest)],
                   check=True, timeout=900, capture_output=True)
    subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", *meta["sparse"].split()],
                   check=True, timeout=900, capture_output=True)
    commit = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"], check=True, capture_output=True,
                            text=True, timeout=60).stdout.strip()
    return dest, commit


def previous_rules() -> dict[str, list[dict]]:
    """Last published records per source (for stale fallback), read back from the shards."""
    out: dict[str, dict[str, dict]] = {}
    for p in sorted((HUNT / "t").glob("*.json")):
        shard = read_json(p, {}) or {}
        tid = shard.get("id")
        for r in shard.get("rules", []):
            out.setdefault(r.get("source"), {})[r.get("id")] = r
        for l in shard.get("lolbas", []):
            e = out.setdefault("lolbas", {}).setdefault(l["name"], {**l, "lower": l["name"].lower(), "techniques": []})
            e["techniques"].append(tid)
        for a in shard.get("atomics", []):
            out.setdefault("atomic", {})[a.get("guid") or a["name"]] = {**a, "technique": tid}
    for rs in (read_json(HUNT / "cve-rules.json", {}) or {}).get("cves", {}).values():
        for r in rs:
            out.setdefault(r.get("source"), {})[r.get("id")] = r
    return {k: list(v.values()) for k, v in out.items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src")
    ap.add_argument("--attack")
    args = ap.parse_args()
    now = now_utc()
    prev_index = read_json(HUNT / "index.json", {}) or {}
    prev_src = prev_index.get("sources", {})
    warnings: list[str] = []

    # ---- MITRE ATT&CK (the backbone: without it, keep the whole previous dataset)
    try:
        text = Path(args.attack).read_text(encoding="utf-8") if args.attack else fetch_text(I.ATTACK_URL, retries=2)
        attack = H.build_attack(json.loads(text))
        if len(attack["techniques"]) < int(os.environ.get("TW_HUNT_MIN_TECHNIQUES") or 300):   # guard against a truncated download
            raise ValueError(f"only {len(attack['techniques'])} techniques")
    except Exception as exc:   # noqa: BLE001
        msg = f"MITRE ATT&CK unavailable ({type(exc).__name__}: {str(exc)[:120]}); keeping the last valid hunt dataset"
        print("WARNING:", msg)
        if prev_index:
            prev_index["stale"] = True
            prev_index["staleReason"] = msg
            prev_index["checkedAt"] = iso(now)
            write_json(HUNT / "index.json", prev_index)
        return 0

    events, ev_errs = H.load_events(read_json(EVENTS_FILE, {}))
    warnings += [f"log-events.json: {e}" for e in ev_errs]

    prev = None
    work = Path(tempfile.mkdtemp(prefix="twhunt-"))
    rules: list[dict] = []
    lolbas: list[dict] = []
    atomics: list[dict] = []
    quarantined: list[dict] = []
    status: dict[str, dict] = {}
    try:
        for source in list(H.RULE_SOURCES) + ["lolbas", "atomic"]:
            meta = H.SOURCES[source]
            st = {k: meta[k] for k in ("name", "repo", "licence", "licenceUrl", "mode", "attribution")}
            try:
                if args.src:
                    root, commit = Path(args.src) / source, "local"
                    if not root.is_dir():
                        raise FileNotFoundError(root)
                else:
                    root, commit = clone(source, work)
                if source == "atomic":
                    got = []
                    for f in sorted((root / "atomics" / "Indexes" / "Indexes-CSV").glob("*-index.csv")):
                        got += H.atomic_tests(f.read_text(encoding="utf-8", errors="replace"), f.stem.replace("-index", ""))
                    seen = set()
                    got = [a for a in got if not (a["guid"] in seen or seen.add(a["guid"]))]
                    bad, skipped = [], 0
                else:
                    got, bad, skipped = H.normalise_files(source, root, warnings.append)
                before = (prev_src.get(source) or {}).get("count") or 0
                if before and len(got) < before * MIN_KEEP:
                    raise ValueError(f"returned {len(got)} records, previously {before}")
                st.update({"status": "ok", "commit": commit, "count": len(got), "quarantined": len(bad),
                           "skipped": skipped, "lastSuccess": iso(now)})
                quarantined += bad
            except Exception as exc:   # noqa: BLE001
                msg = f"{type(exc).__name__}: {str(exc)[:160]}"
                if prev is None:
                    prev = previous_rules()
                got = prev.get(source, [])
                old = prev_src.get(source) or {}
                st.update({"status": "stale" if got else "failed", "error": msg, "commit": old.get("commit"),
                           "count": len(got), "lastSuccess": old.get("lastSuccess")})
                warnings.append(f"{meta['name']}: {msg}; " + ("using the last valid records" if got else "no previous records"))
            status[source] = st
            if source == "lolbas":
                lolbas = got
            elif source == "atomic":
                atomics = got
            else:
                rules += got
    finally:
        shutil.rmtree(work, ignore_errors=True)

    out = H.assemble(attack, rules, lolbas, atomics, events)
    changed = 0
    keep = set()
    for tid, shard in out["shards"].items():
        name = f"{tid}.json"
        keep.add(name)
        changed += write_if_changed(HUNT / "t" / name, dump(shard))
    for p in (HUNT / "t").glob("*.json"):
        if p.name not in keep:
            p.unlink()
            changed += 1
    changed += write_if_changed(HUNT / "cve-rules.json", dump({"schemaVersion": 1, "cves": dict(sorted(out["cveRules"].items()))}))
    changed += write_if_changed(HUNT / "entities.json", dump({"schemaVersion": 1, **out["entities"]}))
    changed += write_if_changed(HUNT / "events.json", dump({"schemaVersion": 1, "note": "AEGIS-curated summaries; each cites vendor documentation. Evidence to collect, not proof of compromise.",
                                                             "events": events}))
    index = {
        "schemaVersion": 1, "generatedAt": iso(now), "attackVersion": attack.get("version"),
        "stale": any(s["status"] != "ok" for s in status.values()),
        "sources": status, "references": H.REFERENCES, "tactics": attack["tactics"],
        "techniques": out["techIndex"],
        "counts": {"techniques": len(out["shards"]), "rules": len(rules), "cveRules": sum(len(v) for v in out["cveRules"].values()),
                   "lolbas": len(lolbas), "atomics": len(atomics), "groups": len(attack["groups"]), "software": len(attack["software"]),
                   "events": len(events), "quarantined": len(quarantined)},
        "quarantine": quarantined[:60],
        "warnings": warnings[:40],
        "note": "Detection content is public reference material. Rules are not validated by AEGIS; each lists its upstream status, prerequisites and false positives.",
    }
    # generatedAt changes every run; only rewrite the index when something else changed or daily
    old_cmp = json.loads(json.dumps({k: v for k, v in prev_index.items() if k not in ("generatedAt", "checkedAt")}))
    new_cmp = json.loads(json.dumps({k: v for k, v in index.items() if k not in ("generatedAt", "checkedAt")}))
    for s in list(old_cmp.get("sources", {}).values()) + list(new_cmp.get("sources", {}).values()):
        s.pop("lastSuccess", None) if isinstance(s, dict) else None
    if changed or json.dumps(old_cmp, sort_keys=True) != json.dumps(new_cmp, sort_keys=True) or \
            (prev_index.get("generatedAt") or "")[:10] != iso(now)[:10]:
        write_if_changed(HUNT / "index.json", dump(index))
    print(f"Hunt dataset: {len(out['shards'])} techniques, {len(rules)} rules, {len(quarantined)} quarantined, "
          f"{changed} files changed; " + ", ".join(f"{k} {v['status']}" for k, v in status.items()))
    for w in warnings[:10]:
        print("WARNING:", w)
    return 0


if __name__ == "__main__":
    sys.exit(main())
