"""Significance scoring v1.2 (AEGIS Weighting and Tracking Criteria v1.1 + option C and floor F15, 3 Dec 2026).

The 18 archetype cases are the regression fixtures from the review Sheet (revision 12): a weight or floor
change that re-introduces an under-ranking fails here before it reaches the site. Final scores reflect
option C (unknown exposure, adversary and chain earn no midpoint credit).
"""
import copy
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw import scoring as S  # noqa: E402

CFG = json.loads((ROOT / "threatwatch" / "data" / "validation" / "scoring.json").read_text())
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
N = None  # unknown

# (case, ratings: evidence, feasibility, impact, exposure, likelihood, adversary, chain), floors, expected tier, v1.1 final
SPEC = [
    ("1 KEV local privesc, ransomware", (1, .25, .75, .5, .2, 1, .75), ["F2", "F3"], "High", 75),
    ("2 day-0 pre-auth RCE, VPN", (0, 1, 1, 1, N, N, N), ["F4", "F5"], "High", 70),
    ("3 IdP auth bypass, public PoC", (.5, 1, 1, 1, .4, N, .5), ["F4", "F13"], "High", 74),
    ("4 MFT traversal, EPSS 0.40", (.5, .75, .5, 1, .8, .5, N), ["F7", "F13", "F15"], "High", 65),
    ("5 browser zero-day UAF", (1, .5, .75, 1, N, .5, .5), ["F2"], "High", 75),
    ("6 kernel local DoS", (0, .25, 0, .5, .04, 0, 0), [], "Ledger only", 12.9),
    ("7 small-plugin XSS", (0, .5, .25, .25, .1, 0, 0), [], "Ledger only", 19.75),
    ("8 hypervisor escape, PoC", (.5, .25, 1, 1, .2, N, 1), ["F10", "F13"], "High", 65),
    ("9 EOS edge router RCE", (0, 1, 1, 1, N, N, N), ["F4", "F11"], "High", 70),
    ("10 malicious npm package", (1, 1, 1, .75, N, N, .75), ["F12"], "Critical", 90),
    ("11 SSRF to cloud credentials", (0, .5, .75, .75, .1, N, 1), ["F14"], "Emerging", 50),
    ("12 internal deserialization RCE, MSF", (.5, 1, 1, .5, .75, N, N), ["F6", "F13"], "High", 67.5),
    ("13 rare-config DoS", (0, .25, .25, .25, .01, 0, 0), [], "Ledger only", 13.85),
    ("14 2015 router newly in KEV", (1, 1, 1, .5, .8, 1, .25), ["F1", "F2"], "Critical", 90),
    ("15 firewall auth bypass, no CVE yet", (N, 1, 1, 1, N, N, N), ["F4", "F8"], "High", 72.5),
    ("16 KEV info disclosure CVSS 4.3", (1, .75, .25, .5, .3, N, .25), ["F2"], "High", 70),
    ("17 PoC local privesc CVSS 5.5", (.5, .25, .75, .5, .1, 0, .25), ["F13"], "Emerging", 45),
    ("18 medium web flaw EPSS 0.35", (0, .5, .25, .5, .7, N, 0), ["F7"], "Emerging", 50),
]
V1_TIERS = ["Emerging", "Emerging", "High", "High", "High", "Ledger only", "Ledger only", "Emerging", "Emerging", "High",
            "Watch", "High", "Ledger only", "High", "Emerging", "Emerging", "Watch", "Watch"]
ORDER = [t["name"] for t in CFG["tiers"]]


def ratings(t):
    return dict(zip(S.DIMENSIONS, t))


def all_wired(cfg):
    c = copy.deepcopy(cfg)
    for f in c["floors"]:
        f["wired"] = True
    return c


def rec(cve="CVE-2099-1000", vendor="examplecorp", product="widget", desc="Synthetic flaw.", vector=None, cwes=(),
        kev=None, sources=(), pocs=None, detections=(), intel=None, itw=None, zero_day=False):
    srcs = [{"source": s, "date": "2026-11-01", "url": "https://example.com/src"} for s in sources]
    return {"cve": cve, "vendor": vendor, "product": product, "title": None, "description": desc,
            "cvss": {"vector": vector} if vector else None, "cwes": list(cwes), "affected": [],
            "kev": kev, "exploitation": {"zeroDay": zero_day, "inTheWild": bool(srcs) if itw is None else itw,
                                         "sources": srcs},
            "pocs": pocs or {"count": 0, "metasploit": [], "exploitdb": [], "github": []},
            "detections": list(detections), "intel": intel or {}}


def run(r, epss=None, cfg=CFG, **kw):
    out, errs = S.score_all({r["cve"]: r}, {r["cve"]: list(epss)} if epss else {}, cfg, NOW, kw.get("deltas"))
    return out[r["cve"]], errs


GITHUB_POC = {"count": 1, "metasploit": [], "exploitdb": [], "github": [{"repo": "x/poc", "url": "https://github.com/x/poc"}]}


class SpecCases(unittest.TestCase):
    """The review Sheet's 18 archetypes, scored exactly as the Sheet scores them (all floors wired)."""

    def test_v11_matches_sheet(self):
        cfg = all_wired(CFG)
        for name, t, floors, expected, final in SPEC:
            with self.subTest(name):
                res = S.combine_scores(ratings(t), floors, cfg)
                self.assertEqual(res["tier"], expected)
                self.assertAlmostEqual(res["finalScore"], final, places=2)

    def test_no_case_under_or_over_ranked(self):
        cfg = all_wired(CFG)
        for name, t, floors, expected, _ in SPEC:
            with self.subTest(name):
                self.assertEqual(S.combine_scores(ratings(t), floors, cfg)["tier"], expected)

    def test_v10_weights_reproduce_the_old_misses(self):
        v1 = copy.deepcopy(CFG)
        v1["weights"] = {"evidence": 25, "feasibility": 20, "impact": 15, "exposure": 20, "likelihood": 10,
                         "adversary": 5, "chain": 5}
        v1["unknownFactor"] = 0
        v1["unknownFactors"] = {}
        under = 0
        for (name, t, _, expected, _), old in zip(SPEC, V1_TIERS):
            with self.subTest(name):
                tier = S.combine_scores(ratings(t), [], v1)["tier"]
                self.assertEqual(tier, old)
                under += ORDER.index(tier) > ORDER.index(expected)
        self.assertEqual(under, 11)

    def test_unknown_factors_option_c(self):
        # likelihood unknown: half of 10; adversary and chain unknown: no midpoint credit (option C)
        res = S.combine_scores(ratings((0, 1, 1, 1, N, N, N)), [], CFG)
        self.assertEqual((res["scoreLower"], res["scoreMid"], res["scoreUpper"]), (55, 60, 75))
        self.assertEqual(res["decidedBy"], "weights")
        # unknown exposure no longer lifts an ordinary flaw into Emerging
        self.assertEqual(S.combine_scores(ratings((0, 1, .75, N, 0, N, N)), [], CFG)["tier"], "Watch")

    def test_unwired_floor_is_ignored(self):
        res = S.combine_scores(ratings((0, .5, .25, .5, .1, 0, 0)), ["F8"], CFG)  # F8 not wired in v1.1
        self.assertEqual(res["floorsFired"], [])


class RecordScoring(unittest.TestCase):
    """Ratings and floors derived from real record fields."""

    def test_f5_needs_a_known_product_class(self):
        body = dict(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", desc="Unauthenticated remote code execution.")
        plugin, _ = run(rec(vendor="smallshop", product="gallery_plugin", **body), epss=(0.001, 0.2))
        self.assertNotIn("F5", plugin["floorsFired"])
        self.assertFalse(plugin["tracked"])  # low EPSS, unknown product: not tracked
        day0, _ = run(rec(vendor="smallshop", product="gallery_plugin", **body))
        self.assertEqual(day0["tier"], "Emerging")  # day 0, no EPSS yet: provisionally tracked until EPSS arrives
        tomcat, _ = run(rec(cve="CVE-2099-1002", vendor="apache", product="tomcat", **body))
        self.assertIn("F5", tomcat["floorsFired"])

    def test_likely_on_strategic_product_is_high(self):
        r = rec(vendor="progress", product="moveit_transfer", desc="Path traversal in the upload handler.",
                vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N")
        s, _ = run(r, epss=(0.40, 0.99))
        self.assertIn("F15", s["floorsFired"])
        self.assertEqual(s["tier"], "High")

    def test_kev_low_cvss_is_high(self):
        r = rec(desc="Information disclosure in the admin page.", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                cwes=["CWE-200"], kev={"dateAdded": "2026-10-01", "ransomware": "unknown"}, sources=["CISA KEV"])
        s, errs = run(r)
        self.assertEqual((s["tier"], s["decidedBy"], errs), ("High", "F2", []))
        self.assertIn("kev", s["trackingSignals"])

    def test_vulncheck_kev_counts_as_kev(self):
        r = rec(vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", sources=["VulnCheck KEV"])
        s, _ = run(r)
        self.assertEqual(s["ratings"]["evidence"], 1.0)
        self.assertIn("F2", s["floorsFired"])
        self.assertEqual(s["tier"], "High")

    def test_poc_only_low_cvss_is_tracked(self):
        r = rec(desc="Local privilege escalation in the service.", vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                pocs=GITHUB_POC)
        s, _ = run(r)
        self.assertEqual((s["tier"], s["decidedBy"]), ("Emerging", "F13"))
        self.assertTrue(s["tracked"])

    def test_likely_by_epss_is_tracked(self):
        r = rec(desc="Reflected cross-site scripting.", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", cwes=["CWE-79"])
        s, _ = run(r, epss=(0.35, 0.97))
        self.assertEqual((s["tier"], s["decidedBy"]), ("Emerging", "F7"))
        self.assertIn("likely", s["trackingSignals"])

    def test_likely_by_7_day_rise(self):
        r = rec(cve="CVE-2099-1001", desc="Cross-site scripting.", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
        s, _ = run(r, epss=(0.07, 0.9), deltas={"CVE-2099-1001": 0.06})
        self.assertIn("F7", s["floorsFired"])

    def test_day0_preauth_rce_on_edge_is_high(self):
        r = rec(vendor="fortinet", product="fortios", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                desc="Allows a remote unauthenticated attacker to execute arbitrary code via crafted requests.")
        s, _ = run(r)
        self.assertEqual(s["ratings"]["exposure"], 1.0)
        self.assertIsNone(s["ratings"]["likelihood"])  # no EPSS yet: unknown, not 0
        self.assertEqual((s["tier"], s["decidedBy"]), ("High", "F4"))

    def test_ssrf_to_cloud_credentials_is_emerging(self):
        r = rec(cwes=["CWE-918"], vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
                desc="Server-side request forgery lets an attacker retrieve cloud instance metadata credentials.")
        s, _ = run(r, epss=(0.02, 0.6))
        self.assertIn("F14", s["floorsFired"])
        self.assertEqual(s["tier"], "Emerging")

    def test_noise_is_not_tracked(self):
        r = rec(vendor="linux", product="linux_kernel", desc="A flaw may cause a denial of service (crash).")
        s, errs = run(r, epss=(0.0004, 0.05))
        self.assertFalse(s["tracked"])
        self.assertEqual((s["floorsFired"], s["trackingSignals"], errs), ([], [], []))

    def test_ransomware_local_privesc_is_high(self):
        r = rec(vendor="microsoft", product="windows", desc="Elevation of privilege in a kernel driver.",
                vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                kev={"dateAdded": "2026-09-09", "ransomware": "known"}, sources=["CISA KEV"])
        s, _ = run(r)
        self.assertEqual((s["tier"], s["decidedBy"]), ("High", "F3"))
        self.assertEqual(s["ratings"]["adversary"], 1.0)

    def test_hypervisor_escape_with_poc_is_high(self):
        r = rec(vendor="vmware", product="esxi", vector="CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
                desc="A guest-to-host escape in the virtual device.", pocs=GITHUB_POC)
        s, _ = run(r)
        self.assertEqual((s["tier"], s["decidedBy"]), ("High", "F10"))

    def test_repeat_targeting_floor(self):
        old = rec(cve="CVE-2099-2000", vendor="acme", product="portal", kev={"dateAdded": "2026-05-01"},
                  sources=["CISA KEV"], desc="Remote code execution.", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        new = rec(cve="CVE-2099-2001", vendor="acme", product="portal", desc="Authenticated remote code execution.",
                  vector="CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")
        out, _ = S.score_all({"CVE-2099-2000": old, "CVE-2099-2001": new}, {}, CFG, NOW)
        self.assertIn("F9", out["CVE-2099-2001"]["floorsFired"])
        self.assertNotIn("F9", out["CVE-2099-2000"]["floorsFired"])  # a KEV entry does not trigger F9 on itself

    def test_output_is_deterministic_and_has_no_timestamps(self):
        r = rec(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", desc="Remote code execution.")
        a, _ = run(r, epss=(0.123456, 0.9))
        b, _ = run(copy.deepcopy(r), epss=(0.123456, 0.9))
        self.assertEqual(a, b)
        self.assertFalse({k for k in a if "At" in k or "time" in k.lower()})
        self.assertEqual(a["ratings"]["likelihood"], 0.25)  # EPSS 0.12 / 0.5 rounded to a 0.05 step


class Gates(unittest.TestCase):
    def test_shipped_config_is_valid(self):
        self.assertEqual(S.validate_config(CFG), [])

    def test_config_errors(self):
        bad = copy.deepcopy(CFG)
        bad["weights"]["impact"] = 25  # sum 105
        self.assertTrue(any("sum to 100" in e for e in S.validate_config(bad)))
        bad = copy.deepcopy(CFG)
        bad["tiers"][1]["minimum"] = 90  # not descending
        self.assertTrue(any("descend" in e for e in S.validate_config(bad)))
        bad = copy.deepcopy(CFG)
        next(f for f in bad["floors"] if f["id"] == "F13")["score"] = 30  # would drop PoC-only CVEs
        self.assertTrue(any("F13" in e for e in S.validate_config(bad)))
        bad = copy.deepcopy(CFG)
        next(f for f in bad["floors"] if f["id"] == "F2")["wired"] = False
        self.assertTrue(any("F2" in e for e in S.validate_config(bad)))

    def test_hard_rule_breach_is_reported(self):
        bad = copy.deepcopy(CFG)
        next(f for f in bad["floors"] if f["id"] == "F13")["score"] = 30  # bypass validate_config on purpose
        r = rec(vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", desc="Minor flaw.", pocs=GITHUB_POC)
        _, errs = run(r, cfg=bad)
        self.assertTrue(errs and "hard tracking rule" in errs[0])

    def test_epss_deltas(self):
        def fake(url):
            self.assertIn("scope=time-series", url)
            self.assertIn("CVE-2099-0001", url)
            self.assertNotIn("CVE-2099-0002", url)  # 0.01 now: cannot have risen by 0.05
            self.assertNotIn("CVE-2099-0003", url)  # already above the level threshold
            return {"data": [{"cve": "CVE-2099-0001", "epss": "0.08", "date": "2026-12-02", "time-series": [
                {"date": "2026-12-01", "epss": "0.07"}, {"date": "2026-11-25", "epss": "0.02"},
                {"date": "2026-11-20", "epss": "0.01"}]}]}
        d = S.epss_deltas({"CVE-2099-0001": [0.08, 0.9], "CVE-2099-0002": [0.01, 0.5],
                           "CVE-2099-0003": [0.4, 0.99]}, CFG, fake)
        self.assertEqual(d, {"CVE-2099-0001": 0.06})


if __name__ == "__main__":
    unittest.main()
