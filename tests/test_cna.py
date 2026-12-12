"""Vendor / product identity: CVE List (CNA, then CISA ADP) and the fallback order in build_catalog."""
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw import cna as CNA  # noqa: E402
import build_catalog as B  # noqa: E402

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


def rec(cna_aff, adp_aff=None):
    r = {"containers": {"cna": {"affected": cna_aff}}}
    if adp_aff is not None:
        r["containers"]["adp"] = [{"affected": adp_aff}]
    return r


class Identity(unittest.TestCase):
    def test_record_url_layout(self):
        self.assertEqual(CNA.record_url("CVE-2026-119106"), CNA.RAW + "2026/119xxx/CVE-2026-119106.json")
        self.assertEqual(CNA.record_url("CVE-2024-3400"), CNA.RAW + "2024/3xxx/CVE-2024-3400.json")
        self.assertEqual(CNA.record_url("CVE-2021-0920"), CNA.RAW + "2021/0xxx/CVE-2021-0920.json")
        self.assertIsNone(CNA.record_url("not-a-cve"))

    def test_cna_pair_and_vendor_prefix_stripped(self):
        self.assertEqual(CNA.identity(rec([{"vendor": "Microsoft", "product": "Microsoft Windows Server 2022"}])),
                         ("Microsoft", "Windows Server 2022"))

    def test_placeholders_fall_through_to_cisa_adp(self):
        r = rec([{"vendor": "n/a", "product": "n/a"}], [{"vendor": "ivanti", "product": "connect_secure"}])
        self.assertEqual(CNA.identity(r), ("ivanti", "connect_secure"))

    def test_partial_pair_kept(self):
        self.assertEqual(CNA.identity(rec([{"vendor": "n/a", "product": "PerfreeBlog"}])), ("", "PerfreeBlog"))
        self.assertIsNone(CNA.identity(rec([{"vendor": "n/a", "product": "n/a"}])))

    def test_lookup_caches_and_retries_missing_weekly(self):
        calls = []

        def fetch(url):
            calls.append(url)
            if "0002" in url:
                raise RuntimeError("HTTP Error 404: Not Found")
            return rec([{"vendor": "ExampleCorp", "product": "Widget"}])
        cache = {}
        n, got, errs = CNA.lookup(["CVE-2099-0001", "CVE-2099-0002"], cache, fetch, NOW, workers=1)
        self.assertEqual((n, got, errs), (2, 1, []))
        self.assertEqual(cache["found"]["CVE-2099-0001"], ["ExampleCorp", "Widget"])
        self.assertIn("CVE-2099-0002", cache["missing"])
        CNA.lookup(["CVE-2099-0001", "CVE-2099-0002"], cache, fetch, NOW, workers=1)
        self.assertEqual(len(calls), 2)  # nothing asked again within a week
        later = datetime(2026, 12, 11, tzinfo=timezone.utc)
        CNA.lookup(["CVE-2099-0001", "CVE-2099-0002"], cache, fetch, later, workers=1)
        self.assertEqual(len(calls), 3)  # only the missing one is retried

    def test_network_errors_are_not_cached_as_missing(self):
        def boom(url):
            raise RuntimeError("timed out")
        cache = {}
        n, got, errs = CNA.lookup(["CVE-2099-0003"], cache, boom, NOW, workers=1)
        self.assertEqual((got, len(errs)), (0, 1))
        self.assertNotIn("CVE-2099-0003", cache.get("missing", {}))


class FallbackOrder(unittest.TestCase):
    DISTRO = {"source": "Distro / package advisory", "feed": "suse", "vendor": "SUSE", "products": ["golang"], "title": "golang update"}
    VENDOR = {"source": "CSAF", "feed": "csaf_certbund", "vendor": "IBM", "products": ["AIX", "VIOS"], "title": "IBM AIX"}

    def test_cve_list_beats_advisories(self):
        fb, s = B.identity_fallback("CVE-2099-0001", {}, [self.VENDOR], None, ["Acme", "Gateway"])
        self.assertEqual((fb["vendor"], fb["product"], s), ("Acme", "Gateway", "CVE List (CNA)"))

    def test_distro_advisory_never_names_the_vendor(self):
        fb, s = B.identity_fallback("CVE-2099-0001", {}, [self.DISTRO], None, None)
        self.assertTrue(fb is None or not fb.get("vendor"))
        self.assertIsNone(s)

    def test_vendor_or_cert_advisory_used_last(self):
        fb, s = B.identity_fallback("CVE-2099-0001", {}, [self.DISTRO, self.VENDOR], None, None)
        self.assertEqual((fb["vendor"], fb["product"]), ("IBM", "AIX"))
        self.assertEqual(s, "CSAF advisory")

    def test_repository_cve_list_copy_with_placeholder_vendor_is_skipped(self):
        c5 = {"vendor": "n/a", "products": ["n/a"], "title": "Something"}
        fb, s = B.identity_fallback("CVE-2099-0001", {}, [], c5, ["RealVendor", "RealProduct"])
        self.assertEqual((fb["vendor"], s), ("RealVendor", "CVE List (CNA)"))


if __name__ == "__main__":
    unittest.main()


ORACLE = {
    "cveMetadata": {"cveId": "CVE-2026-61082", "state": "PUBLISHED", "datePublished": "2026-07-21T21:38:02.687Z"},
    "containers": {"cna": {
        "affected": [{"vendor": "Oracle Corporation", "product": "MySQL Connectors"}],
        "descriptions": [{"lang": "en-US", "value": "Vulnerability in the MySQL Connectors product of Oracle MySQL (component: Connector/J)."}],
        "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 6.5, "baseSeverity": "MEDIUM",
                                  "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"}}],
        "references": [{"url": "https://www.oracle.com/security-alerts/cpujul2026.html"}, {"url": "javascript:alert(1)"}]},
        "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 9.9, "baseSeverity": "CRITICAL"}}]}]}}


class Details(unittest.TestCase):
    def test_details_from_cna_record(self):
        d = CNA.details(ORACLE)
        self.assertTrue(d["description"].startswith("Vulnerability in the MySQL Connectors"))
        self.assertEqual(d["cvss"], {"version": "3.1", "score": 6.5, "severity": "MEDIUM",
                                     "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"})
        self.assertEqual(d["published"], "2026-07-21")
        self.assertEqual(d["references"], ["https://www.oracle.com/security-alerts/cpujul2026.html"])

    def test_adp_score_only_when_cna_has_none(self):
        r = {"cveMetadata": {}, "containers": {"cna": {"descriptions": []}, "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]}]}}
        self.assertEqual(CNA.details(r)["cvss"]["score"], 7.5)

    def test_rejected_record_has_no_details(self):
        self.assertIsNone(CNA.details({"cveMetadata": {"state": "REJECTED"}, "containers": {}}))

    def test_lookup_fetches_details_for_known_identity_and_refreshes(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return ORACLE
        cache = {"found": {"CVE-2026-61082": ["Oracle Corporation", "MySQL Connectors"]}}
        CNA.lookup([], cache, fetch, NOW, workers=1, detail_for={"CVE-2026-61082"})
        self.assertEqual(cache["details"]["CVE-2026-61082"]["cvss"]["score"], 6.5)
        CNA.lookup([], cache, fetch, NOW, workers=1, detail_for={"CVE-2026-61082"})
        self.assertEqual(len(calls), 1)  # cached
        CNA.lookup([], cache, fetch, datetime(2026, 12, 20, tzinfo=timezone.utc), workers=1, detail_for={"CVE-2026-61082"})
        self.assertEqual(len(calls), 2)  # re-read after two weeks
        pruned = CNA.prune(cache, {"CVE-2026-61082"}, set())
        self.assertEqual(pruned["details"], {})


class BundleAdvisories(unittest.TestCase):
    BUNDLE = {"source": "CSAF", "vendor": "Red Hat", "title": "python-markdown: Denial of Service", "cvss": 10.0, "otherCves": 135}
    OWN = {"source": "CSAF", "vendor": "Acme", "title": "Acme Widget auth bypass", "cvss": 8.1, "otherCves": 0}

    def test_bundle_title_never_becomes_description(self):
        fb, _ = B.identity_fallback("CVE-2026-61082", {}, [self.BUNDLE], None, ["Oracle Corporation", "MySQL Connectors"])
        self.assertIsNone(fb["description"])
        fb, _ = B.identity_fallback("CVE-2026-61082", {}, [self.BUNDLE], None, ["Oracle Corporation", "MySQL Connectors"],
                                    "Vulnerability in the MySQL Connectors product")
        self.assertEqual(fb["description"], "Vulnerability in the MySQL Connectors product")

    def test_single_cve_advisory_still_used(self):
        fb, _ = B.identity_fallback("CVE-2026-1", {}, [self.OWN], None, None)
        self.assertEqual(fb["description"], "Acme Widget auth bypass")
        self.assertEqual(B.own_advisories([self.BUNDLE, self.OWN]), [self.OWN])
