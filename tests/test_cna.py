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
