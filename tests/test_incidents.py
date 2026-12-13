"""Offline tests for the cyber incident history (scripts/tw/incidents.py, scripts/build_incidents.py).

Fixtures are synthetic; CVE-2099-* IDs never collide with real ones.
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from tw import incidents as I  # noqa: E402

VCDB = [
    {"incident_id": "AAAA-1", "timeline": {"incident": {"year": 2023, "month": 6, "day": 2}},
     "victim": {"victim_id": "Example University", "country": ["US"], "industry": "611310"},
     "action": {"hacking": {"cve": "CVE-2099-0001", "variety": ["Exploit vuln"], "vector": ["Web application"]},
                "malware": {"variety": ["Ransomware"], "vector": ["Direct install"]}},
     "actor": {"external": {"motive": ["Financial"], "variety": ["Organized crime"], "name": "ExampleGang"}},
     "attribute": {"confidentiality": {"data_disclosure": "Yes", "data_total": 1200}},
     "summary": "Attackers exploited a file transfer flaw and stole student records.",
     "reference": "https://example.com/news/1"},
    {"incident_id": "AAAA-2", "timeline": {"incident": {"year": 2014}},
     "victim": {"victim_id": "County Clinic", "country": ["GB"], "industry": "621111"},
     "action": {"physical": {"variety": ["Theft"]}}, "actor": {"internal": {"motive": ["NA"]}},
     "attribute": {"confidentiality": {"data_disclosure": "Yes"}}, "summary": "Laptop stolen from car.",
     "reference": "https://example.com/news/2"},
]
CSIS = """<div><p>November 2099: Hackers linked to APT28 breached a European defense ministry and exploited
CVE-2099-0002 in its mail servers, Germany said.</p><p>October 2099: A ransomware attack disrupted hospital services
across Canada for three days.</p></div>""" + "".join(
    f"<p>March 20{n:02d}: Filler incident number {n} affecting a government agency network in France.</p>"
    for n in range(10, 40))
RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>Example Bank hit by ransomware, customer data stolen</title><link>https://news.example.com/a</link>
<pubDate>Mon, 07 Dec 2099 10:00:00 +0000</pubDate><description>The bank in Japan confirmed the attack exploited
CVE-2099-0003.</description></item>
<item><title>How to choose a password manager</title><link>https://news.example.com/b</link>
<pubDate>Mon, 07 Dec 2099 11:00:00 +0000</pubDate><description>Buying guide.</description></item>
</channel></rss>"""
ATOM = """<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>DDoS knocks airline site offline</title>
<link rel="alternate" href="https://news.example.com/c"/><updated>2099-12-06T08:00:00Z</updated>
<summary>Pro-Russian group claimed the denial-of-service attack.</summary></entry></feed>"""
EUREPOC = ("incident_id,name,description,start_date,incident_type,receiver_country,receiver_category,"
           "initiator_name,initiator_country,sources_url\n"
           "77,Wiper on grid,Destructive wiper hit utility,2099-02-03,Disruption,Ukraine,Critical infrastructure,"
           "Sandworm,Russia,https://example.org/r1\n")


class Classify(unittest.TestCase):
    def test_type_and_sector(self):
        self.assertEqual(I.classify_type("LockBit ransomware hit the hospital"), "Ransomware")
        self.assertEqual(I.classify_type("Massive DDoS against banks"), "DDoS")
        self.assertEqual(I.classify_type("hackers exploited a zero-day in VPNs"), "Vulnerability exploitation")
        self.assertEqual(I.classify_sector("regional hospital network"), "Healthcare")
        self.assertEqual(I.naics_sector("928110"), "Defense & intelligence")
        self.assertEqual(I.naics_sector("522110"), "Banking & finance")

    def test_cves_and_countries(self):
        self.assertEqual(I.cves_in("see cve-2099-12345 and CVE-2099-12345"), ["CVE-2099-12345"])
        self.assertEqual(I.cves_in("attackers used Log4Shell"), ["CVE-2021-44228"])
        self.assertEqual(I.cves_in("Log4Shell (CVE-2099-1)x CVE-2099-0001"), ["CVE-2099-0001"])
        self.assertEqual(I.cves_in("a dirty coward"), [])
        self.assertIn("JP", I.countries_in("a bank in Japan"))
        self.assertNotIn("GE", I.countries_in("a utility in Georgia"))  # ambiguous: US state


class Collectors(unittest.TestCase):
    def test_vcdb(self):
        recs = I.collect_vcdb(raw_json=VCDB)
        a = next(r for r in recs if r["victim"] == "Example University")
        self.assertEqual(a["type"], "Ransomware")
        self.assertEqual(a["sector"], "Education")
        self.assertEqual(a["cves"], ["CVE-2099-0001"])
        self.assertEqual(a["records"], 1200)
        b = next(r for r in recs if r["victim"] == "County Clinic")
        self.assertEqual(b["type"], "Error / physical loss")
        self.assertEqual(b["dp"], "year")

    def test_vcdb_zip(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("vcdb_1-of-1.json", json.dumps(VCDB))
        self.assertEqual(len(I.collect_vcdb(raw_zip=buf.getvalue())), 2)

    def test_csis(self):
        actors = I.ActorIndex([("G0007", "APT28", ["Fancy Bear"])])
        recs = I.collect_csis(CSIS, actors)
        first = next(r for r in recs if r["date"] == "2099-11")
        self.assertEqual(first["actor"], "APT28")
        self.assertEqual(first["actorId"], "G0007")
        self.assertIn("CVE-2099-0002", first["cves"])
        self.assertIn("DE", first["countries"])
        with self.assertRaises(I.SourceError):
            I.collect_csis("<p>nothing here</p>")

    def test_feeds(self):
        items = I.parse_feed(RSS)
        recs = [r for r in (I.news_item({"id": "x", "name": "X", "kind": "news"}, it, None) for it in items) if r]
        self.assertEqual(len(recs), 1)  # the buying guide is not an event
        self.assertEqual(recs[0]["type"], "Ransomware")
        self.assertEqual(recs[0]["status"], "reported")
        self.assertEqual(recs[0]["cves"], ["CVE-2099-0003"])
        messy = RSS.replace("Buying guide.", "Tips &nbsp; & tricks \x0b").replace("<title>t</title>", "<title>a & b</title>")
        self.assertEqual(len(I.parse_feed(messy)), 2)
        self.assertEqual(I._parse_any_date("03.02.2099"), ("2099-02-03", "day"))
        atom = I.parse_feed(ATOM)
        self.assertEqual(atom[0]["link"], "https://news.example.com/c")
        self.assertEqual(I.news_item({"id": "y"}, atom[0], None)["type"], "DDoS")

    def test_eurepoc(self):
        r = I.collect_eurepoc(EUREPOC)[0]
        self.assertEqual(r["status"], "confirmed")
        self.assertEqual(r["type"], "Outage")
        self.assertEqual(r["countries"], ["UA"])
        self.assertEqual(r["actor"], "Sandworm")
        self.assertEqual(r.get("actorCountry"), ["RU"])

    def test_ransomware_live_and_import(self):
        v = I.rl_victim({"victim": "acme.com", "group": "examplegang", "attackdate": "2099-05-01",
                         "country": "US", "activity": "Healthcare"})
        self.assertEqual((v["status"], v["type"], v["sector"], v["countries"]),
                         ("claimed", "Ransomware", "Healthcare", ["US"]))
        rows = I.collect_import("cedb", "event_date,organization,country,industry,event_type,actor,description,"
                                        "source_url\n2099-01-02,City Hall,United States,Public administration,"
                                        "Disruptive,Unknown,Ransomware shut down city services,https://e.com/1\n")
        self.assertEqual(rows[0]["type"], "Ransomware")
        self.assertEqual(rows[0]["datasets"], ["import:cedb"])

    def test_cedb_export(self):
        """UMD Cyber Events Database fields (cybereventsdatabase.org methodology page), CSV and JSON."""
        rows = [{"slug": "e1", "event_date": "2099-03-04", "reported_date": "2099-03-06", "actor": "Undetermined",
                 "actor_type": "Criminal", "organization": "Example County", "industry_code": "921110",
                 "industry": "Executive offices", "motive": "Financial", "event_type": "Disruptive",
                 "event_subtype": "External Denial of Service", "country": "United States of America",
                 "actor_country": "Undetermined"},
                {"slug": "e2", "event_date": "2099-04-01", "actor": "APT28", "actor_type": "Nation-State",
                 "organization": "Example Ministry", "industry_code": "928120", "motive": "Espionage",
                 "event_type": "Exploitive", "event_subtype": "Exploitation of Application Server",
                 "country": "Germany", "actor_country": "Russia"}]
        js = I.collect_import("cedb", json.dumps({"data": rows}), "json")
        a, b = js
        self.assertEqual((a["type"], a["sector"], a["title"]), ("DDoS", "Government",
                                                                "Example County: External Denial of Service"))
        self.assertNotIn("actor", a)  # "Undetermined" is not an actor
        self.assertEqual((b["type"], b["sector"], b["actor"], b.get("actorCountry")),
                         ("Intrusion / espionage", "Defense & intelligence", "APT28", ["RU"]))
        hdr = list(rows[0])
        csv_text = ",".join(hdr) + "\n" + "\n".join(",".join(r.get(h, "") for h in hdr) for r in rows)
        self.assertEqual([r["id"] for r in I.collect_import("cedb", csv_text)], [r["id"] for r in js])

    def test_actor_placeholders_dropped(self):
        r = I.make("eurepoc", "k", date_="2099-01-01", dp="day", title="Incident", actor="Not attributed",
                   sources=[{"publisher": "p", "url": "https://p.example"}])
        self.assertNotIn("actor", r)

    def test_untrusted_text_is_plain(self):
        r = I.make("news", "k", date_="2099-01-01", dp="day", title="<script>x</script>Breach at Foo",
                   sources=[{"publisher": "p", "url": "javascript:alert(1)"}])
        self.assertNotIn("<", r["title"])
        self.assertNotIn("sources", r)  # unsafe URL dropped


class Dedupe(unittest.TestCase):
    def test_merge_across_datasets(self):
        a = I.make("ransomwatch", "g|acme", date_="2099-05-02", dp="day", title="Acme listed", victim="Acme Inc",
                   type_="Ransomware", status="claimed", sources=[{"publisher": "a", "url": "https://a.example/1"}])
        b = I.make("vcdb", "x", date_="2099-05-20", dp="day", title="Acme ransomware", victim="ACME",
                   type_="Ransomware", status="reported", sector="Healthcare",
                   sources=[{"publisher": "b", "url": "https://b.example/2"}])
        out = I.dedupe([a, b])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "reported")
        self.assertEqual(out[0]["datasets"], ["ransomwatch", "vcdb"])
        self.assertEqual(len(out[0]["sources"]), 2)


class Correlate(unittest.TestCase):
    def test_cve_cwe_product(self):
        catalog = {"CVE-2099-0001": {"vendor": "Progress", "product": "MOVEit Transfer", "cwes": ["CWE-89"],
                                     "kev": {"dateAdded": "2099-06-02", "ransomware": "known"}, "cvss": 9.8,
                                     "published": "2099-06-01", "epss": 0.9},
                   "CVE-2099-0009": {"vendor": "Example", "product": "Portal", "cwes": ["CWE-89"], "kev": None,
                                     "cvss": 9.1, "published": "2099-11-30", "epss": 0.2}}
        incs = I.collect_vcdb(raw_json=VCDB)
        incs.append(I.make("news", "n", date_="2099-07-01", dp="day", title="Progress MOVEit Transfer breach hits "
                           "insurer", type_="Data breach", sources=[{"publisher": "n", "url": "https://n.example"}]))
        out = I.Correlator(catalog, {"CWE-89": "SQL injection"}).build(incs, {}, date(2099, 12, 1))
        c = out["cves"]["CVE-2099-0001"]
        self.assertEqual(c["incidents"], 1)
        self.assertIn("ransomware", c["impact"])
        w = out["cwes"]["CWE-89"]
        self.assertEqual((w["exploitedCves"], w["ransomwareCves"], w["catalogCves"]), (1, 1, 2))
        self.assertEqual(w["currentCves"][0][0], "CVE-2099-0009")  # current CVE of a historically exploited type
        p = out["products"]["Progress|MOVEit Transfer"]
        self.assertEqual(dict(p["linkedBy"]), {"cve": 1, "mention": 1})


class Build(unittest.TestCase):
    """End-to-end: private store + public enrichment, restricted imports, last-good retention."""

    def test_build_store_public_split(self):
        with tempfile.TemporaryDirectory() as td:
            src, out, store = Path(td, "src"), Path(td, "out"), Path(td, "store")
            for d in (src, out, store / "imports"):
                d.mkdir(parents=True)
            (src / "vcdb.json").write_text(json.dumps(VCDB))
            (src / "csis.html").write_text(CSIS)
            (src / "feed-x.xml").write_text(RSS)
            (out / "feeds.json").write_text(json.dumps({"feeds": [{"id": "x", "name": "X", "url": "https://x",
                                                                    "kind": "news"}]}))
            secret = {"slug": "s1", "event_date": "2099-06-03", "organization": "Restricted Victim Org",
                      "description": "SECRET-TEXT exploited CVE-2099-0001 at the victim",
                      "source_url": "https://restricted.example/article", "event_type": "Exploitive",
                      "event_subtype": "Exploitation of Application Server", "motive": "Financial",
                      "industry_code": "52", "country": "United States", "magnitude": "SECRET-EFFECT"}
            (store / "imports" / "cedb.json").write_text(json.dumps([secret]))
            env = {**os.environ, "TW_INCIDENTS_DIR": str(out), "TW_INCIDENTS_STORE": str(store)}
            cmd = [sys.executable, str(ROOT / "scripts" / "build_incidents.py"), "--src", str(src),
                   "--only", "vcdb,csis,news,imports,directory"]
            r = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            # records live only in the private store
            self.assertTrue(list((store / "events").glob("*.json")))
            self.assertFalse((out / "events").exists())
            self.assertFalse((out / "news-latest.json").exists())
            public = "".join(p.read_text() for p in out.glob("*.json"))
            for needle in ("SECRET-TEXT", "SECRET-EFFECT", "restricted.example", "Restricted Victim Org"):
                self.assertNotIn(needle, public)
            cve = json.loads((out / "cve-history.json").read_text())["cves"]["CVE-2099-0001"]
            self.assertEqual(cve["unlisted"], 1)                     # restricted incident counted, not listed
            self.assertTrue(all("Restricted" not in (x.get("victim") or "") for x in cve.get("samples", [])))
            idx = json.loads((out / "index.json").read_text())
            st = {s["id"]: s["status"] for s in idx["sources"]}
            self.assertEqual((st["vcdb"], st["directory"]), ("ok", "skipped"))
            self.assertNotIn("incidents", idx)
            total = idx["total"]
            (src / "vcdb.json").unlink()  # source now fails -> last good VCDB records are kept
            r = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            idx = json.loads((out / "index.json").read_text())
            self.assertEqual({s["id"]: s["status"] for s in idx["sources"]}["vcdb"], "stale")
            self.assertEqual(idx["total"], total)


class Directory(unittest.TestCase):
    def test_feed_discovery_helpers(self):
        page = ('<html><head><link rel="alternate" type="application/rss+xml" href="/rss/news.xml">'
                '<link rel="alternate" type="application/rss+xml" href="/comments/feed"></head></html>')
        self.assertEqual(I.feed_links(page, "https://paper.example/"), ["https://paper.example/rss/news.xml"])
        listing = ('<a href="https://www.facebook.com/x">fb</a><a href="https://worldnm.com/x">dir</a>'
                   '<a href="http://www.paper.example/home">Website</a>')
        self.assertEqual(I.listing_website(listing), "https://www.paper.example")
        self.assertTrue(I.looks_like_feed('<?xml version="1.0"?><rss version="2.0">'))
        self.assertTrue(I.CYBER_STRICT.search("Ciberataque paraliza el ayuntamiento"))
        self.assertTrue(I.CYBER_STRICT.search("Hackers stole data after a ransomware attack"))
        self.assertFalse(I.CYBER_STRICT.search("Local team wins the derby"))


if __name__ == "__main__":
    unittest.main()


class Monthly(unittest.TestCase):
    def test_monthly_counts_lists_and_vendors(self):
        from datetime import date as _d
        from tw import incidents as INC
        pub = INC.make("ransomware_live", "a", date_="2026-12-03", dp="day", title="Acme listed on Akira leak site",
                       victim="Acme", countries=["US"], sector="Manufacturing", type_="Ransomware", actor="Akira",
                       status="claimed", sources=[{"publisher": "Ransomware.live", "url": "https://www.ransomware.live/x"}])
        news = INC.make("news", "b", date_="2026-12-10", dp="day", title="Bank hit by DDoS exploiting CVE-2026-0001",
                        countries=["FR"], type_="DDoS", sources=[{"publisher": "Feed", "url": "https://example.org/b"}])
        secret = INC.make("import:cedb", "c", date_="2026-12", dp="month", title="SECRET restricted title",
                          type_="Data breach", records=500)
        old = INC.make("news", "d", date_="2025-01-02", dp="day", title="Too old", type_="Outage")
        cat = {"CVE-2026-0001": {"vendor": "Fortinet"}, "CVE-2026-0002": {"vendor": "Ivanti", "kev": {"dateAdded": "2026-12-05"}}}
        listable = lambda r: not any(d.startswith("import:") for d in r["datasets"])  # noqa: E731
        idx, docs = INC.monthly([pub, news, secret, old], listable, cat, _d(2026, 12, 12))
        self.assertEqual(len(idx["months"]), 12)
        self.assertEqual(idx["months"][0]["month"], "2026-12")
        dec = docs["2026-12"]
        # the leak-site post is a claim: counted on its own, not in the incident total
        self.assertEqual((dec["total"], dec["listed"], dec["countedNotListed"]), (2, 1, 1))
        self.assertEqual((dec["claims"], dec["claimsListed"]), (1, 1))
        self.assertEqual(dec["claimEvents"][0]["actor"], "Akira")
        self.assertEqual(dict(dec["claimsByActor"]), {"Akira": 1})
        self.assertFalse(dec["complete"])
        self.assertTrue(docs["2026-11"]["complete"])
        self.assertEqual(dict(dec["byType"]), {"DDoS": 1, "Data breach": 1})
        imp = dict(dec["byImpact"])
        self.assertNotIn("Extortion", imp)  # only the claim was ransomware
        self.assertEqual(imp["Revenue loss and financial theft"], 1)  # DDoS
        self.assertEqual(imp["Data theft and exposure"], 1)  # breach
        self.assertNotIn("Safety and physical damage", imp)
        hosp = INC.make("news", "h", date_="2026-12-04", dp="day", title="Hospital ransomware attack forces diversions",
                        sector="Healthcare", type_="Ransomware")
        self.assertIn("Safety and physical damage", INC.impacts_of(hosp))
        self.assertEqual(imp["Operational disruption"], 1)  # the DDoS only; a leak-site claim alone is not disruption
        dup = [INC.make(ds, f"s{i}", date_="2026-12-13" if i == 0 else "2026-12-11", dp="day",
                        title=t, type_="Data breach", countries=["AU"])
               for i, (ds, t) in enumerate([("news", "Aussie retailers, government agencies battle cyberattacks"),
                                            ("directory", "Aussie retailers, government agencies battle cyberattacks"),
                                            ("news", "Aussie retailers and government agencies battle cyberattacks")])]
        _, d2 = INC.monthly(dup, listable, {}, _d(2026, 12, 12))
        self.assertEqual(d2["2026-12"]["total"], 1)
        self.assertEqual(d2["2026-12"]["events"][0]["date"], "2026-12-12")  # never after today
        heads = ["Ryanair data breach sees 500,000 passengers' data stolen", "Half a million Ryanair customers hit by data breach",
                 "Wizz Air, Jet2 and Ryanair passengers hit by data breach", "Nestlé investigating potential cyberattack",
                 "Nestle confirms data breach after hacking groups claim theft", "Hospital in Ohio diverts ambulances after cyberattack",
                 "Risky Bulletin: NSA urges immediate PQC transition", "Ransomware attacks up 60%, despite drop in payments"]
        rs = [INC.make("news", f"n{i}", date_=f"2026-12-{8 + i % 3:02d}", dp="day", title=t, type_="Data breach") for i, t in enumerate(heads)]
        _, d3 = INC.monthly(rs, listable, {}, _d(2026, 12, 12))
        ev = {e["title"]: e.get("reports", 1) for e in d3["2026-12"]["events"]}
        self.assertEqual(d3["2026-12"]["total"], 3)  # Ryanair (3 reports), Nestlé (2), hospital; 2 commentary dropped
        self.assertEqual(sorted(ev.values()), [1, 2, 3])
        claim = INC.make("ransomware_live", "x", date_="2026-12-04", dp="day", title="Clinic listed on Qilin leak site",
                         sector="Healthcare", type_="Ransomware", status="claimed")
        self.assertEqual(INC.impacts_of(claim), ["Extortion", "Data theft and exposure"])
        self.assertEqual(dict(dec["byWeek"]), {"Wk 1": 0, "Wk 2": 1, "Wk 3": 0, "Wk 4": 0, "Wk 5": 0})
        self.assertEqual(dec["recordsExposed"], 500)
        self.assertEqual({v[0]: v[1:] for v in dec["vendors"]}, {"Fortinet": [1, 1, 0], "Ivanti": [1, 0, 1]})
        self.assertNotIn("SECRET", json.dumps(docs))
        self.assertNotIn("2025-01", docs)


class ActualEvents(unittest.TestCase):
    """Monthly counts are actual incidents: claims apart, non-incidents out, one event counted once."""

    @staticmethod
    def n(i, title, date_="2026-11-10", ds="news", **kw):
        r = I.make(ds, f"k{i}", date_=date_, dp="day", title=title, **kw)
        r["datasets"] = [ds]
        return r

    def test_incident_test(self):
        cases = {
            "2nd November \u2013 Threat Intelligence Report": "roundup",
            "Ransomware Attacks Surge 23% in October Following Record Quarter": "trend or statistics",
            "Who Runs the Ransomware Group Qilin?": "research or analysis",
            "GTA VI isn\u2019t out yet \u2013 and the scams are already in full swing": "warning or advice",
            "CTO of \u2018RansomwareHelp\u2019 Indicted for Wire Fraud": "law enforcement or policy",
            "Microsoft Fixes Nearly 1,100 Security Vulnerabilities": "patch or vulnerability release",
            "Error 1109": "not an incident report",
            "I just installed my first flush-mounted TV": "not an incident report",
            "MTN outage caused by faulty data centre cooling system, not cyberattack": "not a cyberattack",
            "NemesIIS flaw exposes Microsoft IIS servers to zero-click attacks": "vulnerability disclosure",
            "UK to enact ransomware payments ban for public sector and critical infrastructure": "commentary",
        }
        for i, (t, why) in enumerate(cases.items()):
            self.assertEqual(I.incident_test(self.n(i, t)), why, t)
        for i, t in enumerate(["Vanderbilt University Takes Systems Offline After Cyber Incident",
                               "Maersk Reveals Data Breach as Extortion Group Demands $5m",
                               "Critical Cisco Expressway Flaw Exploited in Attacks",
                               "Bank hit by DDoS exploiting CVE-2026-0001",
                               "Cyberangriff auf die Kirchgemeinde",
                               "\u30ed\u30d5\u30c8\u306b\u30b5\u30a4\u30d0\u30fc\u653b\u6483"]):
            self.assertIsNone(I.incident_test(self.n(100 + i, t)), t)
        # research datasets are curated incidents, whatever the wording
        self.assertIsNone(I.incident_test(self.n(200, "Statistics roundup", ds="vcdb")))

    def test_coverage_of_one_event_counts_once(self):
        heads = ["Ryanair data breach at payment provider impacts 500,000 passengers",
                 "Airlines say data from over half a million customers has been compromised",
                 "575,000 passengers\u2019 data stolen as European airlines suffer cyberattacks",
                 "Ryanair and Jet2 say data breach affected about 575,000 customers",
                 "Woolworths halts online shopping after cyberattack"]
        rows = [self.n(i, t, date_="2026-12-1%d" % (i % 2), type_="Data breach") for i, t in enumerate(heads)]
        inc, claims, st = I.resolve_events(rows, [])
        self.assertEqual(len(inc), 2)
        self.assertEqual(sorted(r.get("_reports", 1) for r in inc), [1, 4])

    def test_claims_fold_into_incidents_and_repeat(self):
        press = self.n(1, "Kenya Airways confirms cyberattack", date_="2026-12-11", type_="Intrusion / espionage")
        claim = self.n(2, "kenya-airways.com listed on everest leak site", date_="2026-12-09", ds="ransomware_live",
                       victim="Kenya Airways", type_="Ransomware", actor="everest", status="claimed")
        other = self.n(3, "acme.de listed on qilin leak site", date_="2026-12-05", ds="ransomware_live",
                       victim="acme.de", type_="Ransomware", actor="qilin", status="claimed")
        again = self.n(4, "Acme listed on akira leak site", date_="2026-12-20", ds="ransomware_live",
                       victim="ACME GmbH", type_="Ransomware", actor="akira", status="claimed")
        prior = self.n(5, "beta.io listed on play leak site", date_="2026-10-20", ds="ransomware_live",
                       victim="beta.io", type_="Ransomware", actor="play", status="claimed")
        beta = self.n(6, "Beta listed on play leak site", date_="2026-12-01", ds="ransomware_live",
                      victim="Beta", type_="Ransomware", actor="play", status="claimed")
        inc, claims, st = I.resolve_events([press, claim, other, again, beta], [prior])
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["claimedBy"], ["everest"])
        self.assertEqual(inc[0]["type"], "Ransomware")
        self.assertEqual([c["actor"] for c in claims], ["qilin"])  # akira repeats acme, play repeats beta
        self.assertEqual((st["claimsMerged"], st["claimsRepeat"]), (1, 2))

    def test_monthly_provisional_and_excluded(self):
        from datetime import date as _d
        rows = [self.n(1, "Hospital diverts ambulances after cyberattack", date_="2026-10-03", ds="vcdb"),
                self.n(2, "Council systems offline after cyber attack", date_="2026-11-03"),
                self.n(3, "Ransomware Attacks Hit Record Monthly High in November", date_="2026-11-04")]
        idx, docs = I.monthly(rows, lambda r: True, {}, _d(2026, 11, 20))
        self.assertFalse(docs["2026-10"]["provisional"])
        self.assertTrue(docs["2026-11"]["provisional"])
        self.assertEqual(docs["2026-11"]["researchCoveredTo"], "2026-10")
        self.assertEqual((docs["2026-11"]["total"], docs["2026-11"]["excluded"]), (1, 1))
        self.assertEqual(idx["months"][0]["claims"], 0)
