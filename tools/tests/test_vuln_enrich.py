#!/usr/bin/env python3
"""
Unit tests for tools/enrich_vulns.py. No network access is used.
Works with both pytest and standard python unittest.
"""

import gzip
import json
import os
import sys
import unittest

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from enrich_vulns import (
    enrich_vuln_data,
    fetch_bytes,
    parse_epss,
    parse_exploitdb,
    parse_kev,
)

KEV_JSON = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2023-0001", "dateAdded": "2023-05-01", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2023-0099", "dateAdded": "2023-06-01"},
]}).encode()

EPSS_CSV = (
    "#model_version:v2026.06.15,score_date:2026-11-30T12:00:22Z\n"
    "cve,epss,percentile\n"
    "CVE-2023-0001,0.97000,0.99900\n"
    "CVE-2023-0002,0.00100,0.10000\n"
    "CVE-2023-0003,bad,bad\n"
).encode()

EDB_CSV = (
    "id,file,description,codes\n"
    "111,exploits/a.rb,First,CVE-2023-0002;OSVDB-1\n"
    "222,exploits/b.py,Second,CVE-2023-0002\n"
    "333,exploits/c.c,No cve,OSVDB-2\n"
).encode()


def sample_data():
    return {"curl": {"20230101": {"release_name": "r", "commit_sha": "c", "CVEs": [
        {"id": "CVE-2023-0001", "severity": "LOW"},
        {"id": "CVE-2023-0002", "severity": "HIGH"},
        {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2023-0099"], "severity": "LOW"},
        {"id": "CVE-2023-0004", "severity": "LOW"},
    ]}}}


class TestParsers(unittest.TestCase):

    def test_parse_kev(self):
        kev = parse_kev(KEV_JSON)
        self.assertEqual(kev["CVE-2023-0001"]["kev_ransomware"], "Known")
        self.assertEqual(kev["CVE-2023-0099"]["kev_ransomware"], "Unknown")
        self.assertEqual(kev["CVE-2023-0099"]["kev_date_added"], "2023-06-01")

    def test_parse_epss_skips_comment_and_bad_rows(self):
        epss = parse_epss(EPSS_CSV)
        self.assertEqual(set(epss), {"CVE-2023-0001", "CVE-2023-0002"})
        self.assertAlmostEqual(epss["CVE-2023-0001"]["epss"], 0.97)

    def test_parse_epss_gzip(self):
        self.assertIn("CVE-2023-0001", parse_epss(gzip.compress(EPSS_CSV)))

    def test_parse_exploitdb(self):
        edb = parse_exploitdb(EDB_CSV)
        self.assertEqual(edb, {"CVE-2023-0002": ["111", "222"]})


class TestEnrich(unittest.TestCase):

    def test_enrich_adds_fields_and_keeps_severity(self):
        data = sample_data()
        counts = enrich_vuln_data(
            data, parse_kev(KEV_JSON), parse_epss(EPSS_CSV), parse_exploitdb(EDB_CSV))
        cves = {c["id"]: c for c in data["curl"]["20230101"]["CVEs"]}

        self.assertTrue(cves["CVE-2023-0001"]["kev"])
        self.assertEqual(cves["CVE-2023-0001"]["kev_ransomware"], "Known")
        self.assertAlmostEqual(cves["CVE-2023-0001"]["epss"], 0.97)

        self.assertTrue(cves["CVE-2023-0002"]["exploit_available"])
        self.assertEqual(cves["CVE-2023-0002"]["exploit_db_ids"], ["111", "222"])
        self.assertNotIn("kev", cves["CVE-2023-0002"])

        # KEV match found through a CVE alias of a GHSA entry
        self.assertTrue(cves["GHSA-aaaa-bbbb-cccc"]["kev"])

        # Untouched entry and unchanged severities
        self.assertEqual(set(cves["CVE-2023-0004"]), {"id", "severity"})
        self.assertEqual(cves["CVE-2023-0002"]["severity"], "HIGH")
        self.assertEqual(counts, {"entries": 4, "kev": 2, "epss": 2, "exploitdb": 1})

    def test_missing_feeds_are_fail_soft(self):
        data = sample_data()
        before = json.dumps(data, sort_keys=True)
        counts = enrich_vuln_data(data, None, None, None)
        self.assertEqual(json.dumps(data, sort_keys=True), before)
        self.assertEqual(counts["entries"], 4)

    def test_fetch_bytes_missing_file_returns_none(self):
        self.assertIsNone(fetch_bytes("/nonexistent/path/feed.json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
