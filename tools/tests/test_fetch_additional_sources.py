#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.fetch_euvd import (
    EuvdFetcher,
    generate_euvd_dataset,
    parse_euvd_item,
)
from tools.fetch_mitre import (
    MitreFetcher,
    backfill_dataset_with_mitre,
    parse_mitre_cve_record,
)
from tools.fetch_redhat import (
    RedHatFetcher,
    generate_redhat_dataset,
    parse_redhat_cve,
)


class TestFetchAdditionalSources(unittest.TestCase):
    def test_parse_redhat_cve(self):
        sample = {
            "CVE": "CVE-2023-1111",
            "severity": "important",
            "public_date": "2023-04-01T00:00:00",
            "bugzilla_description": "Red Hat flaw in openssl",
            "cvss3_score": 7.5,
        }
        entry = parse_redhat_cve(sample)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2023-1111")
        self.assertEqual(entry["severity"], "HIGH")
        self.assertEqual(entry["cvss_score"], 7.5)
        self.assertEqual(entry["source"], "redhat")

    def test_generate_redhat_dataset(self):
        releases_data = {
            "release_data": {
                "pkg1": [{"name": "pkg1-1.0", "assets": [{"release": "1", "community_commitsha": "sha1"}]}]
            }
        }
        identifiers_data = {
            "packages": {
                "pkg1": {"redhat_source": "pkg1", "skip": False}
            }
        }
        cache = {
            "redhat:pkg1": [
                {"CVE": "CVE-2023-1111", "severity": "moderate", "details": "pkg1 flaw"}
            ]
        }
        fetcher = RedHatFetcher(cache=cache)
        dataset = generate_redhat_dataset(releases_data, identifiers_data, fetcher)
        self.assertIn("pkg1", dataset)
        self.assertEqual(dataset["pkg1"]["1"]["CVEs"][0]["id"], "CVE-2023-1111")
        self.assertEqual(dataset["pkg1"]["1"]["CVEs"][0]["severity"], "MEDIUM")

    def test_parse_euvd_item(self):
        sample = {
            "cveId": "CVE-2023-2222",
            "euvdId": "EUVD-2023-2222",
            "description": "European vulnerability notice",
            "baseScore": 9.8,
            "publicationDate": "2023-01-01",
        }
        entry = parse_euvd_item(sample)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2023-2222")
        self.assertEqual(entry["severity"], "CRITICAL")
        self.assertEqual(entry["source"], "euvd")
        self.assertIn("EUVD-2023-2222", entry["aliases"])

    def test_generate_euvd_dataset(self):
        releases_data = {
            "release_data": {
                "curl": [{"name": "curl-8.0", "assets": [{"release": "1", "community_commitsha": "sha"}]}]
            }
        }
        identifiers_data = {
            "packages": {
                "curl": {"cpe_product": "curl", "skip": False}
            }
        }
        cache = {
            "euvd:curl": [
                {"cveId": "CVE-2023-2222", "severity": "HIGH", "description": "curl bug"}
            ]
        }
        fetcher = EuvdFetcher(cache=cache)
        dataset = generate_euvd_dataset(releases_data, identifiers_data, fetcher)
        self.assertIn("curl", dataset)
        self.assertEqual(dataset["curl"]["1"]["CVEs"][0]["id"], "CVE-2023-2222")

    def test_parse_mitre_cve_record(self):
        sample = {
            "cveMetadata": {
                "cveId": "CVE-2023-3333",
                "datePublished": "2023-06-01T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "Official MITRE description"}]
                }
            },
        }
        entry = parse_mitre_cve_record(sample)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2023-3333")
        self.assertEqual(entry["details"], "Official MITRE description")
        self.assertEqual(entry["published"], "2023-06-01T00:00:00Z")

    def test_backfill_dataset_with_mitre(self):
        dataset = {
            "pkg1": {
                "rel1": {
                    "CVEs": [
                        {"id": "CVE-2023-3333", "details": "", "published": ""}
                    ]
                }
            }
        }
        cache = {
            "mitre:CVE-2023-3333": {
                "id": "CVE-2023-3333",
                "details": "Backfilled description",
                "published": "2023-06-01T00:00:00Z",
                "source": "mitre",
            }
        }
        fetcher = MitreFetcher(cache=cache)
        result = backfill_dataset_with_mitre(dataset, fetcher)
        cve = result["pkg1"]["rel1"]["CVEs"][0]
        self.assertEqual(cve["details"], "Backfilled description")
        self.assertEqual(cve["published"], "2023-06-01T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
