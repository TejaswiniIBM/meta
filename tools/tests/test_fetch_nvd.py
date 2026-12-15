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

from tools.fetch_nvd import (
    NvdFetcher,
    build_cpe_uri,
    generate_nvd_dataset,
    main,
    parse_cve_item,
)


class TestFetchNvd(unittest.TestCase):
    def test_build_cpe_uri(self):
        uri = build_cpe_uri("openssl", "openssl", "3.0.12")
        self.assertEqual(uri, "cpe:2.3:a:openssl:openssl:3.0.12:*:*:*:*:*:*:*")

        # Handles spaces or colon in components cleanly
        uri2 = build_cpe_uri("gnu", "bash", "5.2.15")
        self.assertEqual(uri2, "cpe:2.3:a:gnu:bash:5.2.15:*:*:*:*:*:*:*")

    def test_parse_cve_item_v31(self):
        sample_item = {
            "cve": {
                "id": "CVE-2023-0286",
                "published": "2023-02-07T21:15:09.123",
                "descriptions": [
                    {"lang": "en", "value": "A vulnerability in OpenSSL X.400 address processing."},
                    {"lang": "es", "value": "Una vulnerabilidad en OpenSSL..."},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H",
                                "baseScore": 7.4,
                                "baseSeverity": "HIGH",
                            }
                        }
                    ]
                },
                "references": [
                    {"url": "https://www.openssl.org/news/secadv/20230207.txt"},
                    {"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-0286"},
                ],
            }
        }
        entry = parse_cve_item(sample_item)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2023-0286")
        self.assertEqual(entry["details"], "A vulnerability in OpenSSL X.400 address processing.")
        self.assertEqual(entry["severity"], "HIGH")
        self.assertEqual(entry["cvss_score"], 7.4)
        self.assertEqual(entry["source"], "nvd")
        self.assertEqual(entry["published"], "2023-02-07T21:15:09.123")
        self.assertEqual(len(entry["references"]), 2)

    def test_parse_cve_item_v2_fallback(self):
        sample_item = {
            "cve": {
                "id": "CVE-2010-0001",
                "published": "2010-01-01T00:00:00",
                "descriptions": [
                    {"lang": "en", "value": "Older CVE description"},
                ],
                "metrics": {
                    "cvssMetricV2": [
                        {
                            "cvssData": {
                                "version": "2.0",
                                "baseScore": 9.3,
                            }
                        }
                    ]
                },
            }
        }
        entry = parse_cve_item(sample_item)
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2010-0001")
        self.assertEqual(entry["severity"], "CRITICAL")
        self.assertEqual(entry["cvss_score"], 9.3)

    def test_fetcher_caching(self):
        cache = {
            "cpe:openssl:openssl:3.0.12": [
                {
                    "id": "CVE-2023-0286",
                    "details": "OpenSSL issue",
                    "severity": "HIGH",
                    "source": "nvd",
                }
            ]
        }
        fetcher = NvdFetcher(cache=cache)
        cves = fetcher.fetch_cves_for_cpe("openssl", "openssl", "3.0.12")
        self.assertEqual(len(cves), 1)
        self.assertEqual(cves[0]["id"], "CVE-2023-0286")

    def test_fetcher_live_parsing_mock(self):
        sample_response = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-0001",
                        "descriptions": [{"lang": "en", "value": "Test vuln"}],
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 5.0}}]
                        },
                    }
                }
            ]
        }
        fetcher = NvdFetcher(cache={})
        with patch.object(fetcher, "_http_get", return_value=(200, json.dumps(sample_response).encode("utf-8"))):
            cves = fetcher.fetch_cves_for_cpe("testvendor", "testprod", "1.0")
            self.assertEqual(len(cves), 1)
            self.assertEqual(cves[0]["id"], "CVE-2024-0001")
            self.assertEqual(cves[0]["severity"], "MEDIUM")
            # Verify cache was populated
            self.assertIn("cpe:testvendor:testprod:1.0", fetcher.cache)

    def test_generate_nvd_dataset(self):
        releases_data = {
            "release_data": {
                "openssl": [
                    {
                        "name": "openssl-3.0.12-build.1",
                        "assets": [
                            {
                                "name": "openssl-3.0.12.20231201_123456.zos.pax.Z",
                                "release": "STABLE_openssl_1234",
                                "community_commitsha": "abcdef123456",
                            }
                        ],
                    }
                ],
                "meta": [
                    {
                        "name": "meta-1.0.0",
                        "assets": [{"name": "meta-1.0.0.20231201_123456.zos.pax.Z", "release": "1"}],
                    }
                ],
            }
        }
        identifiers_data = {
            "packages": {
                "openssl": {
                    "cpe_vendor": "openssl",
                    "cpe_product": "openssl",
                    "skip": False,
                },
                "meta": {
                    "skip": True,
                    "reason": "zopen package manager",
                },
            }
        }
        cache = {
            "cpe:openssl:openssl:3.0.12": [
                {
                    "id": "CVE-2023-0286",
                    "details": "OpenSSL issue",
                    "severity": "HIGH",
                    "source": "nvd",
                }
            ]
        }
        fetcher = NvdFetcher(cache=cache)
        dataset = generate_nvd_dataset(releases_data, identifiers_data, fetcher)

        self.assertIn("openssl", dataset)
        self.assertNotIn("meta", dataset)
        self.assertIn("STABLE_openssl_1234", dataset["openssl"])
        rel_entry = dataset["openssl"]["STABLE_openssl_1234"]
        self.assertEqual(rel_entry["commit_sha"], "abcdef123456")
        self.assertEqual(len(rel_entry["CVEs"]), 1)
        self.assertEqual(rel_entry["CVEs"][0]["id"], "CVE-2023-0286")

    def test_main_fail_soft(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "nvd.json")
            with patch("sys.argv", ["fetch_nvd.py", "--releases-json", "/nonexistent.json", "--output-file", out_file]):
                exit_code = main()
                self.assertEqual(exit_code, 0)
                self.assertTrue(os.path.exists(out_file))
                with open(out_file) as f:
                    data = json.load(f)
                    self.assertEqual(data, {})


if __name__ == "__main__":
    unittest.main()
