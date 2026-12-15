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

from tools.fetch_github_advisory import (
    GitHubAdvisoryFetcher,
    compare_versions,
    generate_github_advisory_dataset,
    is_version_vulnerable,
    main,
    parse_github_advisory,
)


class TestFetchGitHubAdvisory(unittest.TestCase):
    def test_compare_versions(self):
        self.assertEqual(compare_versions("1.0.0", "1.0.0"), 0)
        self.assertEqual(compare_versions("1.0.0", "1.0.1"), -1)
        self.assertEqual(compare_versions("2.1.0", "1.9.9"), 1)
        self.assertEqual(compare_versions("1.2", "1.2.0"), 0)
        self.assertEqual(compare_versions("v1.2.3", "1.2.3"), 0)
        self.assertEqual(compare_versions("1.2.3a", "1.2.3b"), -1)
        # Pre-release tails sort before the final release (Debian '~rc', 'rc', 'beta')
        self.assertEqual(compare_versions("8.22.0", "8.22.0~rc3"), 1)
        self.assertEqual(compare_versions("8.22.0~rc3", "8.22.0"), -1)
        self.assertEqual(compare_versions("8.22.0", "8.23.0~rc1"), -1)
        self.assertEqual(compare_versions("1.0", "1.0beta2"), 1)


    def test_is_version_vulnerable(self):
        self.assertTrue(is_version_vulnerable("1.0.0", "< 1.2.0"))
        self.assertFalse(is_version_vulnerable("1.2.0", "< 1.2.0"))
        self.assertTrue(is_version_vulnerable("1.2.0", "<= 1.2.0"))
        self.assertTrue(is_version_vulnerable("1.1.5", ">= 1.0.0, < 1.2.0"))
        self.assertFalse(is_version_vulnerable("0.9.9", ">= 1.0.0, < 1.2.0"))
        self.assertFalse(is_version_vulnerable("1.2.0", ">= 1.0.0, < 1.2.0"))
        self.assertTrue(is_version_vulnerable("2.0.0", "= 2.0.0"))
        self.assertFalse(is_version_vulnerable("2.0.1", "= 2.0.0"))

    def test_parse_github_advisory(self):
        sample_adv = {
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "cve_id": "CVE-2023-9999",
            "summary": "Sample advisory summary",
            "severity": "high",
            "published_at": "2023-05-01T12:00:00Z",
            "vulnerabilities": [
                {
                    "vulnerable_version_range": "< 2.0.0",
                    "first_patched_version": "2.0.0",
                }
            ],
            "identifiers": [
                {"type": "GHSA", "value": "GHSA-xxxx-yyyy-zzzz"},
                {"type": "CVE", "value": "CVE-2023-9999"},
            ],
            "references": [{"url": "https://example.com/advisory"}],
        }

        # Vulnerable version
        entry = parse_github_advisory(sample_adv, "1.5.0")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "GHSA-xxxx-yyyy-zzzz")
        self.assertEqual(entry["details"], "Sample advisory summary")
        self.assertEqual(entry["severity"], "HIGH")
        self.assertEqual(entry["source"], "github")
        self.assertEqual(entry["fixed_version"], "2.0.0")
        self.assertIn("CVE-2023-9999", entry["aliases"])

        # Patched version (not affected)
        entry_patched = parse_github_advisory(sample_adv, "2.0.0")
        self.assertIsNone(entry_patched)

    def test_fetcher_caching_and_mock(self):
        sample_data = [
            {
                "ghsa_id": "GHSA-test-1234",
                "summary": "Test issue",
                "severity": "medium",
                "vulnerabilities": [{"vulnerable_version_range": "< 3.0.0"}],
            }
        ]
        fetcher = GitHubAdvisoryFetcher(cache={})
        with patch.object(fetcher, "_http_get", return_value=(200, json.dumps(sample_data).encode("utf-8"))):
            advisories = fetcher.fetch_advisories("pip", "requests")
            self.assertEqual(len(advisories), 1)
            self.assertEqual(advisories[0]["ghsa_id"], "GHSA-test-1234")
            self.assertIn("ghsa:pip:requests", fetcher.cache)

    def test_generate_github_advisory_dataset(self):
        releases_data = {
            "release_data": {
                "requests": [
                    {
                        "name": "requests-2.25.0-build.1",
                        "assets": [
                            {
                                "name": "requests-2.25.0.20231201_123456.zos.pax.Z",
                                "release": "STABLE_requests_1",
                                "community_commitsha": "sha123",
                            }
                        ],
                    }
                ]
            }
        }
        identifiers_data = {
            "packages": {
                "requests": {
                    "ghsa_ecosystem": "pip",
                    "ghsa_package": "requests",
                    "skip": False,
                }
            }
        }
        cache = {
            "ghsa:pip:requests": [
                {
                    "ghsa_id": "GHSA-req-1234",
                    "cve_id": "CVE-2023-1111",
                    "summary": "Requests vuln",
                    "severity": "critical",
                    "vulnerabilities": [
                        {"vulnerable_version_range": "< 2.26.0", "first_patched_version": "2.26.0"}
                    ],
                }
            ]
        }
        fetcher = GitHubAdvisoryFetcher(cache=cache)
        dataset = generate_github_advisory_dataset(releases_data, identifiers_data, fetcher)

        self.assertIn("requests", dataset)
        self.assertIn("STABLE_requests_1", dataset["requests"])
        rel_entry = dataset["requests"]["STABLE_requests_1"]
        self.assertEqual(len(rel_entry["CVEs"]), 1)
        self.assertEqual(rel_entry["CVEs"][0]["id"], "GHSA-req-1234")
        self.assertEqual(rel_entry["CVEs"][0]["severity"], "CRITICAL")
        self.assertEqual(rel_entry["CVEs"][0]["fixed_version"], "2.26.0")

    def test_main_fail_soft(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "ghsa.json")
            with patch("sys.argv", ["fetch_github_advisory.py", "--releases-json", "/nonexistent.json", "--output-file", out_file]):
                exit_code = main()
                self.assertEqual(exit_code, 0)
                self.assertTrue(os.path.exists(out_file))
                with open(out_file) as f:
                    data = json.load(f)
                    self.assertEqual(data, {})


if __name__ == "__main__":
    unittest.main()
