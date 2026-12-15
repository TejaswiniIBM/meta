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

from tools.fetch_ubuntu import (
    UbuntuFetcher,
    generate_ubuntu_dataset,
    main,
    parse_ubuntu_cve,
)


class TestFetchUbuntu(unittest.TestCase):
    def test_parse_ubuntu_cve_affected(self):
        sample_cve = {
            "id": "CVE-2023-4567",
            "description": "Ubuntu vulnerability in curl",
            "severity": "high",
            "published": "2023-09-01T10:00:00",
            "packages": [
                {
                    "name": "curl",
                    "statuses": [
                        {
                            "release_codename": "noble",
                            "status": "released",
                            "version": "8.5.0-1ubuntu1",
                        }
                    ],
                }
            ],
        }

        # Vulnerable (older version 8.4.0)
        entry = parse_ubuntu_cve(sample_cve, "8.4.0", "curl")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2023-4567")
        self.assertEqual(entry["severity"], "HIGH")
        self.assertEqual(entry["fixed_version"], "8.5.0")
        self.assertEqual(entry["source"], "ubuntu")

        # Fixed (version 8.5.0)
        entry_fixed = parse_ubuntu_cve(sample_cve, "8.5.0", "curl")
        self.assertIsNone(entry_fixed)

    def test_parse_ubuntu_cve_needed(self):
        sample_cve = {
            "id": "CVE-2024-9999",
            "description": "Unpatched issue",
            "severity": "medium",
            "packages": [
                {
                    "name": "curl",
                    "statuses": [
                        {
                            "release_codename": "noble",
                            "status": "needed",
                        }
                    ],
                }
            ],
        }
        entry = parse_ubuntu_cve(sample_cve, "8.5.0", "curl")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2024-9999")
        self.assertEqual(entry["severity"], "MEDIUM")

    def test_parse_ubuntu_cve_upstream_triage_but_old_fix(self):
        # Old releases were fixed in 4.4; the "upstream" pseudo-release is still
        # needs-triage. A newer upstream version must not be reported.
        sample_cve = {
            "id": "CVE-2016-9401",
            "description": "popd double free",
            "severity": "low",
            "packages": [
                {
                    "name": "bash",
                    "statuses": [
                        {"release_codename": "upstream", "status": "needs-triage"},
                        {"release_codename": "focal", "status": "released", "version": "4.4-5ubuntu1"},
                    ],
                }
            ],
        }
        self.assertIsNone(parse_ubuntu_cve(sample_cve, "5.3.15", "bash"))
        self.assertIsNotNone(parse_ubuntu_cve(sample_cve, "4.3", "bash"))

    def test_generate_ubuntu_dataset(self):
        releases_data = {
            "release_data": {
                "curl": [
                    {
                        "name": "curl-8.4.0-build.1",
                        "assets": [
                            {
                                "name": "curl-8.4.0.20231201_123456.zos.pax.Z",
                                "release": "STABLE_curl_1",
                                "community_commitsha": "sha_curl",
                            }
                        ],
                    }
                ]
            }
        }
        identifiers_data = {
            "packages": {
                "curl": {
                    "ubuntu_source": "curl",
                    "skip": False,
                }
            }
        }
        cache = {
            "ubuntu:curl": [
                {
                    "id": "CVE-2023-4567",
                    "description": "Curl bug",
                    "severity": "high",
                    "packages": [
                        {
                            "name": "curl",
                            "statuses": [{"status": "released", "version": "8.5.0-1"}],
                        }
                    ],
                }
            ]
        }
        fetcher = UbuntuFetcher(cache=cache)
        dataset = generate_ubuntu_dataset(releases_data, identifiers_data, fetcher)

        self.assertIn("curl", dataset)
        self.assertIn("STABLE_curl_1", dataset["curl"])
        rel = dataset["curl"]["STABLE_curl_1"]
        self.assertEqual(len(rel["CVEs"]), 1)
        self.assertEqual(rel["CVEs"][0]["id"], "CVE-2023-4567")

    def test_fetch_cves_pagination(self):
        pages = {
            0: {"cves": [{"id": "CVE-1"}, {"id": "CVE-2"}], "total_results": 21},
            20: {"cves": [{"id": "CVE-3"}], "total_results": 21},
        }
        requested = []

        def fake_get(url, *args, **kwargs):
            requested.append(url)
            offset = int(url.rsplit("offset=", 1)[1])
            return 200, json.dumps(pages[offset]).encode("utf-8")

        fetcher = UbuntuFetcher({})
        with patch.object(fetcher, "_http_get", side_effect=fake_get):
            cves = fetcher.fetch_cves_for_package("curl")
        self.assertEqual([c["id"] for c in cves], ["CVE-1", "CVE-2", "CVE-3"])
        self.assertEqual(len(requested), 2)
        self.assertTrue(all("limit=20" in u for u in requested))

    def test_main_fail_soft(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "ubuntu.json")
            with patch("sys.argv", ["fetch_ubuntu.py", "--releases-json", "/nonexistent.json", "--output-file", out_file]):
                exit_code = main()
                self.assertEqual(exit_code, 0)
                self.assertTrue(os.path.exists(out_file))
                with open(out_file) as f:
                    data = json.load(f)
                    self.assertEqual(data, {})


if __name__ == "__main__":
    unittest.main()
