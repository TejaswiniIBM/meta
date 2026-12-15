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

from tools.fetch_debian import (
    DebianFetcher,
    generate_debian_dataset,
    main,
    parse_debian_cve,
    strip_debian_revision,
)


class TestFetchDebian(unittest.TestCase):
    def test_strip_debian_revision(self):
        self.assertEqual(strip_debian_revision("5.2.15-2+b1"), "5.2.15")
        self.assertEqual(strip_debian_revision("1:3.0.12-1~deb11u1"), "3.0.12")
        self.assertEqual(strip_debian_revision("1.2.3"), "1.2.3")

    def test_parse_debian_cve_resolved_and_affected(self):
        cve_info = {
            "description": "Buffer overflow in bash parser",
            "releases": {
                "bookworm": {
                    "status": "resolved",
                    "fixed_version": "5.2.15-2",
                    "urgency": "high",
                }
            },
        }
        # Older version (affected)
        entry = parse_debian_cve("CVE-2023-1234", cve_info, "5.2.0")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2023-1234")
        self.assertEqual(entry["details"], "Buffer overflow in bash parser")
        self.assertEqual(entry["severity"], "HIGH")
        self.assertEqual(entry["fixed_version"], "5.2.15")
        self.assertEqual(entry["source"], "debian")

        # Newer version (not affected)
        entry_fixed = parse_debian_cve("CVE-2023-1234", cve_info, "5.2.15")
        self.assertIsNone(entry_fixed)

    def test_parse_debian_cve_open(self):
        cve_info = {
            "description": "Unresolved issue",
            "releases": {
                "trixie": {
                    "status": "open",
                    "urgency": "medium",
                }
            },
        }
        entry = parse_debian_cve("CVE-2024-5678", cve_info, "1.0.0")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["id"], "CVE-2024-5678")
        self.assertEqual(entry["severity"], "MEDIUM")

    def test_parse_debian_cve_old_release_open_but_upstream_fixed(self):
        # Old Debian release is still "open" (packaged 7.88.1 is vulnerable), but the
        # upstream fix landed in 8.7.1. A newer upstream version is not affected.
        cve_info = {
            "description": "QUIC certificate verification skipped",
            "releases": {
                "bookworm": {"status": "open", "urgency": "unimportant"},
                "sid": {"status": "resolved", "fixed_version": "8.7.1-1", "urgency": "unimportant"},
                "trixie": {"status": "resolved", "fixed_version": "8.7.1-1", "urgency": "unimportant"},
            },
        }
        self.assertIsNone(parse_debian_cve("CVE-2024-2379", cve_info, "8.22.0"))
        entry = parse_debian_cve("CVE-2024-2379", cve_info, "8.5.0")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["fixed_version"], "8.7.1")

    def test_parse_debian_cve_still_open_in_sid(self):
        cve_info = {
            "description": "Unfixed upstream",
            "releases": {
                "sid": {"status": "open", "urgency": "low"},
                "bookworm": {"status": "resolved", "fixed_version": "1.0-1", "urgency": "low"},
            },
        }
        self.assertIsNotNone(parse_debian_cve("CVE-2024-1", cve_info, "9.9.9"))

    def test_generate_debian_dataset(self):
        releases_data = {
            "release_data": {
                "bash": [
                    {
                        "name": "bash-5.1.0-build.1",
                        "assets": [
                            {
                                "name": "bash-5.1.0.20231201_123456.zos.pax.Z",
                                "release": "STABLE_bash_1",
                                "community_commitsha": "commit123",
                            }
                        ],
                    }
                ]
            }
        }
        identifiers_data = {
            "packages": {
                "bash": {
                    "debian_source": "bash",
                    "skip": False,
                }
            }
        }
        tracker_data = {
            "bash": {
                "CVE-2022-0001": {
                    "description": "Bash issue",
                    "releases": {
                        "bookworm": {"status": "resolved", "fixed_version": "5.2.0-1", "urgency": "high"}
                    },
                }
            }
        }

        dataset = generate_debian_dataset(releases_data, identifiers_data, tracker_data)
        self.assertIn("bash", dataset)
        self.assertIn("STABLE_bash_1", dataset["bash"])
        rel = dataset["bash"]["STABLE_bash_1"]
        self.assertEqual(len(rel["CVEs"]), 1)
        self.assertEqual(rel["CVEs"][0]["id"], "CVE-2022-0001")
        self.assertEqual(rel["CVEs"][0]["severity"], "HIGH")

    def test_main_fail_soft(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = os.path.join(tmpdir, "debian.json")
            with patch("sys.argv", ["fetch_debian.py", "--releases-json", "/nonexistent.json", "--output-file", out_file]):
                exit_code = main()
                self.assertEqual(exit_code, 0)
                self.assertTrue(os.path.exists(out_file))
                with open(out_file) as f:
                    data = json.load(f)
                    self.assertEqual(data, {})


if __name__ == "__main__":
    unittest.main()
