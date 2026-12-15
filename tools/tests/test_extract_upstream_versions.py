#!/usr/bin/env python3
"""Unit tests for tools/extract_upstream_versions.py (no network)."""

import os
import sys
import unittest

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from extract_upstream_versions import (
    asset_stem,
    extract_all,
    extract_package,
    normalize,
    version_from_filename,
    version_from_title,
)

REL = "20260116_095658"


def release(asset_name, version, title="pkg (Build 1) - (STABLE)"):
    return {
        "name": title,
        "assets": [{"name": asset_name, "version": version, "release": REL}],
    }


class TestFilename(unittest.TestCase):
    def test_stem(self):
        self.assertEqual(asset_stem("spdlog-v1.17.0.%s.zos.pax.Z" % REL, REL), "spdlog-v1.17.0")

    def test_versions(self):
        cases = {
            "spdlog-v1.17.0": "1.17.0",
            "gzip-1.14": "1.14",
            "libevent-2.1.12-stable": "2.1.12",
            "terraform-heads.v1.7.4": "1.7.4",
            "cppcheck-heads.2.14.2": "2.14.2",
            "apache-maven-3.9.14": "3.9.14",
            "gradle-8.14-bin": "8.14",
            "tmux-3.7a": "3.7a",
            "doxygen-Release_1_13_2": "1.13.2",
            "less-710-rel": "710",
            "sudo-1.9.17p1": "1.9.17p1",
            "openssh-10.3p1": "10.3p1",
            "tool-1.9.17rc1": "1.9.17rc1",
        }
        for stem, expected in cases.items():
            self.assertEqual(version_from_filename(stem), expected, stem)

    def test_no_version(self):
        for stem in ("check_python-DEV", "popt-master", "zosnc-DEV", "md4c-DEV", "libbsd-main"):
            self.assertIsNone(version_from_filename(stem), stem)

    def test_digits_in_package_name_are_not_versions(self):
        self.assertIsNone(version_from_filename("python3-DEV"))
        self.assertEqual(version_from_filename("log4cxx-1.2.0"), "1.2.0")


class TestTitle(unittest.TestCase):
    def test_title(self):
        self.assertEqual(version_from_title("msgpack 1.2.2 (Build 281) - (STABLE)", "msgpack"), "1.2.2")
        self.assertIsNone(version_from_title("libevent (Build 3207) - (STABLE)", "libevent"))
        self.assertEqual(version_from_title("less 710 (Build 374) - (STABLE)", "less"), "710")


class TestNormalize(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize("2.1.1.0"), "2.1.1")
        self.assertEqual(normalize("v2.1.1"), "2.1.1")
        self.assertEqual(normalize("1.10.0"), "1.10")
        self.assertEqual(normalize("10.3p1"), "10.3")
        self.assertEqual(normalize("6.00"), "6")
        self.assertEqual(normalize("4.09.01"), "4.9.1")


class TestExtractPackage(unittest.TestCase):
    def test_filename_wins_over_port_like_metadata(self):
        r = extract_package("libevent", release("libevent-2.1.12-stable.%s.zos.pax.Z" % REL, "1.0.0.0"))
        self.assertEqual((r["version"], r["source"], r["status"]), ("2.1.12", "filename", "ok"))

    def test_padded_metadata_agrees(self):
        r = extract_package("glow", release("glow-v2.1.1.%s.zos.pax.Z" % REL, "2.1.1.0"))
        self.assertEqual((r["version"], r["status"]), ("2.1.1", "ok"))

    def test_metadata_used_when_filename_has_no_version(self):
        r = extract_package("ant", release("ant-DEV.%s.zos.pax.Z" % REL, "1.10.17"))
        self.assertEqual((r["version"], r["source"], r["status"]), ("1.10.17", "metadata", "ok"))

    def test_title_used_when_metadata_is_port_like(self):
        r = extract_package(
            "prompters", release("prompters-main.%s.zos.pax.Z" % REL, "1.0.0", "prompters 0.4.2 (Build 1) - (STABLE)")
        )
        self.assertEqual((r["version"], r["source"]), ("0.4.2", "title"))

    def test_conflict_is_flagged_and_filename_is_used(self):
        r = extract_package("lzip", release("lzip-1.25.%s.zos.pax.Z" % REL, "1.24"))
        self.assertEqual((r["version"], r["status"]), ("1.25", "conflict"))

    def test_more_specific_metadata_refines_filename(self):
        r = extract_package("bash", release("bash-5.3.%s.zos.pax.Z" % REL, "5.3.15"))
        self.assertEqual((r["version"], r["source"], r["status"]), ("5.3.15", "metadata", "ok"))

    def test_portable_suffix_and_zero_padding_are_not_conflicts(self):
        r = extract_package("openssh", release("openssh-10.3p1.%s.zos.pax.Z" % REL, "10.3"))
        self.assertEqual((r["version"], r["status"]), ("10.3p1", "ok"))
        r = extract_package("screen", release("screen-4.9.1.%s.zos.pax.Z" % REL, "4.09.01"))
        self.assertEqual((r["version"], r["status"]), ("4.9.1", "ok"))

    def test_port_like_only(self):
        r = extract_package("zosnc", release("zosnc-DEV.%s.zos.pax.Z" % REL, "1.0.0.0"))
        self.assertEqual((r["version"], r["status"]), (None, "port_like"))

    def test_unresolved(self):
        r = extract_package("x", {"name": "x (Build 1)", "assets": []})
        self.assertEqual((r["version"], r["status"]), (None, "unresolved"))

    def test_extract_all_accepts_wrapped_and_plain(self):
        rel = release("gzip-1.14.%s.zos.pax.Z" % REL, "1.14")
        self.assertEqual(extract_all({"release_data": {"gzip": [rel]}})["gzip"]["version"], "1.14")
        self.assertEqual(extract_all({"gzip": [rel]})["gzip"]["version"], "1.14")


if __name__ == "__main__":
    unittest.main()
