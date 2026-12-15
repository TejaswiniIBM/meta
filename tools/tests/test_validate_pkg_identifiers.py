#!/usr/bin/env python3
"""Unit tests for tools/validate_pkg_identifiers.py (no network)."""

import os
import sys
import unittest

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from validate_pkg_identifiers import validate, validate_entry

RELEASES = {"release_data": {"curl": [], "libevent": [], "zosnc": []}}


def good(**kw):
    e = {
        "cpe_vendor": "haxx", "cpe_product": "curl", "debian_source": "curl", "ubuntu_source": "curl",
        "redhat_source": None, "ghsa_ecosystem": None, "ghsa_package": None,
        "upstream_repo": "curl/curl", "skip": False, "reason": None, "reviewed": True,
    }
    e.update(kw)
    return e


def mapping(**packages):
    return {"packages": packages}


class TestEntry(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate_entry("curl", good()), [])

    def test_skip_needs_reason(self):
        self.assertTrue(validate_entry("x", {"skip": True, "reason": ""}))
        self.assertEqual(validate_entry("x", {"skip": True, "reason": "zopen tool"}), [])

    def test_cpe_pair(self):
        self.assertTrue(validate_entry("x", good(cpe_product=None)))

    def test_cpe_format(self):
        self.assertTrue(validate_entry("x", good(cpe_vendor="Haxx")))
        self.assertTrue(validate_entry("x", good(cpe_vendor="a:b")))

    def test_distro_name_format(self):
        self.assertTrue(validate_entry("x", good(debian_source="Bad Name")))

    def test_ghsa_pair_and_ecosystem(self):
        self.assertTrue(validate_entry("x", good(ghsa_ecosystem="pip")))
        self.assertTrue(validate_entry("x", good(ghsa_ecosystem="cobol", ghsa_package="p")))
        self.assertEqual(validate_entry("x", good(ghsa_ecosystem="pip", ghsa_package="bcrypt")), [])

    def test_upstream_repo_format(self):
        self.assertTrue(validate_entry("x", good(upstream_repo="https://github.com/a/b")))

    def test_unknown_field_and_types(self):
        self.assertTrue(validate_entry("x", good(extra=1)))
        self.assertTrue(validate_entry("x", good(skip="no")))

    def test_needs_an_identifier(self):
        self.assertTrue(
            validate_entry("x", good(cpe_vendor=None, cpe_product=None, debian_source=None, ubuntu_source=None))
        )

    def test_not_an_object(self):
        self.assertTrue(validate_entry("x", "curl"))


class TestValidate(unittest.TestCase):
    def full(self):
        return mapping(
            curl=good(),
            libevent=good(cpe_vendor="libevent_project", cpe_product="libevent", debian_source="libevent"),
            zosnc={"skip": True, "reason": "zopen-specific tool"},
        )

    def test_ok(self):
        errors, warnings = validate(self.full(), RELEASES)
        self.assertEqual((errors, warnings), ([], []))

    def test_missing_package(self):
        m = self.full()
        del m["packages"]["libevent"]
        errors, _ = validate(m, RELEASES)
        self.assertEqual(len(errors), 1)
        self.assertIn("libevent", errors[0])

    def test_stale_entry_is_warning(self):
        m = self.full()
        m["packages"]["gone"] = good(cpe_vendor="gone", cpe_product="gone")
        errors, warnings = validate(m, RELEASES)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)

    def test_duplicate_cpe(self):
        m = self.full()
        m["packages"]["libevent"] = good()
        errors, _ = validate(m, RELEASES)
        self.assertTrue(any("duplicate CPE haxx:curl" in e for e in errors))

    def test_skipped_entries_do_not_count_for_duplicates(self):
        m = self.full()
        m["packages"]["zosnc"] = {"skip": True, "reason": "x", "cpe_vendor": "haxx", "cpe_product": "curl"}
        errors, _ = validate(m, RELEASES)
        self.assertEqual(errors, [])

    def test_require_reviewed(self):
        m = self.full()
        m["packages"]["curl"]["reviewed"] = False
        self.assertEqual(validate(m, RELEASES)[0], [])
        errors, _ = validate(m, RELEASES, require_reviewed=True)
        self.assertTrue(any("curl: not reviewed" in e for e in errors))
        self.assertTrue(any("zosnc: not reviewed" in e for e in errors))

    def test_bad_top_level(self):
        self.assertTrue(validate({}, RELEASES)[0])
        self.assertTrue(validate({"packages": []}, RELEASES)[0])


if __name__ == "__main__":
    unittest.main()
