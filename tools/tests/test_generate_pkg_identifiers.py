#!/usr/bin/env python3
"""Unit tests for tools/generate_pkg_identifiers.py (no network)."""

import os
import sys
import unittest

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from generate_pkg_identifiers import (
    choose_vendor,
    parse_upstream_repo,
    product_candidates,
    repo_from_asset_url,
    skip_reason,
)


class TestParse(unittest.TestCase):
    def test_dev_url_preferred(self):
        text = (
            'export ZOPEN_STABLE_URL="https://curl.se/download/curl-${CURL_VERSION}.tar.gz"\n'
            'export ZOPEN_DEV_URL="https://github.com/curl/curl.git"\n'
        )
        self.assertEqual(parse_upstream_repo(text), "curl/curl")

    def test_falls_back_to_stable_url(self):
        text = 'export ZOPEN_STABLE_URL="https://github.com/libevent/libevent/releases/download/release-2.1.12-stable/x.tar.gz"\n'
        self.assertEqual(parse_upstream_repo(text), "libevent/libevent")

    def test_non_github(self):
        self.assertIsNone(parse_upstream_repo('export ZOPEN_STABLE_URL="https://ftp.gnu.org/gnu/gzip/gzip-1.14.tar.gz"\n'))

    def test_dev_non_github_uses_stable_github(self):
        text = (
            'export ZOPEN_DEV_URL="https://git.savannah.gnu.org/git/foo.git"\n'
            'export ZOPEN_STABLE_URL="https://github.com/foo/foo/archive/v1.tar.gz"\n'
        )
        self.assertEqual(parse_upstream_repo(text), "foo/foo")

    def test_repo_from_asset_url(self):
        self.assertEqual(
            repo_from_asset_url("https://github.com/zopencommunity/libeventport/releases/download/T/x.pax.Z"),
            "libeventport",
        )
        self.assertIsNone(repo_from_asset_url("https://example.com/x"))


class TestSkip(unittest.TestCase):
    def test_skip(self):
        self.assertIsNotNone(skip_reason("meta", None))
        self.assertIsNotNone(skip_reason("check_python", None))
        self.assertIsNotNone(skip_reason("foo", "zopencommunity/foo"))
        self.assertIsNone(skip_reason("curl", "curl/curl"))
        self.assertIsNone(skip_reason("curl", None))


class TestCpe(unittest.TestCase):
    def test_candidates(self):
        self.assertEqual(product_candidates("libevent"), ["libevent", "event"])
        self.assertEqual(product_candidates("Git-Extras"), ["git-extras", "git_extras"])

    def test_single_vendor_is_high(self):
        self.assertEqual(choose_vendor({"libevent_project": 81}), ("libevent_project", "high"))

    def test_majority_is_medium(self):
        self.assertEqual(choose_vendor({"haxx": 228, "curl_project": 8}), ("haxx", "medium"))

    def test_split_vendors_are_not_chosen(self):
        self.assertEqual(choose_vendor({"a": 50, "b": 50}), (None, "none"))

    def test_empty(self):
        self.assertEqual(choose_vendor({}), (None, "none"))


if __name__ == "__main__":
    unittest.main()
