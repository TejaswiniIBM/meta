#!/usr/bin/env python3
"""
zopen community Debian Security Tracker Vulnerability Fetcher (task 4.3)

Fetches security data from the Debian Security Tracker JSON API:
  https://security-tracker.debian.org/tracker/data/json

Matches packages mapped with debian_source in data/pkg_identifiers.json against
extracted upstream versions.

Outputs the standard zopen vulnerability schema:
  project -> release -> {release_name, commit_sha, CVEs[]}

Each entry has:
  - id: CVE ID or DSA/TEMP ID
  - details: description from tracker
  - severity: LOW, MEDIUM, HIGH, CRITICAL, or UNKNOWN
  - source: "debian"
  - fixed_version: upstream-equivalent fixed version if resolved
"""

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tools.extract_upstream_versions import extract_all
from tools.fetch_github_advisory import compare_versions
from tools.vulnintel.model import higher_severity, normalize_severity

DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
DEFAULT_IDENTIFIERS_FILE = "data/pkg_identifiers.json"
DEFAULT_RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"

USER_AGENT = "zopen-meta-fetch-debian/1.0"
SSL_CTX = ssl.create_default_context()

URGENCY_MAP = {
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "unimportant": "LOW",
    "not yet assigned": "UNKNOWN",
    "end-of-life": "UNKNOWN",
}


def load_json_source(source: str) -> Any:
    if source.startswith("https://"):
        req = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=90, context=SSL_CTX) as resp:
            return json.loads(resp.read().decode("utf-8"))
    if source.startswith("http://"):
        raise ValueError("Only HTTPS URLs are supported: %s" % source)
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)


def strip_debian_revision(version_str: str) -> str:
    """Strips epoch (1:) and debian revision (-1+b2) to get upstream version."""
    v = version_str.strip()
    if ":" in v:
        v = v.split(":", 1)[1]
    # Strip debian revision e.g. -2, -1.1, -1+deb11u1
    v = re.split(r"-[0-9a-zA-Z.+~]+$", v)[0]
    return v


def parse_debian_cve(
    cve_id: str, cve_info: Dict[str, Any], current_version: str
) -> Optional[Dict[str, Any]]:
    """Evaluates whether current_version is affected by this Debian CVE."""
    releases = cve_info.get("releases", {})
    if not releases:
        return None

    is_vulnerable = False
    highest_urgency = "not yet assigned"
    best_fixed_version = None
    has_open = False
    sid_open = False

    for rel_name, rel_data in releases.items():
        status = rel_data.get("status", "")
        urgency = rel_data.get("urgency", "not yet assigned").lower()
        fixed = rel_data.get("fixed_version")

        if urgency in URGENCY_MAP:
            mapped_sev = URGENCY_MAP[urgency]
            current_best_sev = URGENCY_MAP.get(highest_urgency, "UNKNOWN")
            if higher_severity(mapped_sev, current_best_sev) == mapped_sev:
                highest_urgency = urgency

        if status == "open" or status == "undetermined":
            has_open = True
            if rel_name == "sid":
                sid_open = True
        elif status == "resolved" and fixed and fixed != "0":
            upstream_fixed = strip_debian_revision(fixed)
            # The newest upstream fix is the one that fully resolves the CVE
            if not best_fixed_version or compare_versions(upstream_fixed, best_fixed_version) > 0:
                best_fixed_version = upstream_fixed

    if best_fixed_version:
        # An upstream fix exists: an old Debian release still being "open" only says the
        # packaged (old) version is vulnerable, so decide by comparing upstream versions.
        is_vulnerable = compare_versions(current_version, best_fixed_version) < 0 or sid_open
    else:
        is_vulnerable = has_open

    if not is_vulnerable:
        return None

    details = cve_info.get("description", "")
    severity = URGENCY_MAP.get(highest_urgency, "UNKNOWN")

    entry: Dict[str, Any] = {
        "id": cve_id,
        "details": details,
        "severity": severity,
        "source": "debian",
    }
    if best_fixed_version:
        entry["fixed_version"] = best_fixed_version

    return entry


class DebianFetcher:
    def __init__(self, cache_file: Optional[str] = None, verbose: bool = False):
        self.cache_file = cache_file
        self.verbose = verbose
        self._data: Optional[Dict[str, Any]] = None

    def get_tracker_data(self) -> Dict[str, Any]:
        if self._data is not None:
            return self._data

        # Check local cache file
        if self.cache_file and os.path.exists(self.cache_file):
            try:
                # If cache is younger than 24h, load it
                mtime = os.path.getmtime(self.cache_file)
                if (time.time() - mtime) < 86400:
                    if self.verbose:
                        print(f"Loading Debian tracker data from cache: {self.cache_file}", file=sys.stderr)
                    with open(self.cache_file, "r", encoding="utf-8") as f:
                        self._data = json.load(f)
                        return self._data
            except Exception as e:
                if self.verbose:
                    print(f"Failed to load cache: {e}", file=sys.stderr)

        if self.verbose:
            print("Fetching Debian tracker data from security-tracker.debian.org...", file=sys.stderr)

        req = urllib.request.Request(DEBIAN_TRACKER_URL, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=90, context=SSL_CTX) as resp:
            self._data = json.loads(resp.read().decode("utf-8"))

        if self.cache_file and self._data:
            try:
                tmp = self.cache_file + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self._data, f)
                os.replace(tmp, self.cache_file)
            except Exception:
                pass

        return self._data or {}


def generate_debian_dataset(
    releases_data: Dict[str, Any],
    identifiers_data: Dict[str, Any],
    tracker_data: Dict[str, Any],
    verbose: bool = False,
) -> Dict[str, Dict[str, Any]]:
    packages_map = identifiers_data.get("packages", {})
    upstream_versions = extract_all(releases_data)
    releases_by_pkg = releases_data.get("release_data", releases_data)

    output: Dict[str, Dict[str, Any]] = {}

    for pkg_name, pkg_info in packages_map.items():
        if pkg_info.get("skip"):
            continue

        deb_source = pkg_info.get("debian_source")
        if not deb_source:
            continue

        ver_info = upstream_versions.get(pkg_name, {})
        version = ver_info.get("version")
        if not version or ver_info.get("status") in ("port_like", "unresolved"):
            continue

        pkg_tracker = tracker_data.get(deb_source, {})
        if not pkg_tracker:
            continue

        matched_entries = []
        for cve_id, cve_info in pkg_tracker.items():
            # Debian-internal TEMP-* placeholders have no CVE ID and cannot be deduped or looked up
            if not cve_id.startswith("CVE-"):
                continue
            entry = parse_debian_cve(cve_id, cve_info, version)
            if entry:
                matched_entries.append(entry)

        if not matched_entries:
            continue

        pkg_releases = releases_by_pkg.get(pkg_name, [])
        if not pkg_releases:
            continue

        latest_rel = pkg_releases[0]
        release_name = latest_rel.get("name", "")
        assets = latest_rel.get("assets", [])
        commit_sha = assets[0].get("community_commitsha") if assets else None
        rel_num = assets[0].get("release") if assets else None
        if not rel_num and release_name:
            rel_num = release_name

        if rel_num:
            if pkg_name not in output:
                output[pkg_name] = {}
            output[pkg_name][str(rel_num)] = {
                "release_name": release_name,
                "commit_sha": commit_sha,
                "CVEs": matched_entries,
            }

    return output


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fetch Debian Security Tracker vulnerabilities for zopen packages")
    parser.add_argument("--releases-json", default=DEFAULT_RELEASES_URL, help="Path or URL to zopen_releases_latest.json")
    parser.add_argument("--identifiers-file", default=DEFAULT_IDENTIFIERS_FILE, help="Path to pkg_identifiers.json")
    parser.add_argument("--output-file", required=True, help="Path to write output JSON")
    parser.add_argument("--cache-file", help="Path to cached tracker data file")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        releases = load_json_source(args.releases_json)
        identifiers = load_json_source(args.identifiers_file)
    except Exception as e:
        print(f"WARNING: Could not load releases/identifiers data: {e}", file=sys.stderr)
        with open(args.output_file, "w", encoding="utf-8") as f:
            json.dump({}, f)
        return 0

    fetcher = DebianFetcher(cache_file=args.cache_file, verbose=args.verbose)
    try:
        tracker_data = fetcher.get_tracker_data()
        result = generate_debian_dataset(releases, identifiers, tracker_data, verbose=args.verbose)
    except Exception as e:
        print(f"WARNING: Error fetching/parsing Debian tracker data: {e}", file=sys.stderr)
        result = {}

    tmp_out = args.output_file + ".tmp"
    with open(tmp_out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp_out, args.output_file)

    if args.verbose:
        cve_count = sum(len(r.get("CVEs", [])) for p in result.values() for r in p.values())
        print(f"Wrote Debian dataset to {args.output_file} with {len(result)} packages, {cve_count} CVEs", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
