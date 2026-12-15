#!/usr/bin/env python3
"""
zopen community Ubuntu Security Tracker Vulnerability Fetcher (task 4.4)

Fetches security data from the Ubuntu Security API:
  https://ubuntu.com/security/cves.json?package={ubuntu_source}

Matches packages mapped with ubuntu_source in data/pkg_identifiers.json against
extracted upstream versions.

Outputs the standard zopen vulnerability schema:
  project -> release -> {release_name, commit_sha, CVEs[]}

Each entry has:
  - id: CVE ID
  - details: description from tracker
  - severity: LOW, MEDIUM, HIGH, CRITICAL, or UNKNOWN
  - source: "ubuntu"
  - fixed_version: upstream-equivalent fixed version if released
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
from tools.fetch_debian import strip_debian_revision
from tools.fetch_github_advisory import compare_versions
from tools.vulnintel.model import higher_severity, normalize_severity

UBUNTU_CVE_URL = "https://ubuntu.com/security/cves.json"
PAGE_SIZE = 20  # maximum accepted by the API
MAX_RESULTS_PER_PACKAGE = 2000
DEFAULT_IDENTIFIERS_FILE = "data/pkg_identifiers.json"
DEFAULT_RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"

USER_AGENT = "zopen-meta-fetch-ubuntu/1.0"
SSL_CTX = ssl.create_default_context()

SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "negligible": "LOW",
    "unknown": "UNKNOWN",
    "untriaged": "UNKNOWN",
}


def load_json_source(source: str) -> Any:
    if source.startswith("https://"):
        req = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=60, context=SSL_CTX) as resp:
            return json.loads(resp.read().decode("utf-8"))
    if source.startswith("http://"):
        raise ValueError("Only HTTPS URLs are supported: %s" % source)
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)


def parse_ubuntu_cve(cve_data: Dict[str, Any], current_version: str, pkg_name: str) -> Optional[Dict[str, Any]]:
    """Evaluates whether current_version is affected by this Ubuntu CVE."""
    cve_id = cve_data.get("id")
    if not cve_id:
        return None

    is_vulnerable = False
    has_open = False
    best_fixed = None

    packages = cve_data.get("packages", [])
    for pkg in packages:
        if pkg.get("name") and pkg.get("name") != pkg_name:
            continue
        statuses = pkg.get("statuses", [])
        for st in statuses:
            status = st.get("status", "")
            ver = st.get("version")
            # "upstream: needs-triage" only means Ubuntu has not assessed the upstream
            # project yet. It carries no evidence that this version is affected.
            if st.get("release_codename") == "upstream" and status == "needs-triage":
                continue
            if status in ("needed", "pending", "deferred", "needs-triage"):
                has_open = True
            elif status in ("released", "fixed") and ver:
                upstream_fixed = strip_debian_revision(ver)
                # The newest upstream fix is the one that fully resolves the CVE
                if not best_fixed or compare_versions(upstream_fixed, best_fixed) > 0:
                    best_fixed = upstream_fixed

    if best_fixed:
        # An upstream fix exists. An unfixed status on an old Ubuntu release (or the
        # "upstream" pseudo-release awaiting triage) only describes the packaged version,
        # so decide by comparing upstream versions.
        is_vulnerable = compare_versions(current_version, best_fixed) < 0
    else:
        is_vulnerable = has_open

    if not is_vulnerable and packages:
        return None

    raw_sev = str(cve_data.get("severity", "")).lower()
    severity = SEVERITY_MAP.get(raw_sev, normalize_severity(raw_sev))
    details = cve_data.get("description") or ""

    entry: Dict[str, Any] = {
        "id": cve_id,
        "details": details,
        "published": cve_data.get("published", ""),
        "severity": severity,
        "source": "ubuntu",
    }
    if best_fixed:
        entry["fixed_version"] = best_fixed

    return entry


class UbuntuFetcher:
    def __init__(self, cache: Dict[str, Any], verbose: bool = False):
        self.cache = cache
        self.verbose = verbose
        self.interval = 1.0
        self._last_req = 0.0

    def _http_get(self, url: str, timeout: int = 45, max_retries: int = 3) -> Tuple[int, bytes]:
        headers = {"User-Agent": USER_AGENT}
        delay = 3.0
        for attempt in range(max_retries):
            wait = self.interval - (time.monotonic() - self._last_req)
            if wait > 0:
                time.sleep(wait)
            self._last_req = time.monotonic()

            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as e:
                if e.code in (403, 429, 503) and attempt < max_retries - 1:
                    time.sleep(delay)
                    delay *= 2
                    continue
                return e.code, b""
            except Exception:
                if attempt < max_retries - 1:
                    time.sleep(delay)
                    delay *= 2
                    continue
                return 0, b""
        return 0, b""

    def fetch_cves_for_package(self, package: str) -> Optional[List[Dict[str, Any]]]:
        cache_key = f"ubuntu:{package}"
        if cache_key in self.cache:
            return self.cache[cache_key]

        encoded_pkg = urllib.parse.quote(package, safe="")
        all_cves: List[Dict[str, Any]] = []
        offset = 0

        if self.verbose:
            print(f"Querying Ubuntu CVE API: {package}", file=sys.stderr)

        # The API rejects limit > 20 with HTTP 422, so page through with offset.
        while True:
            url = f"{UBUNTU_CVE_URL}?package={encoded_pkg}&limit={PAGE_SIZE}&offset={offset}"
            status, body = self._http_get(url)
            if status != 200:
                if self.verbose:
                    print(f"Ubuntu CVE API returned HTTP {status} for {package}", file=sys.stderr)
                return None

            try:
                data = json.loads(body.decode("utf-8"))
            except ValueError:
                return None

            page = data.get("cves", [])
            all_cves.extend(page)
            offset += PAGE_SIZE
            total = data.get("total_results", 0)
            if not page or offset >= total or offset >= MAX_RESULTS_PER_PACKAGE:
                break

        self.cache[cache_key] = all_cves
        return all_cves


def generate_ubuntu_dataset(
    releases_data: Dict[str, Any],
    identifiers_data: Dict[str, Any],
    fetcher: UbuntuFetcher,
    save_cache_fn: Optional[Any] = None,
    verbose: bool = False,
) -> Dict[str, Dict[str, Any]]:
    packages_map = identifiers_data.get("packages", {})
    upstream_versions = extract_all(releases_data)
    releases_by_pkg = releases_data.get("release_data", releases_data)

    output: Dict[str, Dict[str, Any]] = {}

    for pkg_name, pkg_info in packages_map.items():
        if pkg_info.get("skip"):
            continue

        ubuntu_source = pkg_info.get("ubuntu_source")
        if not ubuntu_source:
            continue

        ver_info = upstream_versions.get(pkg_name, {})
        version = ver_info.get("version")
        if not version or ver_info.get("status") in ("port_like", "unresolved"):
            continue

        cves_data = fetcher.fetch_cves_for_package(ubuntu_source)
        if save_cache_fn:
            save_cache_fn()

        if cves_data is None:
            continue

        matched_entries = []
        for cve in cves_data:
            entry = parse_ubuntu_cve(cve, version, ubuntu_source)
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
    parser = argparse.ArgumentParser(description="Fetch Ubuntu Security vulnerabilities for zopen packages")
    parser.add_argument("--releases-json", default=DEFAULT_RELEASES_URL, help="Path or URL to zopen_releases_latest.json")
    parser.add_argument("--identifiers-file", default=DEFAULT_IDENTIFIERS_FILE, help="Path to pkg_identifiers.json")
    parser.add_argument("--output-file", required=True, help="Path to write output JSON")
    parser.add_argument("--cache-file", help="Path to persistent lookup cache file")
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

    cache: Dict[str, Any] = {}
    if args.cache_file and os.path.exists(args.cache_file):
        try:
            with open(args.cache_file, "r", encoding="utf-8") as f:
                cache = json.load(f)
        except Exception:
            pass

    fetcher = UbuntuFetcher(cache, verbose=args.verbose)

    def save_cache() -> None:
        if args.cache_file:
            tmp = args.cache_file + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(cache, f)
                os.replace(tmp, args.cache_file)
            except Exception:
                pass

    try:
        result = generate_ubuntu_dataset(releases, identifiers, fetcher, save_cache, args.verbose)
    except Exception as e:
        print(f"WARNING: Error generating Ubuntu dataset: {e}", file=sys.stderr)
        result = {}
    finally:
        save_cache()

    tmp_out = args.output_file + ".tmp"
    with open(tmp_out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp_out, args.output_file)

    if args.verbose:
        cve_count = sum(len(r.get("CVEs", [])) for p in result.values() for r in p.values())
        print(f"Wrote Ubuntu dataset to {args.output_file} with {len(result)} packages, {cve_count} CVEs", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
