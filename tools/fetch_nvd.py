#!/usr/bin/env python3
"""
zopen community NVD Vulnerability Fetcher (task 4.1)

Fetches known vulnerabilities from the NIST NVD CVE API 2.0 for packages
mapped in data/pkg_identifiers.json with upstream versions extracted by
tools/extract_upstream_versions.py.

Outputs the standard zopen vulnerability schema:
  project -> release -> {release_name, commit_sha, CVEs[]}

Each CVE entry includes:
  id, details, published, severity, source ("nvd"), cvss_score, references

Features:
  - Supports NVD_API_KEY environment variable (50 req/30s vs 5 req/30s).
  - Throttled requests with exponential backoff on 403/429/503.
  - On-disk caching in --cache-file keyed on (cpe_vendor, cpe_product, version).
  - Fail-soft: exits 0 with an empty {} or partial result on unrecoverable feed failure.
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
from tools.vulnintel.model import severity_from_cvss

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_IDENTIFIERS_FILE = "data/pkg_identifiers.json"
DEFAULT_RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"

USER_AGENT = "zopen-meta-fetch-nvd/1.0"
SSL_CTX = ssl.create_default_context()


def load_json_source(source: str) -> Any:
    if source.startswith("https://"):
        req = urllib.request.Request(source, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=60, context=SSL_CTX) as resp:
            return json.loads(resp.read().decode("utf-8"))
    if source.startswith("http://"):
        raise ValueError("Only HTTPS URLs are supported: %s" % source)
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)


def build_cpe_uri(vendor: str, product: str, version: str) -> str:
    """Builds a CPE 2.3 URI for NVD lookup."""
    # Replace any colons or spaces if present
    v = vendor.strip().lower().replace(":", "_").replace(" ", "_")
    p = product.strip().lower().replace(":", "_").replace(" ", "_")
    ver = version.strip().replace(":", "_").replace(" ", "_")
    return f"cpe:2.3:a:{v}:{p}:{ver}:*:*:*:*:*:*:*"


def parse_cve_item(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extracts relevant fields from an NVD CVE item."""
    cve = item.get("cve", {})
    cve_id = cve.get("id")
    if not cve_id:
        return None

    # Description (prefer English)
    details = ""
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            details = desc.get("value", "")
            break
    if not details and cve.get("descriptions"):
        details = cve["descriptions"][0].get("value", "")

    published = cve.get("published", "")

    # CVSS Score and Severity
    metrics = cve.get("metrics", {})
    cvss_score: Optional[float] = None
    severity: str = "UNKNOWN"

    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_list = metrics.get(key, [])
        if metric_list:
            data = metric_list[0].get("cvssData", {})
            score = data.get("baseScore")
            if score is not None:
                try:
                    cvss_score = float(score)
                    severity = severity_from_cvss(cvss_score)
                    break
                except (ValueError, TypeError):
                    pass

    # References
    references = [ref.get("url") for ref in cve.get("references", []) if ref.get("url")]

    entry: Dict[str, Any] = {
        "id": cve_id,
        "details": details,
        "published": published,
        "severity": severity,
        "source": "nvd",
    }
    if cvss_score is not None:
        entry["cvss_score"] = cvss_score
    if references:
        entry["references"] = references

    return entry


class NvdFetcher:
    def __init__(self, cache: Dict[str, Any], api_key: Optional[str] = None, verbose: bool = False):
        self.cache = cache
        self.api_key = api_key
        self.verbose = verbose
        # 50 requests per 30s with key (~0.6s), 5 requests per 30s without key (~6.0s)
        self.interval = 0.65 if api_key else 6.5
        self._last_req = 0.0

    def _http_get(self, url: str, timeout: int = 45, max_retries: int = 3) -> Tuple[int, bytes]:
        headers = {"User-Agent": USER_AGENT}
        if self.api_key:
            headers["apiKey"] = self.api_key

        delay = 5.0
        for attempt in range(max_retries):
            # Throttle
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
                    if self.verbose:
                        print(f"NVD API returned {e.code}; retrying in {delay:.1f}s...", file=sys.stderr)
                    time.sleep(delay)
                    delay *= 2
                    continue
                return e.code, b""
            except Exception as e:
                if attempt < max_retries - 1:
                    if self.verbose:
                        print(f"Request failed: {e}; retrying in {delay:.1f}s...", file=sys.stderr)
                    time.sleep(delay)
                    delay *= 2
                    continue
                return 0, b""
        return 0, b""

    def fetch_cves_for_cpe(self, vendor: str, product: str, version: str) -> Optional[List[Dict[str, Any]]]:
        """Queries NVD CVE API 2.0 for a given CPE vendor, product, and version."""
        cache_key = f"cpe:{vendor}:{product}:{version}"
        if cache_key in self.cache:
            return self.cache[cache_key]

        cpe_uri = build_cpe_uri(vendor, product, version)
        encoded_cpe = urllib.parse.quote(cpe_uri, safe="")
        url = f"{NVD_CVE_URL}?cpeName={encoded_cpe}&resultsPerPage=2000"

        if self.verbose:
            print(f"Querying NVD: {cpe_uri}", file=sys.stderr)

        status, body = self._http_get(url)
        if status != 200:
            if self.verbose:
                print(f"NVD request returned HTTP {status} for {cpe_uri}", file=sys.stderr)
            return None

        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            return None

        cves = []
        for item in data.get("vulnerabilities", []):
            entry = parse_cve_item(item)
            if entry:
                cves.append(entry)

        self.cache[cache_key] = cves
        return cves


def generate_nvd_dataset(
    releases_data: Dict[str, Any],
    identifiers_data: Dict[str, Any],
    fetcher: NvdFetcher,
    save_cache_fn: Optional[Any] = None,
    verbose: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Builds the project -> release -> CVEs dataset from NVD."""
    packages_map = identifiers_data.get("packages", {})
    upstream_versions = extract_all(releases_data)
    releases_by_pkg = releases_data.get("release_data", releases_data)

    output: Dict[str, Dict[str, Any]] = {}

    for pkg_name, pkg_info in packages_map.items():
        if pkg_info.get("skip"):
            continue

        cpe_vendor = pkg_info.get("cpe_vendor")
        cpe_product = pkg_info.get("cpe_product")
        if not cpe_vendor or not cpe_product:
            continue

        ver_info = upstream_versions.get(pkg_name, {})
        version = ver_info.get("version")
        if not version or ver_info.get("status") in ("port_like", "unresolved"):
            continue

        cves = fetcher.fetch_cves_for_cpe(cpe_vendor, cpe_product, version)
        if save_cache_fn:
            save_cache_fn()

        if cves is None:
            continue

        if not cves:
            continue

        # Map to releases
        pkg_releases = releases_by_pkg.get(pkg_name, [])
        if not pkg_releases:
            continue

        # Attach to the latest release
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
                "CVEs": cves,
            }

    return output


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fetch NVD vulnerabilities for zopen packages")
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
        # Fail-soft
        with open(args.output_file, "w", encoding="utf-8") as f:
            json.dump({}, f)
        return 0

    cache: Dict[str, Any] = {}
    if args.cache_file and os.path.exists(args.cache_file):
        try:
            with open(args.cache_file, "r", encoding="utf-8") as f:
                cache = json.load(f)
        except Exception as e:
            if args.verbose:
                print(f"Could not load cache: {e}", file=sys.stderr)

    api_key = os.environ.get("NVD_API_KEY")
    fetcher = NvdFetcher(cache, api_key=api_key, verbose=args.verbose)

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
        result = generate_nvd_dataset(releases, identifiers, fetcher, save_cache, args.verbose)
    except Exception as e:
        print(f"WARNING: Error generating NVD dataset: {e}", file=sys.stderr)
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
        print(f"Wrote NVD dataset to {args.output_file} with {len(result)} packages, {cve_count} CVEs", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
