#!/usr/bin/env python3
"""
zopen community European Vulnerability Database (EUVD) Fetcher (task 4.6)

Fetches vulnerability data from ENISA EUVD API:
  https://euvd.enisa.europa.eu/api/v1/vulnerabilities

Outputs standard zopen vulnerability schema:
  project -> release -> {release_name, commit_sha, CVEs[]}

Each entry has:
  - id: CVE ID or EUVD ID
  - details: description
  - severity: LOW, MEDIUM, HIGH, CRITICAL, or UNKNOWN
  - source: "euvd"
"""

import argparse
import json
import os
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
from tools.vulnintel.model import normalize_severity, severity_from_cvss

EUVD_API_URL = "https://euvd.enisa.europa.eu/api/v1/vulnerabilities"
DEFAULT_IDENTIFIERS_FILE = "data/pkg_identifiers.json"
DEFAULT_RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"

USER_AGENT = "zopen-meta-fetch-euvd/1.0"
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


def parse_euvd_item(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cve_id = item.get("cveId") or item.get("id") or item.get("euvdId")
    if not cve_id:
        return None

    details = item.get("description") or item.get("summary") or ""
    published = item.get("publishedDate") or item.get("publicationDate") or ""

    score = item.get("baseScore") or item.get("cvssScore")
    cvss_score = None
    if score is not None:
        try:
            cvss_score = float(score)
            severity = severity_from_cvss(cvss_score)
        except (ValueError, TypeError):
            severity = normalize_severity(item.get("severity"))
    else:
        severity = normalize_severity(item.get("severity"))

    entry: Dict[str, Any] = {
        "id": cve_id,
        "details": details,
        "published": published,
        "severity": severity,
        "source": "euvd",
    }
    if cvss_score is not None:
        entry["cvss_score"] = cvss_score

    aliases = []
    if item.get("aliases"):
        aliases.extend(item["aliases"])
    if item.get("euvdId") and item.get("euvdId") != cve_id:
        aliases.append(item["euvdId"])
    if aliases:
        entry["aliases"] = aliases

    return entry


class EuvdFetcher:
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

    def fetch_vulnerabilities(self, keyword: str) -> Optional[List[Dict[str, Any]]]:
        cache_key = f"euvd:{keyword}"
        if cache_key in self.cache:
            return self.cache[cache_key]

        encoded_kw = urllib.parse.quote(keyword, safe="")
        url = f"{EUVD_API_URL}?keyword={encoded_kw}&limit=50"

        if self.verbose:
            print(f"Querying EUVD API: {keyword}", file=sys.stderr)

        status, body = self._http_get(url)
        if status != 200:
            return None

        try:
            data = json.loads(body.decode("utf-8"))
            items = data.get("items", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
            self.cache[cache_key] = items
            return items
        except ValueError:
            return None


def generate_euvd_dataset(
    releases_data: Dict[str, Any],
    identifiers_data: Dict[str, Any],
    fetcher: EuvdFetcher,
    save_cache_fn: Optional[Any] = None,
    verbose: bool = False,
) -> Dict[str, Dict[str, Any]]:
    packages_map = identifiers_data.get("packages", {})
    releases_by_pkg = releases_data.get("release_data", releases_data)

    output: Dict[str, Dict[str, Any]] = {}

    for pkg_name, pkg_info in packages_map.items():
        if pkg_info.get("skip"):
            continue

        cpe_product = pkg_info.get("cpe_product") or pkg_name
        items = fetcher.fetch_vulnerabilities(cpe_product)
        if save_cache_fn:
            save_cache_fn()

        if not items:
            continue

        matched_entries = []
        for item in items:
            entry = parse_euvd_item(item)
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
    parser = argparse.ArgumentParser(description="Fetch EUVD vulnerabilities for zopen packages")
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

    fetcher = EuvdFetcher(cache, verbose=args.verbose)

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
        result = generate_euvd_dataset(releases, identifiers, fetcher, save_cache, args.verbose)
    except Exception as e:
        print(f"WARNING: Error generating EUVD dataset: {e}", file=sys.stderr)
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
        print(f"Wrote EUVD dataset to {args.output_file} with {len(result)} packages, {cve_count} CVEs", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
