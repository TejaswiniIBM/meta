#!/usr/bin/env python3
"""
zopen community GitHub Advisory Vulnerability Fetcher (task 4.2)

Fetches security advisories from the GitHub Advisory Database REST API
(https://api.github.com/advisories) for packages mapped with ghsa_ecosystem and
ghsa_package in data/pkg_identifiers.json.

Outputs the standard zopen vulnerability schema:
  project -> release -> {release_name, commit_sha, CVEs[]}

Each entry has:
  - id: GHSA ID (e.g. GHSA-xxxx-xxxx-xxxx)
  - aliases: CVE ID and other aliases
  - details: summary or description
  - published: timestamp
  - severity: LOW, MEDIUM, HIGH, CRITICAL, or UNKNOWN
  - source: "github"
  - fixed_version: first patched version if available

Features:
  - Supports GITHUB_TOKEN / GH_TOKEN environment variables.
  - Matches installed package versions against vulnerable_version_range expressions.
  - Persistent on-disk caching in --cache-file.
  - Fail-soft: exits 0 with {} or partial results on network/API failure.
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
from tools.vulnintel.model import normalize_severity

GH_ADVISORIES_URL = "https://api.github.com/advisories"
DEFAULT_IDENTIFIERS_FILE = "data/pkg_identifiers.json"
DEFAULT_RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"

USER_AGENT = "zopen-meta-fetch-github/1.0"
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


# ------------------------------------------------------------- Version matching

def parse_version_tuple(v_str: str) -> Tuple[Any, ...]:
    """Converts a version string into a comparable tuple."""
    v_clean = re.sub(r"^[vV]", "", v_str.strip())
    # Split on dots, hyphens, and numeric/alpha transitions
    parts = re.split(r"([0-9]+|[^0-9.]+)", v_clean)
    parsed = []
    for p in parts:
        if not p or p == ".":
            continue
        if p.isdigit():
            parsed.append(int(p))
        else:
            parsed.append(p.lower())
    return tuple(parsed)


PRERELEASE_MARKERS = ("rc", "alpha", "beta", "pre", "dev", "snapshot")


def _is_prerelease_tail(part: Any) -> bool:
    """True when a trailing version string part marks a pre-release (e.g. '~rc', '-beta')."""
    if not isinstance(part, str):
        return False
    cleaned = part.lstrip("~-_.+")
    return part.startswith("~") or cleaned.startswith(PRERELEASE_MARKERS)


def compare_versions(v1: str, v2: str) -> int:
    """Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2."""
    t1 = parse_version_tuple(v1)
    t2 = parse_version_tuple(v2)

    # Pad with zeros to match numeric lengths where possible
    max_len = max(len(t1), len(t2))
    for i in range(max_len):
        # A version that ends where the other continues with a pre-release marker is the
        # final release, which is newer: 8.22.0 > 8.22.0~rc3
        if i >= len(t1) and _is_prerelease_tail(t2[i]):
            return 1
        if i >= len(t2) and _is_prerelease_tail(t1[i]):
            return -1
        part1 = t1[i] if i < len(t1) else 0
        part2 = t2[i] if i < len(t2) else 0

        if isinstance(part1, int) and isinstance(part2, int):
            if part1 != part2:
                return -1 if part1 < part2 else 1
        elif isinstance(part1, str) and isinstance(part2, str):
            if part1 != part2:
                return -1 if part1 < part2 else 1
        else:
            # Number vs string: numbers are considered release versions, string suffixes often prereleases
            s1 = str(part1)
            s2 = str(part2)
            if s1 != s2:
                return -1 if s1 < s2 else 1
    return 0


def matches_single_constraint(version: str, op: str, target: str) -> bool:
    """Evaluates version against an operator (e.g. '<', '<=', '>=', '=', '!=')."""
    cmp = compare_versions(version, target)
    if op in ("=", "=="):
        return cmp == 0
    elif op == "<":
        return cmp < 0
    elif op == "<=":
        return cmp <= 0
    elif op == ">":
        return cmp > 0
    elif op == ">=":
        return cmp >= 0
    elif op == "!=":
        return cmp != 0
    return False


def is_version_vulnerable(version: str, range_spec: Optional[str]) -> bool:
    """
    Checks if a version satisfies a range expression.
    Examples of range_spec:
      - '< 1.2.3'
      - '>= 1.0.0, < 1.2.0'
      - '= 2.0'
    """
    if not range_spec or not range_spec.strip():
        return True

    # Split by comma for composite constraints
    clauses = [c.strip() for c in range_spec.split(",") if c.strip()]
    for clause in clauses:
        m = re.match(r"^(<=|>=|<|>|==|=|!=)\s*(.+)$", clause)
        if m:
            op, target = m.group(1), m.group(2).strip()
            if not matches_single_constraint(version, op, target):
                return False
        else:
            # Bare version treated as equality
            if not matches_single_constraint(version, "=", clause):
                return False
    return True


# ------------------------------------------------------------- Advisory parsing

def parse_github_advisory(advisory: Dict[str, Any], current_version: str) -> Optional[Dict[str, Any]]:
    """Extracts a CVE/GHSA entry from a GitHub advisory if current_version is vulnerable."""
    ghsa_id = advisory.get("ghsa_id")
    if not ghsa_id:
        return None

    # Check if current_version is affected
    vulns = advisory.get("vulnerabilities", [])
    affected = False
    fixed_version = None

    if not vulns:
        affected = True
    else:
        for v in vulns:
            rng = v.get("vulnerable_version_range")
            if is_version_vulnerable(current_version, rng):
                affected = True
                first_patched = v.get("first_patched_version")
                if first_patched:
                    fixed_version = first_patched
                break

    if not affected:
        return None

    # Collect aliases
    aliases = []
    cve_id = advisory.get("cve_id")
    if cve_id:
        aliases.append(cve_id)
    for ident in advisory.get("identifiers", []):
        val = ident.get("value")
        if val and val != ghsa_id and val not in aliases:
            aliases.append(val)

    # Details
    summary = advisory.get("summary") or ""
    description = advisory.get("description") or ""
    details = summary if summary else description

    # Severity
    raw_sev = advisory.get("severity", "UNKNOWN")
    severity = normalize_severity(raw_sev)

    published = advisory.get("published_at", "")

    # References
    references = [ref.get("url") for ref in advisory.get("references", []) if ref.get("url")]

    entry: Dict[str, Any] = {
        "id": ghsa_id,
        "details": details,
        "published": published,
        "severity": severity,
        "source": "github",
    }
    if aliases:
        entry["aliases"] = aliases
    if fixed_version:
        entry["fixed_version"] = fixed_version
    if references:
        entry["references"] = references

    # CVSS score if present
    cvss = advisory.get("cvss", {})
    if cvss and cvss.get("score") is not None:
        try:
            entry["cvss_score"] = float(cvss["score"])
        except (ValueError, TypeError):
            pass

    return entry


# ------------------------------------------------------------- Client / Fetcher

class GitHubAdvisoryFetcher:
    def __init__(self, cache: Dict[str, Any], token: Optional[str] = None, verbose: bool = False):
        self.cache = cache
        self.token = token
        self.verbose = verbose
        # Throttling
        self.interval = 0.5 if token else 1.5
        self._last_req = 0.0

    def _http_get(self, url: str, timeout: int = 30, max_retries: int = 3) -> Tuple[int, bytes]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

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
                    if self.verbose:
                        print(f"GitHub API returned {e.code}; retrying in {delay:.1f}s...", file=sys.stderr)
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

    def fetch_advisories(self, ecosystem: str, package: str) -> Optional[List[Dict[str, Any]]]:
        """Queries GitHub Advisory API for a given ecosystem and package name."""
        cache_key = f"ghsa:{ecosystem}:{package}"
        if cache_key in self.cache:
            return self.cache[cache_key]

        encoded_pkg = urllib.parse.quote(package, safe="")
        encoded_eco = urllib.parse.quote(ecosystem, safe="")
        url = f"{GH_ADVISORIES_URL}?ecosystem={encoded_eco}&affects={encoded_pkg}&per_page=100"

        if self.verbose:
            print(f"Querying GitHub Advisories: {ecosystem}/{package}", file=sys.stderr)

        status, body = self._http_get(url)
        if status != 200:
            if self.verbose:
                print(f"GitHub Advisories request returned HTTP {status} for {ecosystem}/{package}", file=sys.stderr)
            return None

        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            return None

        if isinstance(data, list):
            self.cache[cache_key] = data
            return data
        return None


def generate_github_advisory_dataset(
    releases_data: Dict[str, Any],
    identifiers_data: Dict[str, Any],
    fetcher: GitHubAdvisoryFetcher,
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

        ecosystem = pkg_info.get("ghsa_ecosystem")
        ghsa_pkg = pkg_info.get("ghsa_package")
        if not ecosystem or not ghsa_pkg:
            continue

        ver_info = upstream_versions.get(pkg_name, {})
        version = ver_info.get("version")
        if not version or ver_info.get("status") in ("port_like", "unresolved"):
            continue

        advisories = fetcher.fetch_advisories(ecosystem, ghsa_pkg)
        if save_cache_fn:
            save_cache_fn()

        if advisories is None:
            continue

        matched_entries = []
        for adv in advisories:
            entry = parse_github_advisory(adv, version)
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
    parser = argparse.ArgumentParser(description="Fetch GitHub Advisories for zopen packages")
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
        except Exception as e:
            if args.verbose:
                print(f"Could not load cache: {e}", file=sys.stderr)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or os.environ.get("ZOPEN_GITHUB_OAUTH_TOKEN")
    fetcher = GitHubAdvisoryFetcher(cache, token=token, verbose=args.verbose)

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
        result = generate_github_advisory_dataset(releases, identifiers, fetcher, save_cache, args.verbose)
    except Exception as e:
        print(f"WARNING: Error generating GitHub Advisory dataset: {e}", file=sys.stderr)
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
        print(f"Wrote GitHub Advisory dataset to {args.output_file} with {len(result)} packages, {cve_count} CVEs", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
