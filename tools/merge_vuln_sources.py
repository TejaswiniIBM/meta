#!/usr/bin/env python3
"""
zopen community Vulnerability Source Merger (Phase 5)

Merges vulnerability findings from multiple sources (OSV, Trivy and any number
of additional --source NAME=PATH datasets) into a unified, deduplicated
zopen_vulnerability.json file, applying repository inclusion and exclusion
lists and multi-source conflict resolution.
"""

import argparse
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.request
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

HEADER = """
zopen community Vulnerability Source Merger
Merges OSV, Trivy and additional vulnerability datasets into a consolidated zopen_vulnerability.json.
"""

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

OPTIONAL_FIELDS = ("package", "installed_version", "cvss_score")

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0
}

HIGH_CONFIDENCE_SOURCES = {"osv", "trivy", "nvd", "debian", "ubuntu", "redhat", "github", "manual_include"}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=HEADER)
    parser.add_argument(
        "--osv",
        dest="osv_file",
        required=True,
        help="Path or URL to OSV vulnerability JSON file"
    )
    parser.add_argument(
        "--trivy",
        dest="trivy_file",
        default=None,
        help="Path or URL to Trivy vulnerability JSON file (optional)"
    )
    parser.add_argument(
        "--releases-json",
        dest="releases_json",
        default=None,
        help="Path or URL to zopen_releases.json (used for version mapping in exclude/include)"
    )
    parser.add_argument(
        "--exclude-file",
        dest="exclude_file",
        default="meta/data/cve_exclude.json",
        help="Path to cve_exclude.json"
    )
    parser.add_argument(
        "--include-file",
        dest="include_file",
        default="meta/data/cve_include.json",
        help="Path to cve_include.json"
    )
    parser.add_argument(
        "--source",
        dest="extra_sources",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="Additional vulnerability dataset (path or URL) tagged with NAME, e.g. "
             "--source nvd=nvd.json. May be repeated; merged after OSV and Trivy."
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=["id-indexed", "legacy"],
        default="id-indexed",
        help="Output database format: 'id-indexed' (vulnerability-ID indexed unified DB) or 'legacy' (project/release indexed)"
    )
    parser.add_argument(
        "--output-file",
        dest="output_file",
        required=True,
        help="Destination path for merged vulnerability JSON"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose output"
    )
    return parser.parse_args()


def load_json_data(source: Optional[str], verbose: bool = False) -> Dict[str, Any]:
    """Loads JSON data from local path or URL; returns empty dict if unavailable."""
    if not source:
        return {}

    if source.startswith("http://") or source.startswith("https://"):
        try:
            if verbose:
                print(f"Fetching JSON from URL: {source}")
            req = urllib.request.Request(
                source,
                headers={"User-Agent": "zopen-vuln-merger"}
            )
            context = ssl.create_default_context()
            with urllib.request.urlopen(req, context=context) as response:
                return json.loads(response.read().decode("utf-8"))
        except Exception as e:
            if verbose:
                print(f"Failed to fetch JSON from {source}: {e}")
            return {}
    else:
        if not os.path.exists(source):
            if verbose:
                print(f"File not found: {source}")
            return {}
        try:
            if verbose:
                print(f"Reading JSON from file: {source}")
            with open(source, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            if verbose:
                print(f"Failed to parse JSON file {source}: {e}")
            return {}


def choose_higher_severity(sev1: Optional[str], sev2: Optional[str]) -> str:
    """Returns the higher severity of the two inputs."""
    s1 = (sev1 or "LOW").strip().upper()
    s2 = (sev2 or "LOW").strip().upper()
    score1 = SEVERITY_ORDER.get(s1, 1)
    score2 = SEVERITY_ORDER.get(s2, 1)
    return s1 if score1 >= score2 else s2


def parse_version_tuple(v_str: str) -> Tuple[Any, ...]:
    v_clean = re.sub(r"^[vV]", "", v_str.strip())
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


def compare_versions(v1: str, v2: str) -> int:
    t1 = parse_version_tuple(v1)
    t2 = parse_version_tuple(v2)
    max_len = max(len(t1), len(t2))
    for i in range(max_len):
        part1 = t1[i] if i < len(t1) else 0
        part2 = t2[i] if i < len(t2) else 0
        if isinstance(part1, int) and isinstance(part2, int):
            if part1 != part2:
                return -1 if part1 < part2 else 1
        elif isinstance(part1, str) and isinstance(part2, str):
            if part1 != part2:
                return -1 if part1 < part2 else 1
        else:
            s1 = str(part1)
            s2 = str(part2)
            if s1 != s2:
                return -1 if s1 < s2 else 1
    return 0


def canonical_cve_id(entry: Dict[str, Any]) -> Optional[str]:
    """
    Returns the ID used to deduplicate an entry across sources.

    Non-CVE advisory IDs (GHSA-..., DSA-..., USN-..., RHSA-...) are folded onto
    their CVE when the entry lists one in "aliases"; otherwise the ID is kept.
    """
    cve_id = entry.get("id")
    if not cve_id:
        return None
    if CVE_RE.match(cve_id):
        return cve_id.upper()
    for alias in entry.get("aliases") or []:
        if isinstance(alias, str) and CVE_RE.match(alias):
            return alias.upper()
    return cve_id


def _source_names(entry: Dict[str, Any], default: str) -> List[str]:
    """Splits an entry's comma-separated source field, falling back to the dataset name."""
    raw = entry.get("source") or default
    return [s.strip() for s in str(raw).split(",") if s.strip()]


def calculate_confidence(sources: List[str]) -> str:
    """Calculates confidence: 'high' (>=2 sources or known high-confidence source), 'medium', or 'low'."""
    src_set = {s.lower() for s in sources}
    if len(src_set) >= 2 or bool(src_set & HIGH_CONFIDENCE_SOURCES):
        return "high"
    return "medium"


def merge_cve_list(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Combines same-CVE entries from several sources.

    Policy:
    - severity: highest wins; per-source severity tracked in severity_sources
    - details: longest/most descriptive non-empty string
    - published: earliest non-empty date
    - fixed_version: highest version among reported fixed versions
    - source: ordered, de-duplicated, comma-separated
    - source_count: count of independent reporting sources
    - confidence: high/medium/low indicator
    - aliases: union of all alias IDs, excluding the canonical ID
    """
    canonical_id = canonical_cve_id(entries[0])
    severity = "UNKNOWN"
    details = ""
    published = ""
    fixed_version = ""
    sources: List[str] = []
    aliases: List[str] = []
    severity_sources: Dict[str, str] = {}
    references: List[str] = []

    merged: Dict[str, Any] = {
        "id": canonical_id,
    }

    for entry in entries:
        entry_sev = (entry.get("severity") or "UNKNOWN").strip().upper()
        severity = choose_higher_severity(severity, entry_sev)

        # Track per-source severities
        for src in _source_names(entry, ""):
            if src:
                severity_sources[src] = entry_sev

        # Details: select longest / most informative description
        entry_details = (entry.get("details") or "").strip()
        if len(entry_details) > len(details):
            details = entry_details

        # Published date: earliest non-empty date
        entry_pub = (entry.get("published") or "").strip()
        if entry_pub:
            if not published or entry_pub < published:
                published = entry_pub

        # Fixed version: highest version
        entry_fixed = (entry.get("fixed_version") or "").strip()
        if entry_fixed:
            if not fixed_version:
                fixed_version = entry_fixed
            elif compare_versions(entry_fixed, fixed_version) > 0:
                fixed_version = entry_fixed

        # Optional single-value fields (e.g. package, installed_version, cvss_score)
        for field in OPTIONAL_FIELDS:
            if entry.get(field):
                merged[field] = entry[field]

        # Sources
        for src in _source_names(entry, ""):
            if src not in sources:
                sources.append(src)

        # Aliases
        candidates = list(entry.get("aliases") or [])
        if entry.get("id") and entry["id"].upper() != canonical_id:
            candidates.append(entry["id"])
        for alias in candidates:
            if alias != canonical_id and alias not in aliases:
                aliases.append(alias)

        # References
        for ref in entry.get("references") or []:
            if ref not in references:
                references.append(ref)

    merged["details"] = details
    merged["published"] = published
    merged["severity"] = severity
    merged["source"] = ",".join(sources)
    merged["source_count"] = len(sources)
    merged["confidence"] = calculate_confidence(sources)

    if fixed_version:
        merged["fixed_version"] = fixed_version
    if aliases:
        merged["aliases"] = aliases
    if references:
        merged["references"] = references

    if len(severity_sources) > 1:
        merged["severity_sources"] = severity_sources
        if len(set(severity_sources.values())) > 1:
            merged["severity_conflict"] = True

    return merged


def merge_cve_entries(osv_cve: Dict[str, Any], trivy_cve: Dict[str, Any]) -> Dict[str, Any]:
    """Combines an OSV CVE entry and a Trivy CVE entry for the same ID."""
    osv_entry = dict(osv_cve)
    trivy_entry = dict(trivy_cve)
    osv_entry["source"] = "osv"
    trivy_entry["source"] = "trivy"
    return merge_cve_list([osv_entry, trivy_entry])


def merge_n_datasets(
    datasets: List[Tuple[str, Dict[str, Any]]]
) -> Dict[str, Dict[str, Any]]:
    """
    Merges any number of named datasets keyed by project -> release -> metadata & CVEs.

    `datasets` is an ordered list of (source_name, data).
    """
    merged_data: Dict[str, Dict[str, Any]] = defaultdict(dict)
    all_projects: Set[str] = set()
    for _, data in datasets:
        all_projects |= set(data.keys())

    for project in all_projects:
        rel_keys: Set[str] = set()
        for _, data in datasets:
            rel_keys |= set(data.get(project, {}).keys())

        for rel_key in rel_keys:
            release_name = ""
            commit_sha = ""
            grouped: Dict[str, List[Dict[str, Any]]] = {}
            order: List[str] = []

            for name, data in datasets:
                rel = data.get(project, {}).get(rel_key, {})
                release_name = release_name or rel.get("release_name", "")
                commit_sha = commit_sha or rel.get("commit_sha", "")
                for cve in rel.get("CVEs", []):
                    key = canonical_cve_id(cve)
                    if not key:
                        continue
                    entry = dict(cve)
                    entry["source"] = ",".join(_source_names(entry, name))
                    if key not in grouped:
                        grouped[key] = []
                        order.append(key)
                    grouped[key].append(entry)

            merged_data[project][rel_key] = {
                "release_name": release_name,
                "commit_sha": commit_sha,
                "CVEs": [merge_cve_list(grouped[key]) for key in order]
            }

    return merged_data


def merge_vuln_datasets(
    osv_data: Dict[str, Any],
    trivy_data: Dict[str, Any]
) -> Dict[str, Dict[str, Any]]:
    """Merges OSV and Trivy datasets (two-source wrapper around merge_n_datasets)."""
    return merge_n_datasets([("osv", osv_data), ("trivy", trivy_data)])


def apply_exclusions_and_inclusions(
    vuln_data: Dict[str, Dict[str, Any]],
    exclude_json: Dict[str, Any],
    include_json: Dict[str, Any],
    releases_data: Dict[str, Any],
    verbose: bool = False
) -> Dict[str, Dict[str, Any]]:
    """Applies exclude rules and include rules against the merged vulnerability dataset."""
    filtered_data: Dict[str, Dict[str, Any]] = defaultdict(dict)

    # Build lookup table for package versions per release timestamp and name
    pkg_release_version_map: Dict[str, Dict[str, str]] = defaultdict(dict)
    for pkg, releases in releases_data.items():
        for rel in releases:
            rel_name = rel.get("name", "")
            for asset in rel.get("assets", []):
                rel_ts = asset.get("release", "")
                version = asset.get("version", "")
                if rel_ts:
                    pkg_release_version_map[pkg][rel_ts] = version
                if rel_name:
                    pkg_release_version_map[pkg][rel_name] = version

    # 1. Apply exclusions (supports canonical ID and alias matching)
    for project, releases in vuln_data.items():
        exclude_rules = exclude_json.get(project, [])
        for rel_ts, rel_info in releases.items():
            rel_name = rel_info.get("release_name", "")
            commit_sha = rel_info.get("commit_sha", "")
            cves = rel_info.get("CVEs", [])

            version = pkg_release_version_map.get(project, {}).get(rel_ts) or pkg_release_version_map.get(project, {}).get(rel_name, "")

            filtered_cves = []
            for cve in cves:
                cve_id = cve.get("id", "")
                aliases = set(cve.get("aliases", []))
                all_ids = {cve_id} | aliases

                excluded = False
                for rule in exclude_rules:
                    rule_id = rule.get("id")
                    if rule_id in all_ids:
                        rule_versions = set(rule.get("versions", []))
                        if not rule_versions or version in rule_versions:
                            excluded = True
                            if verbose:
                                print(f"Excluded {cve_id} in {project} release {rel_name} ({version})")
                            break
                if not excluded:
                    filtered_cves.append(cve)

            if filtered_cves or rel_info:
                filtered_data[project][rel_ts] = {
                    "release_name": rel_name,
                    "commit_sha": commit_sha,
                    "CVEs": filtered_cves
                }

    # 2. Apply inclusions
    for project, include_rules in include_json.items():
        for rule in include_rules:
            cve_id = rule.get("id")
            rule_versions = set(rule.get("versions", []))
            details = rule.get("details", "")
            severity = rule.get("severity", "LOW")

            for rel_ts, rel_info in filtered_data.get(project, {}).items():
                rel_name = rel_info.get("release_name", "")
                version = pkg_release_version_map.get(project, {}).get(rel_ts) or pkg_release_version_map.get(project, {}).get(rel_name, "")
                if not rule_versions or version in rule_versions:
                    existing_ids = {c["id"] for c in rel_info["CVEs"]}
                    if cve_id not in existing_ids:
                        if verbose:
                            print(f"Included {cve_id} in {project} release {rel_name} ({version})")
                        rel_info["CVEs"].append({
                            "id": cve_id,
                            "details": details,
                            "severity": severity,
                            "source": "manual_include",
                            "source_count": 1,
                            "confidence": "high",
                        })

    # Clean up empty release entries if CVE list is empty
    result: Dict[str, Dict[str, Any]] = defaultdict(dict)
    for project, releases in filtered_data.items():
        for rel_ts, rel_info in releases.items():
            if rel_info.get("CVEs"):
                result[project][rel_ts] = rel_info

    return result


def atomic_write_json(file_path: str, data: Any) -> None:
    dest_dir = os.path.dirname(os.path.abspath(file_path))
    os.makedirs(dest_dir, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=dest_dir, delete=False, encoding="utf-8") as tf:
        json.dump(data, tf, indent=4)
        temp_name = tf.name
    os.replace(temp_name, file_path)


def main() -> int:
    args = parse_args()

    osv_data = load_json_data(args.osv_file, verbose=args.verbose)
    trivy_data = load_json_data(args.trivy_file, verbose=args.verbose) if args.trivy_file else {}
    exclude_json = load_json_data(args.exclude_file, verbose=args.verbose)
    include_json = load_json_data(args.include_file, verbose=args.verbose)

    releases_json = load_json_data(args.releases_json, verbose=args.verbose) if args.releases_json else {}
    releases_data = releases_json.get("release_data", {}) if isinstance(releases_json, dict) else {}

    datasets: List[Tuple[str, Dict[str, Any]]] = [("osv", osv_data), ("trivy", trivy_data)]
    for spec in args.extra_sources:
        name, sep, path = spec.partition("=")
        if not sep or not name.strip() or not path.strip():
            print(f"Invalid --source '{spec}'; expected NAME=PATH", file=sys.stderr)
            return 2
        datasets.append((name.strip(), load_json_data(path.strip(), verbose=args.verbose)))

    # Merge all sources
    merged_data = merge_n_datasets(datasets)

    # Apply inclusions and exclusions
    final_legacy_data = apply_exclusions_and_inclusions(
        merged_data,
        exclude_json,
        include_json,
        releases_data,
        verbose=args.verbose
    )

    if args.output_format == "id-indexed":
        try:
            from vulnintel.model import convert_legacy_to_vuln_id_db
            final_data = convert_legacy_to_vuln_id_db(final_legacy_data)
        except ImportError:
            parent_dir = os.path.dirname(os.path.abspath(__file__))
            if parent_dir not in sys.path:
                sys.path.insert(0, parent_dir)
            from vulnintel.model import convert_legacy_to_vuln_id_db
            final_data = convert_legacy_to_vuln_id_db(final_legacy_data)
    else:
        final_data = final_legacy_data

    # Write output
    atomic_write_json(args.output_file, final_data)
    if args.verbose:
        print(f"Successfully generated merged vulnerability JSON: {args.output_file}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
