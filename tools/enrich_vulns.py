#!/usr/bin/env python3
"""
zopen community Vulnerability Enricher

Adds exploit-risk context to a merged zopen_vulnerability.json using public,
CVE-keyed feeds:

  - CISA KEV   -> "kev": true, "kev_date_added", "kev_ransomware"
  - EPSS       -> "epss" (probability 0-1), "epss_percentile"
  - Exploit-DB -> "exploit_available": true, "exploit_db_ids"

Enrichment never adds or removes vulnerabilities and never changes "severity";
it only adds fields. A feed that cannot be fetched is skipped (fail-soft).
"""

import argparse
import csv
import gzip
import io
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.request
from typing import Any, Dict, Iterable, List, Optional

HEADER = """
zopen community Vulnerability Enricher
Adds CISA KEV, EPSS and Exploit-DB data to zopen_vulnerability.json.
"""

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
FETCH_TIMEOUT = 120


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=HEADER)
    parser.add_argument("--input-file", dest="input_file", required=True,
                        help="Merged zopen_vulnerability.json to enrich")
    parser.add_argument("--output-file", dest="output_file", default=None,
                        help="Destination (default: overwrite --input-file)")
    parser.add_argument("--kev", dest="kev_src", default=KEV_URL,
                        help="Path or URL of the CISA KEV JSON catalog")
    parser.add_argument("--epss", dest="epss_src", default=EPSS_URL,
                        help="Path or URL of the EPSS scores CSV (.csv or .csv.gz)")
    parser.add_argument("--exploitdb", dest="exploitdb_src", default=EXPLOITDB_URL,
                        help="Path or URL of Exploit-DB files_exploits.csv")
    parser.add_argument("--skip", dest="skip", action="append", default=[],
                        choices=["kev", "epss", "exploitdb"],
                        help="Skip a feed (may be repeated)")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose output")
    return parser.parse_args()


def fetch_bytes(source: str, verbose: bool = False) -> Optional[bytes]:
    """Reads bytes from a local path or HTTP(S) URL; returns None on any failure."""
    try:
        if source.startswith(("http://", "https://")):
            if verbose:
                print(f"Fetching {source}")
            req = urllib.request.Request(source, headers={"User-Agent": "zopen-vuln-enricher"})
            context = ssl.create_default_context()
            with urllib.request.urlopen(req, context=context, timeout=FETCH_TIMEOUT) as resp:
                return resp.read()
        with open(source, "rb") as f:
            return f.read()
    except Exception as e:
        print(f"Warning: could not load {source}: {e}", file=sys.stderr)
        return None


def _maybe_gunzip(raw: bytes) -> bytes:
    return gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw


def parse_kev(raw: bytes) -> Dict[str, Dict[str, Any]]:
    """CISA KEV JSON -> {CVE: {kev_date_added, kev_ransomware}}."""
    data = json.loads(raw.decode("utf-8"))
    result: Dict[str, Dict[str, Any]] = {}
    for item in data.get("vulnerabilities", []):
        cve_id = (item.get("cveID") or "").upper()
        if not cve_id:
            continue
        result[cve_id] = {
            "kev_date_added": item.get("dateAdded", ""),
            "kev_ransomware": item.get("knownRansomwareCampaignUse", "Unknown"),
        }
    return result


def parse_epss(raw: bytes) -> Dict[str, Dict[str, float]]:
    """EPSS CSV (optionally gzipped, with a leading '#model' comment) -> {CVE: {epss, epss_percentile}}."""
    text = _maybe_gunzip(raw).decode("utf-8")
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    result: Dict[str, Dict[str, float]] = {}
    for row in csv.DictReader(lines):
        cve_id = (row.get("cve") or "").upper()
        if not cve_id:
            continue
        try:
            result[cve_id] = {
                "epss": float(row["epss"]),
                "epss_percentile": float(row["percentile"]),
            }
        except (KeyError, TypeError, ValueError):
            continue
    return result


def parse_exploitdb(raw: bytes) -> Dict[str, List[str]]:
    """Exploit-DB files_exploits.csv -> {CVE: [exploit ids]} using the 'codes' column."""
    text = raw.decode("utf-8", errors="replace")
    result: Dict[str, List[str]] = {}
    for row in csv.DictReader(io.StringIO(text)):
        edb_id = (row.get("id") or "").strip()
        if not edb_id:
            continue
        for cve_id in CVE_RE.findall(row.get("codes") or ""):
            ids = result.setdefault(cve_id.upper(), [])
            if edb_id not in ids:
                ids.append(edb_id)
    return result


def _cve_keys(entry: Dict[str, Any]) -> Iterable[str]:
    """CVE IDs to look up for an entry: its own id plus any CVE aliases."""
    candidates = [entry.get("id") or ""] + list(entry.get("aliases") or [])
    for cand in candidates:
        if isinstance(cand, str) and CVE_RE.fullmatch(cand):
            yield cand.upper()


def enrich_single_entry(
    entry: Dict[str, Any],
    counts: Dict[str, int],
    kev: Optional[Dict[str, Dict[str, Any]]] = None,
    epss: Optional[Dict[str, Dict[str, float]]] = None,
    exploitdb: Optional[Dict[str, List[str]]] = None,
) -> None:
    counts["entries"] += 1
    keys = list(_cve_keys(entry))

    if kev:
        hit = next((kev[k] for k in keys if k in kev), None)
        if hit:
            entry["kev"] = True
            entry.update(hit)
            counts["kev"] += 1

    if epss:
        hits = [epss[k] for k in keys if k in epss]
        if hits:
            best = max(hits, key=lambda h: h["epss"])
            entry["epss"] = best["epss"]
            entry["epss_percentile"] = best["epss_percentile"]
            counts["epss"] += 1

    if exploitdb:
        ids: List[str] = []
        for k in keys:
            for edb_id in exploitdb.get(k, []):
                if edb_id not in ids:
                    ids.append(edb_id)
        if ids:
            entry["exploit_available"] = True
            entry["exploit_db_ids"] = ids
            counts["exploitdb"] += 1


def enrich_vuln_data(
    vuln_data: Dict[str, Any],
    kev: Optional[Dict[str, Dict[str, Any]]] = None,
    epss: Optional[Dict[str, Dict[str, float]]] = None,
    exploitdb: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, int]:
    """
    Enriches vuln_data in place.
    Supports both Vulnerability-ID-indexed schema and legacy release-indexed schema.
    Returns counts of entries touched per feed.
    """
    counts = {"entries": 0, "kev": 0, "epss": 0, "exploitdb": 0}
    if not vuln_data:
        return counts

    first_key = next(iter(vuln_data.keys()))
    # Check if dataset is indexed by Vulnerability ID (top-level keys are CVE/GHSA IDs)
    if CVE_RE.match(first_key) or first_key.startswith(("CVE-", "GHSA-", "DSA-", "USN-", "RHSA-")):
        for entry in vuln_data.values():
            if isinstance(entry, dict):
                enrich_single_entry(entry, counts, kev, epss, exploitdb)
    else:
        # Legacy release-indexed schema
        for releases in vuln_data.values():
            if not isinstance(releases, dict):
                continue
            for rel_info in releases.values():
                for entry in rel_info.get("CVEs", []):
                    enrich_single_entry(entry, counts, kev, epss, exploitdb)
    return counts


def atomic_write_json(file_path: str, data: Any) -> None:
    """Atomically writes JSON to the destination path."""
    dest_dir = os.path.dirname(os.path.abspath(file_path))
    os.makedirs(dest_dir, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=dest_dir, delete=False, encoding="utf-8") as tf:
        json.dump(data, tf, indent=4)
        temp_name = tf.name
    os.replace(temp_name, file_path)


def _load_feed(name: str, source: str, parser, skip: List[str], verbose: bool):
    if name in skip:
        return None
    raw = fetch_bytes(source, verbose)
    if raw is None:
        return None
    try:
        parsed = parser(raw)
    except Exception as e:
        print(f"Warning: could not parse {name} feed: {e}", file=sys.stderr)
        return None
    if verbose:
        print(f"Loaded {len(parsed)} {name} records")
    return parsed


def main() -> int:
    args = parse_args()

    try:
        with open(args.input_file, "r", encoding="utf-8") as f:
            vuln_data = json.load(f)
    except Exception as e:
        print(f"Error reading {args.input_file}: {e}", file=sys.stderr)
        return 1

    kev = _load_feed("kev", args.kev_src, parse_kev, args.skip, args.verbose)
    epss = _load_feed("epss", args.epss_src, parse_epss, args.skip, args.verbose)
    exploitdb = _load_feed("exploitdb", args.exploitdb_src, parse_exploitdb, args.skip, args.verbose)

    counts = enrich_vuln_data(vuln_data, kev, epss, exploitdb)
    atomic_write_json(args.output_file or args.input_file, vuln_data)

    if args.verbose:
        print(f"Enriched {counts['entries']} entries: {counts['kev']} KEV, "
              f"{counts['epss']} EPSS, {counts['exploitdb']} Exploit-DB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
