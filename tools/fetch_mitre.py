#!/usr/bin/env python3
"""
zopen community MITRE CVE Backfill Fetcher (task 4.7)

Fetches official descriptions, titles, and publication dates from the MITRE CVE
Services / CVE.org API (https://cveawg.mitre.org/api/cve/{cve_id}) for CVEs
present in an existing vulnerability dataset or release list.

Used strictly as description and published-date backfill only (does not decide
if a package is affected).

Outputs the standard zopen vulnerability schema or enriched backfill.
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

MITRE_CVE_URL = "https://cveawg.mitre.org/api/cve"
USER_AGENT = "zopen-meta-fetch-mitre/1.0"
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


def parse_mitre_cve_record(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cve_id = data.get("cveMetadata", {}).get("cveId")
    if not cve_id:
        return None

    published = data.get("cveMetadata", {}).get("datePublished", "")

    containers = data.get("containers", {})
    cna = containers.get("cna", {})

    descriptions = cna.get("descriptions", [])
    details = ""
    for d in descriptions:
        if d.get("lang") == "en":
            details = d.get("value", "")
            break
    if not details and descriptions:
        details = descriptions[0].get("value", "")

    return {
        "id": cve_id,
        "details": details,
        "published": published,
        "source": "mitre",
    }


class MitreFetcher:
    def __init__(self, cache: Dict[str, Any], verbose: bool = False):
        self.cache = cache
        self.verbose = verbose
        self.interval = 0.5
        self._last_req = 0.0

    def _http_get(self, url: str, timeout: int = 30, max_retries: int = 3) -> Tuple[int, bytes]:
        headers = {"User-Agent": USER_AGENT}
        delay = 2.0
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

    def fetch_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        cache_key = f"mitre:{cve_id}"
        if cache_key in self.cache:
            return self.cache[cache_key]

        url = f"{MITRE_CVE_URL}/{cve_id}"
        if self.verbose:
            print(f"Querying MITRE CVE: {cve_id}", file=sys.stderr)

        status, body = self._http_get(url)
        if status != 200:
            return None

        try:
            data = json.loads(body.decode("utf-8"))
            parsed = parse_mitre_cve_record(data)
            if parsed:
                self.cache[cache_key] = parsed
                return parsed
            return None
        except ValueError:
            return None


def backfill_dataset_with_mitre(
    dataset: Dict[str, Dict[str, Any]],
    fetcher: MitreFetcher,
    save_cache_fn: Optional[Any] = None,
    verbose: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Enriches CVEs in dataset with descriptions and publication dates from MITRE."""
    for pkg, rels in dataset.items():
        for rel_id, rel_data in rels.items():
            if not isinstance(rel_data, dict):
                continue
            for cve_entry in rel_data.get("CVEs", []):
                cve_id = cve_entry.get("id", "")
                if not cve_id.startswith("CVE-"):
                    continue

                # Backfill if description or published date is missing
                if not cve_entry.get("details") or not cve_entry.get("published"):
                    mitre_info = fetcher.fetch_cve(cve_id)
                    if save_cache_fn:
                        save_cache_fn()
                    if mitre_info:
                        if not cve_entry.get("details") and mitre_info.get("details"):
                            cve_entry["details"] = mitre_info["details"]
                        if not cve_entry.get("published") and mitre_info.get("published"):
                            cve_entry["published"] = mitre_info["published"]

    return dataset


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Backfill CVE details with MITRE CVE API")
    parser.add_argument("--input-file", required=True, help="Input vulnerability dataset JSON")
    parser.add_argument("--output-file", help="Path to write output JSON (default: modifies in-place or writes to input)")
    parser.add_argument("--cache-file", help="Path to persistent lookup cache file")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    out_file = args.output_file or args.input_file

    try:
        data = load_json_source(args.input_file)
    except Exception as e:
        print(f"WARNING: Could not load input JSON: {e}", file=sys.stderr)
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({}, f)
        return 0

    cache: Dict[str, Any] = {}
    if args.cache_file and os.path.exists(args.cache_file):
        try:
            with open(args.cache_file, "r", encoding="utf-8") as f:
                cache = json.load(f)
        except Exception:
            pass

    fetcher = MitreFetcher(cache, verbose=args.verbose)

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
        result = backfill_dataset_with_mitre(data, fetcher, save_cache, args.verbose)
    except Exception as e:
        print(f"WARNING: Error backfilling with MITRE: {e}", file=sys.stderr)
        result = data
    finally:
        save_cache()

    tmp_out = out_file + ".tmp"
    with open(tmp_out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp_out, out_file)

    if args.verbose:
        print(f"Wrote backfilled dataset to {out_file}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
