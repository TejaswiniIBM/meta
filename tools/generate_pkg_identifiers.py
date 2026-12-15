#!/usr/bin/env python3
"""
zopen community package identifier draft generator (task 3.2)

Builds a DRAFT of data/pkg_identifiers.json: for every package in
zopen_releases_latest.json, the names that external vulnerability sources use.

Fields are filled only when they can be verified automatically, otherwise they
stay null and the package is listed in the review report. Every entry is written
with "reviewed": false. A human must review each entry and set it to true; a
wrong CPE gives silent false positives or negatives.

How each field is derived:
  upstream_repo     ZOPEN_DEV_URL / ZOPEN_STABLE_URL in the port's buildenv
                    (first github.com owner/repo found).
  debian_source     the package name, only if sources.debian.org has a source
                    package of that name (or a name from SOURCE_NAME_OVERRIDES).
  ubuntu_source     same check against Launchpad.
  redhat_source     not verifiable without a Red Hat account; always null.
  cpe_vendor/product  NVD CPE dictionary lookup by product name. Filled only if
                    one vendor holds at least 70% of the non-deprecated entries.
                    Otherwise the candidates go to the review report.
  ghsa_*            "pip" for ports listed in python_packages.json; otherwise null.
  skip / reason     zopen-specific tools (see SKIP_NAMES, check_* and ports whose
                    upstream is inside the zopencommunity organisation).

NVD allows 5 requests per 30 seconds without a key and 50 with one. Set
NVD_API_KEY in the environment to speed this up. Never put the key in a file.
Lookups are cached in --cache-file, so an interrupted run can be repeated.
"""

import argparse
import collections
import concurrent.futures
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

RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"
PYTHON_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/python_packages.json"
BUILDENV_URL = "https://raw.githubusercontent.com/zopencommunity/{repo}/main/buildenv"
NVD_CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
DEBIAN_URL = "https://sources.debian.org/api/src/{name}/"
UBUNTU_URL = "https://api.launchpad.net/1.0/ubuntu/+source/{name}"

# zopen-specific tools: no upstream project to look up.
SKIP_NAMES = {
    "meta": "zopen package manager and metadata",
    "zosnc": "zopen-specific tool",
    "zigi": "zopen-specific tool",
    "zusage": "zopen-specific tool",
    "zotsample": "zopen sample port",
}
SKIP_PREFIXES = (("check_", "zopen toolchain check port"),)

# Package name differs from the Debian/Ubuntu source package name.
SOURCE_NAME_OVERRIDES = {
    "gnutls": "gnutls28",
    "libsasl2": "cyrus-sasl2",
    "pkgconfig": "pkgconf",
    "sqlite": "sqlite3",
    "libgcrypt": "libgcrypt20",
    "xz": "xz-utils",
    "python": "python3.13",
    "tcl": "tcl8.6",
}

# Hand-verified CPE values (each confirmed against the NVD CPE dictionary, or
# known to be wrong in the automatic lookup). Applied after the lookup, so they
# survive re-runs. A None value clears an automatic match that is known wrong.
CPE_OVERRIDES: Dict[str, Optional[Tuple[str, str]]] = {
    "openssl": ("openssl", "openssl"),
    "zstd": ("facebook", "zstandard"),
    "sudo": ("sudo_project", "sudo"),
    "expat": ("libexpat_project", "libexpat"),
    "tar": ("gnu", "tar"),
    "bzip2": ("bzip", "bzip2"),
    # Python port of mrab-regex; the lookup matched the unrelated Rust crate.
    "regex": None,
    # Python bindings, not the zstd C library; CVE applicability needs a decision.
    "zstandard": None,
}

VENDOR_MAJORITY = 0.70
SSL_CTX = ssl.create_default_context()
USER_AGENT = "zopen-meta-pkg-identifiers/1.0"


def http_get(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 30, retries: int = 3) -> Tuple[int, bytes]:
    """GET over HTTPS. Returns (status, body); status 0 on network failure."""
    if not url.startswith("https://"):
        raise ValueError("Only HTTPS is supported: " + url)
    hdrs = {"User-Agent": USER_AGENT}
    hdrs.update(headers or {})
    delay = 5.0
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            return e.code, b""
        except Exception:
            if attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            return 0, b""
    return 0, b""


def load_json(source: str) -> Any:
    if source.startswith("https://"):
        status, body = http_get(source, timeout=60)
        if status != 200:
            raise RuntimeError("HTTP %s for %s" % (status, source))
        return json.loads(body.decode("utf-8"))
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)


# ----------------------------------------------------------------- pure helpers

def repo_from_asset_url(url: str) -> Optional[str]:
    m = re.search(r"github\.com/zopencommunity/([^/]+)/releases", url or "")
    return m.group(1) if m else None


def parse_upstream_repo(buildenv_text: str) -> Optional[str]:
    """First github.com owner/repo in ZOPEN_DEV_URL, then ZOPEN_STABLE_URL, as 'owner/repo'."""
    for var in ("ZOPEN_DEV_URL", "ZOPEN_STABLE_URL"):
        m = re.search(r'^\s*(?:export\s+)?%s=["\']?([^"\'\n]+)' % var, buildenv_text, re.MULTILINE)
        if not m:
            continue
        g = re.search(r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/|$|\s)", m.group(1))
        if g:
            return "%s/%s" % (g.group(1), g.group(2))
    return None


def skip_reason(package: str, upstream_repo: Optional[str]) -> Optional[str]:
    if package in SKIP_NAMES:
        return SKIP_NAMES[package]
    for prefix, reason in SKIP_PREFIXES:
        if package.startswith(prefix):
            return reason
    if upstream_repo and upstream_repo.lower().startswith("zopencommunity/"):
        return "upstream is inside zopencommunity; no external project"
    return None


def product_candidates(package: str) -> List[str]:
    """CPE product names to try, in order."""
    base = package.lower()
    out = [base]
    for v in (base.replace("-", "_"), re.sub(r"^lib", "", base)):
        if v and v not in out:
            out.append(v)
    return out


def choose_vendor(vendor_counts: Dict[str, int]) -> Tuple[Optional[str], str]:
    """Returns (vendor, confidence). Confidence: 'high' (only one), 'medium' (>=70%), 'none'."""
    total = sum(vendor_counts.values())
    if total == 0:
        return None, "none"
    vendor, count = max(vendor_counts.items(), key=lambda kv: kv[1])
    if len(vendor_counts) == 1:
        return vendor, "high"
    if count / total >= VENDOR_MAJORITY:
        return vendor, "medium"
    return None, "none"


# --------------------------------------------------------------- network lookups

def fetch_upstream_repo(repo: str) -> Optional[str]:
    status, body = http_get(BUILDENV_URL.format(repo=repo))
    if status != 200:
        return None
    return parse_upstream_repo(body.decode("utf-8", "replace"))


def exists_debian(name: str) -> bool:
    status, body = http_get(DEBIAN_URL.format(name=urllib.parse.quote(name)))
    return status == 200 and b'"versions"' in body


def exists_ubuntu(name: str) -> bool:
    status, _ = http_get(UBUNTU_URL.format(name=urllib.parse.quote(name)))
    return status == 200


class NvdClient:
    """NVD CPE dictionary lookups with throttling and an on-disk cache."""

    def __init__(self, cache: Dict[str, Any], api_key: Optional[str]):
        self.cache = cache
        self.api_key = api_key
        # 5 requests / 30 s without a key, 50 / 30 s with one; stay under both.
        self.interval = 0.7 if api_key else 6.5
        self._last = 0.0

    def vendors_for_product(self, product: str) -> Optional[Dict[str, int]]:
        """Vendor -> entry count for non-deprecated CPEs of this product; None on failure."""
        key = "cpe:" + product
        if key in self.cache:
            return self.cache[key]
        wait = self.interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        match = "cpe:2.3:a:*:%s:*:*:*:*:*:*:*:*" % product
        url = "%s?cpeMatchString=%s&resultsPerPage=2000" % (NVD_CPE_URL, urllib.parse.quote(match, safe=":*"))
        headers = {"apiKey": self.api_key} if self.api_key else {}
        status, body = http_get(url, headers=headers, timeout=60, retries=4)
        if status != 200:
            return None
        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            return None
        counts: Dict[str, int] = collections.Counter()
        for item in data.get("products", []):
            cpe = item.get("cpe", {})
            if cpe.get("deprecated"):
                continue
            parts = cpe.get("cpeName", "").split(":")
            if len(parts) > 4 and parts[4] == product:
                counts[parts[3]] += 1
        result = dict(counts)
        self.cache[key] = result
        return result


# ------------------------------------------------------------------- generation

def build_entries(
    releases: Dict[str, Any],
    python_names: Dict[str, str],
    cache: Dict[str, Any],
    nvd: Optional[NvdClient],
    jobs: int,
    verbose: bool,
    checkpoint: Optional[Any] = None,
) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    release_data = releases.get("release_data", releases)
    packages = sorted(release_data)

    def repo_of(p: str) -> Optional[str]:
        rels = release_data[p]
        if not rels or not rels[0].get("assets"):
            return None
        return repo_from_asset_url(rels[0]["assets"][0].get("url", ""))

    # 1. upstream repos (cached)
    todo = [p for p in packages if "repo:" + p not in cache and repo_of(p)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        for p, up in zip(todo, ex.map(lambda q: fetch_upstream_repo(repo_of(q)), todo)):
            cache["repo:" + p] = up

    entries: Dict[str, Dict[str, Any]] = {}
    review: List[str] = []
    live: List[str] = []
    for p in packages:
        up = cache.get("repo:" + p)
        reason = skip_reason(p, up)
        entries[p] = {
            "cpe_vendor": None,
            "cpe_product": None,
            "debian_source": None,
            "ubuntu_source": None,
            "redhat_source": None,
            "ghsa_ecosystem": "pip" if p in python_names else None,
            "ghsa_package": python_names.get(p),
            "upstream_repo": up,
            "skip": bool(reason),
            "reason": reason,
            "reviewed": False,
        }
        if not reason:
            live.append(p)

    # 2. distro names (cached), only for packages that are not skipped
    def distro(p: str) -> Tuple[Optional[str], Optional[str]]:
        name = SOURCE_NAME_OVERRIDES.get(p, p)
        return (name if exists_debian(name) else None, name if exists_ubuntu(name) else None)

    need = [p for p in live if "distro:" + p not in cache]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
        for p, res in zip(need, ex.map(distro, need)):
            cache["distro:" + p] = list(res)
    for p in live:
        deb, ubu = cache["distro:" + p]
        entries[p]["debian_source"] = deb
        entries[p]["ubuntu_source"] = ubu
    if checkpoint:
        checkpoint()

    # 3. CPE (slow when no API key; cached per product)
    if nvd is not None:
        for i, p in enumerate(live, 1):
            vendor, product, conf = None, None, "none"
            ambiguous: List[str] = []
            for cand in product_candidates(p):
                counts = nvd.vendors_for_product(cand)
                if counts is None:
                    conf = "lookup_failed"
                    break
                if not counts:
                    continue
                v, c = choose_vendor(counts)
                if v:
                    vendor, product, conf = v, cand, c
                    break
                ambiguous.append("product '%s': %s" % (cand, counts))
            if vendor:
                entries[p]["cpe_vendor"], entries[p]["cpe_product"] = vendor, product
                if conf == "medium":
                    review.append("%s: CPE vendor '%s' chosen by majority only (confirm)" % (p, vendor))
            elif conf == "lookup_failed":
                review.append("%s: NVD lookup failed (rerun to resume from cache)" % p)
            elif ambiguous:
                review.append("%s: ambiguous CPE vendors, %s" % (p, "; ".join(ambiguous)))
            else:
                review.append("%s: no CPE found in NVD" % p)
            if p in CPE_OVERRIDES:
                ov = CPE_OVERRIDES[p]
                entries[p]["cpe_vendor"], entries[p]["cpe_product"] = ov if ov else (None, None)
                review = [r for r in review if not r.startswith(p + ":")]
                review.append("%s: CPE %s by manual override (confirm)" % (p, "set" if ov else "cleared"))
            if checkpoint and i % 5 == 0:
                checkpoint()
            if verbose:
                print("[%d/%d] %s -> %s:%s (%s)" % (i, len(live), p, vendor, product, conf), file=sys.stderr)
                sys.stderr.flush()
    return entries, review


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Draft data/pkg_identifiers.json (needs human review).")
    ap.add_argument("--releases-json", default=RELEASES_URL, help="Path or HTTPS URL of zopen_releases_latest.json")
    ap.add_argument("--python-json", default=PYTHON_URL, help="Path or HTTPS URL of python_packages.json")
    ap.add_argument("--output-file", default="data/pkg_identifiers.json")
    ap.add_argument("--report-file", default=None, help="Write the review list here (default: stdout)")
    ap.add_argument("--cache-file", default=None, help="Lookup cache; lets an interrupted run resume")
    ap.add_argument("--skip-nvd", action="store_true", help="Do not look up CPEs")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--verbose", action="store_true")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    releases = load_json(args.releases_json)
    try:
        pyd = load_json(args.python_json)
        python_names = {p.get("releaseKey") or p["name"]: p["name"] for p in pyd.get("packages", [])}
    except Exception as e:
        print("Warning: python catalog unavailable (%s); ghsa fields left empty." % e, file=sys.stderr)
        python_names = {}

    cache: Dict[str, Any] = {}
    if args.cache_file and os.path.exists(args.cache_file):
        with open(args.cache_file, "r", encoding="utf-8") as f:
            cache = json.load(f)

    nvd = None if args.skip_nvd else NvdClient(cache, os.environ.get("NVD_API_KEY") or None)

    def save_cache() -> None:
        if args.cache_file:
            tmp = args.cache_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cache, f)
            os.replace(tmp, args.cache_file)

    try:
        entries, review = build_entries(releases, python_names, cache, nvd, args.jobs, args.verbose, save_cache)
    finally:
        save_cache()

    out = {"_comment": "DRAFT. Set reviewed=true only after a human has checked every field.", "packages": entries}
    os.makedirs(os.path.dirname(os.path.abspath(args.output_file)), exist_ok=True)
    tmp = args.output_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, args.output_file)

    live = [e for e in entries.values() if not e["skip"]]
    lines = [
        "Package identifier draft report",
        "Packages: %d (skipped: %d)" % (len(entries), len(entries) - len(live)),
        "  with CPE:           %d" % sum(1 for e in live if e["cpe_vendor"]),
        "  with debian_source: %d" % sum(1 for e in live if e["debian_source"]),
        "  with ubuntu_source: %d" % sum(1 for e in live if e["ubuntu_source"]),
        "  with upstream_repo: %d" % sum(1 for e in live if e["upstream_repo"]),
        "  with ghsa package:  %d" % sum(1 for e in live if e["ghsa_package"]),
        "",
        "Needs review (%d):" % len(review),
    ] + ["  " + r for r in review]
    report = "\n".join(lines) + "\n"
    if args.report_file:
        with open(args.report_file, "w", encoding="utf-8") as f:
            f.write(report)
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
