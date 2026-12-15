#!/usr/bin/env python3
"""
Validates data/pkg_identifiers.json against zopen_releases_latest.json.

Checks (errors fail the run):
  - every package in the release data is either mapped or explicitly skipped
  - a skipped entry has a non-empty reason
  - a mapped (not skipped) entry has at least one usable identifier
  - field formats: cpe_vendor / cpe_product, debian_source / ubuntu_source /
    redhat_source, ghsa_ecosystem, ghsa_package, upstream_repo, booleans
  - cpe_vendor and cpe_product are set together
  - no two packages share the same cpe_vendor:cpe_product
  - with --require-reviewed: every entry has "reviewed": true

Warnings (do not fail the run): entries for packages that are no longer in the
release data.

Exit code: 0 when valid, 1 when there are errors, 2 when a file cannot be read.
"""

import argparse
import json
import re
import sys
import urllib.request
from typing import Any, Dict, List, Tuple

RELEASES_URL = "https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json"

CPE_PART = re.compile(r"^[a-z0-9][a-z0-9_.\-~]*$")
DISTRO_NAME = re.compile(r"^[a-z0-9][a-z0-9+.\-_]*$")
GHSA_ECOSYSTEMS = {"pip", "npm", "go", "maven", "rubygems", "nuget", "rust", "composer", "pub", "erlang", "actions", "swift"}
GHSA_PACKAGE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9_.\-/@]*$")
UPSTREAM_REPO = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")

IDENTIFIER_FIELDS = ("cpe_vendor", "debian_source", "ubuntu_source", "redhat_source", "ghsa_package")
ALLOWED_FIELDS = {
    "cpe_vendor", "cpe_product", "debian_source", "ubuntu_source", "redhat_source",
    "ghsa_ecosystem", "ghsa_package", "upstream_repo", "skip", "reason", "reviewed",
}


def load_json(source: str) -> Any:
    if source.startswith("https://"):
        with urllib.request.urlopen(source, timeout=60) as r:
            return json.loads(r.read().decode("utf-8"))
    if source.startswith("http://"):
        raise ValueError("Only HTTPS URLs are supported")
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)


def _is_str_or_none(v: Any) -> bool:
    return v is None or isinstance(v, str)


def validate_entry(name: str, e: Any) -> List[str]:
    """Returns the list of error messages for a single entry."""
    errs: List[str] = []
    if not isinstance(e, dict):
        return ["%s: entry must be an object" % name]

    unknown = sorted(set(e) - ALLOWED_FIELDS)
    if unknown:
        errs.append("%s: unknown field(s): %s" % (name, ", ".join(unknown)))

    for field in ("skip", "reviewed"):
        if field in e and not isinstance(e[field], bool):
            errs.append("%s: '%s' must be true or false" % (name, field))
    for field in ALLOWED_FIELDS - {"skip", "reviewed"}:
        if field in e and not _is_str_or_none(e[field]):
            errs.append("%s: '%s' must be a string or null" % (name, field))
    if errs:
        return errs

    if e.get("skip") is True:
        if not (e.get("reason") or "").strip():
            errs.append("%s: skipped entries need a non-empty 'reason'" % name)
        return errs

    vendor, product = e.get("cpe_vendor"), e.get("cpe_product")
    if bool(vendor) != bool(product):
        errs.append("%s: cpe_vendor and cpe_product must be set together" % name)
    for field, value in (("cpe_vendor", vendor), ("cpe_product", product)):
        if value and not CPE_PART.match(value):
            errs.append("%s: %s '%s' is not a valid CPE component (lowercase, no ':' or spaces)" % (name, field, value))
    for field in ("debian_source", "ubuntu_source", "redhat_source"):
        value = e.get(field)
        if value and not DISTRO_NAME.match(value):
            errs.append("%s: %s '%s' is not a valid package name" % (name, field, value))
    eco, pkg = e.get("ghsa_ecosystem"), e.get("ghsa_package")
    if bool(eco) != bool(pkg):
        errs.append("%s: ghsa_ecosystem and ghsa_package must be set together" % name)
    if eco and eco not in GHSA_ECOSYSTEMS:
        errs.append("%s: ghsa_ecosystem '%s' must be one of %s" % (name, eco, ", ".join(sorted(GHSA_ECOSYSTEMS))))
    if pkg and not GHSA_PACKAGE.match(pkg):
        errs.append("%s: ghsa_package '%s' is not valid" % (name, pkg))
    repo = e.get("upstream_repo")
    if repo and not UPSTREAM_REPO.match(repo):
        errs.append("%s: upstream_repo '%s' must look like owner/repo" % (name, repo))

    if not any(e.get(f) for f in IDENTIFIER_FIELDS):
        errs.append("%s: not skipped but has no identifier; add one or set skip with a reason" % name)
    return errs


def validate(
    mapping: Dict[str, Any], releases: Dict[str, Any], require_reviewed: bool = False
) -> Tuple[List[str], List[str]]:
    """Returns (errors, warnings)."""
    errors: List[str] = []
    warnings: List[str] = []

    packages = mapping.get("packages") if isinstance(mapping, dict) else None
    if not isinstance(packages, dict):
        return ["top level must be an object with a 'packages' object"], warnings

    release_data = releases.get("release_data", releases)
    expected = set(release_data)

    for name in sorted(expected - set(packages)):
        errors.append("%s: no entry in pkg_identifiers.json (add a mapping or skip with a reason)" % name)
    for name in sorted(set(packages) - expected):
        warnings.append("%s: entry for a package that is not in the release data" % name)

    cpes: Dict[str, List[str]] = {}
    for name in sorted(packages):
        entry = packages[name]
        errors.extend(validate_entry(name, entry))
        if not isinstance(entry, dict):
            continue
        if require_reviewed and entry.get("reviewed") is not True:
            errors.append("%s: not reviewed (set \"reviewed\": true after checking every field)" % name)
        if entry.get("skip") is not True and entry.get("cpe_vendor") and entry.get("cpe_product"):
            cpes.setdefault("%s:%s" % (entry["cpe_vendor"], entry["cpe_product"]), []).append(name)

    for cpe, names in sorted(cpes.items()):
        if len(names) > 1:
            errors.append("duplicate CPE %s used by: %s" % (cpe, ", ".join(sorted(names))))
    return errors, warnings


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Validate data/pkg_identifiers.json")
    ap.add_argument("--identifiers-file", default="data/pkg_identifiers.json")
    ap.add_argument("--releases-json", default=RELEASES_URL, help="Path or HTTPS URL of zopen_releases_latest.json")
    ap.add_argument("--require-reviewed", action="store_true", help='Fail if any entry lacks "reviewed": true')
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    try:
        mapping = load_json(args.identifiers_file)
        releases = load_json(args.releases_json)
    except Exception as e:
        print("Error: cannot read input: %s" % e, file=sys.stderr)
        return 2

    errors, warnings = validate(mapping, releases, args.require_reviewed)
    for w in warnings:
        print("WARNING: " + w, file=sys.stderr)
    for e in errors:
        print("ERROR: " + e, file=sys.stderr)
    packages = mapping.get("packages", {}) if isinstance(mapping, dict) else {}
    print("%d entries checked: %d error(s), %d warning(s)" % (len(packages), len(errors), len(warnings)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
