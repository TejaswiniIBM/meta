#!/usr/bin/env python3
"""
zopen community Upstream Version Extractor

Works out the upstream (real) version of every package in
zopen_releases_latest.json. The `version` field in the release data is often the
zopen port version (for example 1.0.0.0), which is useless for matching against
vulnerability databases.

Source of truth, in priority order (documented decision for task 3.1):

  1. Asset filename. It is generated from the upstream tarball or tag at build
     time, e.g. spdlog-v1.17.0.<release>.zos.pax.Z -> 1.17.0.
  2. metadata.json `version` (the `version` field of each asset), unless it
     looks like a port placeholder (1.0.0 / 1.0.0.0).
  3. The release title, e.g. "msgpack 1.2.2 (Build 281) - (STABLE)".

Each package gets a status:
  ok          a version was found and no other source disagrees
  conflict    sources disagree (human review needed; the filename value is used)
  port_like   only a placeholder version (1.0.0 / 1.0.0.0) was found
  unresolved  no version could be found

Only the standard library is used.
"""

import argparse
import json
import re
import ssl
import sys
import urllib.request
from typing import Any, Dict, List, Optional

HEADER = "zopen community Upstream Version Extractor"

PORT_LIKE = re.compile(r"^1\.0\.0(\.0)?$")

# A dotted version, optionally prefixed by v and suffixed by a portable-release
# or letter suffix (10.3p1, 3.7a, 2.0rc1). It must not be glued to other
# alphanumerics, and the lookahead also refuses to stop in the middle of a
# longer dotted number, so 1.9.17rc1 is never cut back to 1.9.
DOTTED_RE = re.compile(
    r"(?<![0-9A-Za-z])v?(\d+(?:\.\d+)+(?:p\d+|[a-z]|(?:rc|alpha|beta)\d+)?)(?![0-9A-Za-z]|\.\d)"
)
UNDERSCORE_RE = re.compile(r"(?<![0-9A-Za-z])v?(\d+(?:_\d+){2,})(?![0-9A-Za-z])")
INTEGER_RE = re.compile(r"(?<![0-9A-Za-z])(\d{2,})(?![0-9A-Za-z])")


def load_json_source(source: str) -> Any:
    """Loads JSON from a local path or an https URL."""
    if source.startswith("https://"):
        context = ssl.create_default_context()
        with urllib.request.urlopen(source, timeout=60, context=context) as resp:
            return json.loads(resp.read().decode("utf-8"))
    if source.startswith("http://"):
        raise ValueError("Only HTTPS URLs are supported: %s" % source)
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)


def asset_stem(asset_name: str, release: Optional[str]) -> str:
    """Asset filename without the build timestamp and .zos.pax.Z extension."""
    stem = asset_name
    if release and stem.endswith("." + release + ".zos.pax.Z"):
        return stem[: -len("." + release + ".zos.pax.Z")]
    stem = re.sub(r"\.zos\.pax\.Z$", "", stem)
    return re.sub(r"\.\d{8}_\d{6}$", "", stem)


def version_from_filename(stem: str) -> Optional[str]:
    """First version-like token in a filename stem, or None."""
    m = DOTTED_RE.search(stem)
    if m:
        return m.group(1)
    m = UNDERSCORE_RE.search(stem)
    if m:
        return m.group(1).replace("_", ".")
    m = INTEGER_RE.search(stem)
    if m:
        return m.group(1)
    return None


def version_from_title(title: str, package: str) -> Optional[str]:
    """Version token that directly follows the package name in a release title."""
    if not title:
        return None
    # Titles look like "<name> <version> (Build N) - (STABLE)"; drop the
    # trailing parenthesised parts first.
    head = re.split(r"\s+\(", title, maxsplit=1)[0]
    tokens = head.split()
    for tok in tokens[1:]:
        m = re.fullmatch(r"v?(\d+(?:\.\d+)*[a-z]?)", tok)
        if m:
            return m.group(1)
    return None


def is_port_like(version: Optional[str]) -> bool:
    return bool(version) and bool(PORT_LIKE.match(version))


def normalize(version: str) -> str:
    """
    Comparison form: no leading v, no portable-release suffix (10.3p1 == 10.3),
    numeric parts without leading zeros (6.00 == 6.0, 4.09.01 == 4.9.1) and
    trailing .0 parts removed (2.1.0.0 == 2.1).
    """
    v = re.sub(r"p\d+$", "", version.lstrip("vV"))
    parts = [str(int(x)) if x.isdigit() else x for x in v.split(".")]
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    return ".".join(parts)


def refines(specific: str, general: str) -> bool:
    """True if `specific` is `general` plus extra trailing components (5.3.15 refines 5.3)."""
    s, g = normalize(specific), normalize(general)
    return s != g and s.startswith(g + ".")


def extract_package(package: str, release: Dict[str, Any]) -> Dict[str, Any]:
    """Returns the extraction result for one package's latest release."""
    assets: List[Dict[str, Any]] = release.get("assets") or []
    asset = assets[0] if assets else {}

    file_version = None
    if asset.get("name"):
        file_version = version_from_filename(asset_stem(asset["name"], asset.get("release")))

    meta_version = asset.get("version") or None
    title_version = version_from_title(release.get("name", ""), package)

    candidates = {
        "filename": file_version,
        "metadata": meta_version,
        "title": title_version,
    }

    chosen: Optional[str] = None
    source: Optional[str] = None
    for name in ("filename", "metadata", "title"):
        value = candidates[name]
        if value and not (name != "filename" and is_port_like(value)):
            chosen, source = value, name
            break

    if chosen is None:
        port_like_found = any(is_port_like(v) for v in candidates.values() if v)
        return {
            "version": None,
            "source": None,
            "status": "port_like" if port_like_found else "unresolved",
            "candidates": candidates,
        }

    # A more specific value from another source (patch level) refines the
    # chosen one: bash-5.3 in the filename but 5.3.15 in metadata.json.
    for name in ("metadata", "title"):
        value = candidates[name]
        if value and not is_port_like(value) and refines(value, chosen):
            chosen, source = value, name

    status = "ok"
    for name, value in candidates.items():
        if name == source or not value or is_port_like(value):
            continue
        if normalize(value) != normalize(chosen) and not refines(chosen, value):
            status = "conflict"
            break

    return {"version": chosen, "source": source, "status": status, "candidates": candidates}


def extract_all(releases_latest: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    release_data = releases_latest.get("release_data", releases_latest)
    result: Dict[str, Dict[str, Any]] = {}
    for package in sorted(release_data):
        releases = release_data[package]
        if not releases:
            result[package] = {"version": None, "source": None, "status": "unresolved", "candidates": {}}
            continue
        result[package] = extract_package(package, releases[0])
    return result


def build_report(results: Dict[str, Dict[str, Any]]) -> str:
    counts: Dict[str, int] = {}
    for r in results.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    lines = ["Upstream version extraction report", "=" * 34, "", "Packages: %d" % len(results)]
    for status in ("ok", "conflict", "port_like", "unresolved"):
        lines.append("  %-10s %d" % (status, counts.get(status, 0)))
    by_source: Dict[str, int] = {}
    for r in results.values():
        if r["source"]:
            by_source[r["source"]] = by_source.get(r["source"], 0) + 1
    lines.append("")
    lines.append("Version taken from: " + ", ".join("%s=%d" % kv for kv in sorted(by_source.items())))

    def section(title: str, status: str) -> None:
        rows = [(p, r) for p, r in results.items() if r["status"] == status]
        if not rows:
            return
        lines.extend(["", "%s (%d)" % (title, len(rows)), "-" * (len(title) + 6)])
        for p, r in rows:
            c = r["candidates"]
            lines.append(
                "  %-28s chosen=%-14s filename=%-14s metadata=%-14s title=%s"
                % (p, r["version"], c.get("filename"), c.get("metadata"), c.get("title"))
            )

    section("Conflicts: sources disagree, needs review", "conflict")
    section("Placeholder version only (looks like a port version)", "port_like")
    section("No version found", "unresolved")
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else HEADER)
    parser.add_argument(
        "--releases-json",
        dest="releases_json",
        default="https://github.com/zopencommunity/meta/releases/download/api-cache/zopen_releases_latest.json",
        help="Path or HTTPS URL of zopen_releases_latest.json",
    )
    parser.add_argument("--output-file", dest="output_file", help="Write the per-package result as JSON")
    parser.add_argument("--report-file", dest="report_file", help="Write the text report to this file (default: stdout)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        data = load_json_source(args.releases_json)
    except Exception as e:  # network or parse failure: report and exit non-zero
        print("Error loading %s: %s" % (args.releases_json, e), file=sys.stderr)
        return 1

    results = extract_all(data)

    if args.output_file:
        with open(args.output_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")

    report = build_report(results)
    if args.report_file:
        with open(args.report_file, "w", encoding="utf-8") as f:
            f.write(report)
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
