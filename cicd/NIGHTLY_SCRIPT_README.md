# Nightly Build Script Documentation

## Overview

Nightly work is split between two scripts:

| Script | Runs from | Purpose |
|--------|-----------|---------|
| `cicd/on_nightly.sh` | Nightly job (needs a GitHub token and `gh`) | Enables disabled workflows, regenerates API metadata and uploads it to the `api-cache` GitHub release |
| `cicd/generate_docs.sh` | `.github/workflows/deploy.yml` (nightly at 02:00 UTC, or manually) | Downloads the published API metadata and generates the VitePress documentation pages |

Nothing is committed to Git by either script. The generated API files are published as release assets (tag: `api-cache`).

## `cicd/on_nightly.sh`

The script requires `ZOPEN_GITHUB_OAUTH_TOKEN`, `GITHUB_TOKEN` or `GH_TOKEN`, and normalizes all three. It then runs two entry points in order.

### `UpdateGithub()`
Runs `bulk-utils/enable_disabled_workflow.sh` across the organization with `multi-gitter`.

### `UpdateApiCaches()`
1. Generates `docs/api/zopen_files.json` with `tools/generate_zopen_files_list.py` and a `.sha256` checksum file.
2. Resolves `GITHUB_REPO` (default `zopencommunity/meta`) and `RELEASE_TAG` (default `api-cache`).
3. Calls `GenerateVulnerabilityJson()` (see below).
4. Creates the release if it does not exist, then uploads each file with `gh release upload --clobber`:
   - `docs/api/zopen_files.json` and its `.sha256`
   - `docs/vulnerabilities_rss.xml`, if present
   - `docs/api/zopen_vulnerability.json`, only if step 3 succeeded

### `GenerateVulnerabilityJson()` (`cicd/generate_vulnerability_json.sh`)
Defined in `cicd/generate_vulnerability_json.sh`, which `on_nightly.sh` loads with `source`. The library only defines functions and variables. It expects the repository root as the working directory and `RELEASE_TAG`, `GITHUB_REPO` and an authenticated `gh` from the caller. Builds `docs/api/zopen_vulnerability.json` in a temporary directory (`BuildVulnerabilityJson()` does the work; the wrapper removes the directory):

1. `tools/create_cve_json.py` (OSV). Required; failure stops this step. If `aiohttp`, `certifi` or `cvsslib` are missing, the step first runs `pip install --user -r tools/requirements-vuln.txt` (pinned versions).
2. `tools/create_trivy_json.py` with a temporary cache file and `docs/api/zopen_releases.json` when present. A `trivy` already on `PATH` is used. Otherwise, on Linux x86_64 or arm64, the pinned release (`TRIVY_VERSION`, currently 0.77.0) is downloaded into the temp directory and used only if its sha256 matches `TRIVY_SHA256_LINUX_64BIT` or `TRIVY_SHA256_LINUX_ARM64`. If there is no usable `trivy` or the scan fails, the step continues with a warning and Trivy data is left out.
3. `tools/merge_vuln_sources.py` with `data/cve_exclude.json`, `data/cve_include.json` and the releases file when present.
4. `tools/enrich_vulns.py` (CISA KEV, EPSS, Exploit-DB). Each feed is fail-soft; if the script itself fails, the unenriched data is used.
5. Validation, using `CountVulnEntries()`:
   - the merged file must be valid JSON with at least one CVE entry;
   - if the published `api-cache` asset can be downloaded, the new file must have at least half as many entries.
6. The result is copied to `docs/api/zopen_vulnerability.json` through a `.tmp` file and `mv`.

**Failure behavior.** If any required step or validation fails, the function returns non-zero and `docs/api/zopen_vulnerability.json` is not replaced. `UpdateApiCaches()` prints a warning, skips uploading that file and carries on, so the previously published asset stays in place.

## `cicd/generate_docs.sh`

Run by the Pages workflow before VitePress builds. It:

1. Downloads `python_packages.json`, `rpm_packages.json`, `zopen_files.json`, `zopen_releases.json`, `zopen_releases_latest.json` and `zopen_releases_descriptions.json` from the `api-cache` release. A failed download stops the build. `zopen_vulnerability.json` is downloaded too but is optional.
2. Generates `docs/updatestatus.md`, `docs/upstreamstatus.md` (with charts), `docs/Latest.md`, `docs/Progress.md`, `docs/Vulnerabilities.md`, `docs/vulnerabilities_rss.xml` and `docs/newly_released.md`. These steps warn and continue on failure.
3. Generates man pages with `zopen-help2man` (needs `help2man`), converts each to HTML with `groff` and runs `tools/sanitize_man_html.py` to write `docs/reference/<name>.md`. It also writes the `docs/reference/zopen-reference.md` index.

### Man page sanitizing (`tools/sanitize_man_html.py`)
Groff HTML is normalized for VitePress/Vue: headings are collapsed, orphaned closing tags are dropped, unclosed inline tags are balanced, raw `<https://...>` URLs become anchor links, and the output is wrapped in the VitePress container markup. To change how man pages are cleaned, edit this script, not the shell scripts.

### Updating the pinned Trivy version
Set the new `TRIVY_VERSION` default in `cicd/generate_vulnerability_json.sh` and replace both `TRIVY_SHA256_*` defaults with the `Linux-64bit` and `Linux-ARM64` values from `https://github.com/aquasecurity/trivy/releases/download/v<version>/trivy_<version>_checksums.txt`. A version change without matching checksums makes the download fail the check, so Trivy is skipped rather than run unverified.

## Testing

Validate script syntax:
```bash
bash -n cicd/on_nightly.sh
bash -n cicd/generate_vulnerability_json.sh
bash -n cicd/generate_docs.sh
```

Run the vulnerability merge and enrichment unit tests (no network):
```bash
python3 -m unittest tools.tests.test_vuln_merge tools.tests.test_vuln_enrich
```

## Related Files

- `cicd/generate_vulnerability_json.sh` — vulnerability JSON build, sourced by `on_nightly.sh`
- `tools/create_cve_json.py`, `tools/create_trivy_json.py`, `tools/merge_vuln_sources.py`, `tools/enrich_vulns.py` — vulnerability pipeline
- `data/cve_exclude.json`, `data/cve_include.json` — manual CVE overrides
- `docs/api/*.json` — generated API metadata (published to `api-cache`)
- `docs/reference/*.md` — generated command reference
- `.github/workflows/deploy.yml` — runs `generate_docs.sh` and publishes the site
