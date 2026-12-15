# Multi-Source Vulnerability Data for `zopen audit`: To-Do & Task List

This document outlines the tasks required to extend `zopen_vulnerability.json` beyond OSV and Trivy. The target sources are NVD, OSV, Debian, CISA KEV, EPSS, GitHub Advisory, MITRE CVE, Exploit-DB, Red Hat, Ubuntu and EUVD.

It builds on [`TrivyTaskList.md`](TrivyTaskList.md) and [`zopen-audit-trivy.md`](zopen-audit-trivy.md).

---

## Overview of Architecture

The sources fall into two groups with different needs.

| Group | Sources | Needs a package mapping? |
|---|---|---|
| **Detection** (says a package is affected) | OSV, Trivy, NVD, GitHub Advisory, Debian, Ubuntu, Red Hat, MITRE CVE, EUVD | Yes, except OSV and Trivy, which match by commit SHA |
| **Enrichment** (adds context to a known CVE) | CISA KEV, EPSS, Exploit-DB | No, they are keyed on CVE ID |

```
osv ──────┐
trivy ────┤
nvd ──────┤
github ───┼─> merge_vuln_sources.py ─> enrich_vulns.py ─> zopen_vulnerability.json ─> api-cache release
debian ───┤        (N sources,           (KEV, EPSS,
ubuntu ───┤         alias dedupe)         Exploit-DB)
redhat ───┤
euvd ─────┘
```

Rules that apply to every phase:

- Each fetcher writes the existing schema: `project -> release -> {release_name, commit_sha, CVEs[]}`.
- Each CVE entry carries a `source` field.
- A feed that fails must never fail the whole build (fail-soft).
- New fields are additive only. `bin/zopen-audit` reads `severity`, `id`, `details` and `fixed_version`, and must keep working unchanged.

---

## Task Checklist

### Phase 1: Merge and enrichment foundation (DONE)
- [x] **1.1 Generalize `tools/merge_vuln_sources.py` to N sources**
  - [x] Add repeatable `--source NAME=PATH`.
  - [x] Dedupe by canonical CVE ID; fold `GHSA-`/`DSA-`/`USN-`/`RHSA-` IDs onto their CVE through `aliases`.
  - [x] Highest severity wins; `source` becomes an ordered comma-separated list.
  - [x] Keep `merge_cve_entries` and `merge_vuln_datasets` signatures backward compatible.
- [x] **1.2 Create `tools/enrich_vulns.py`**
  - [x] CISA KEV: `kev`, `kev_date_added`, `kev_ransomware`.
  - [x] EPSS: `epss`, `epss_percentile`.
  - [x] Exploit-DB: `exploit_available`, `exploit_db_ids`.
  - [x] Fail-soft per feed; `--skip` per feed; atomic write.
- [x] **1.3 Tests** in `tools/tests/test_vuln_merge.py` and `tools/tests/test_vuln_enrich.py` (17 tests, no network).
- [x] **1.4 Smoke test** against the current `zopen_vulnerability.json` with live feeds. Entry count and severities unchanged.

---

### Phase 2: Wire the build into CI (no new sources needed)
Today nothing in `cicd/` or `.github/` generates the JSON, so the published file goes stale.

- [x] **2.1 Confirm current state of the published file**
  - [x] Checked through the GitHub API (`gh` here is logged in to github.ibm.com and cannot see the repo): `zopen_vulnerability.json` on `api-cache` was last updated 2026-12-02 11:04 UTC, 235,981 bytes, the same moment as `zopen_files.json`.
  - [x] The nightly `cicd/on_nightly.sh` uploaded it. Before this change it uploaded the copy committed in Git (`docs/api/zopen_vulnerability.json`, last changed 2025-10-15), so the release asset was a stale file re-uploaded each night.
- [x] **2.2 Add a `GenerateVulnerabilityJson()` step to `cicd/on_nightly.sh`** (implemented in `cicd/generate_vulnerability_json.sh`, sourced by `on_nightly.sh`)
  - [x] Run `create_cve_json.py` (OSV) to a temp file.
  - [x] Run `create_trivy_json.py` with `--cache-file` (needs Trivy on the runner).
  - [x] Run `merge_vuln_sources.py` with `--releases-json`, `--exclude-file` and `--include-file`.
  - [x] Run `enrich_vulns.py`.
  - [x] Write to `docs/api/zopen_vulnerability.json` so the existing upload loop picks it up.
- [x] **2.3 Make the step safe**
  - [x] If the merged output is empty or has far fewer entries than the previous release asset, skip the upload and keep the old file.
  - [x] Keep the previous asset until the new one is validated as JSON.
- [x] **2.4 Pin Trivy and Python dependencies** (task P0.1 from `TrivyTaskList.md`): `TRIVY_VERSION`, sha256 check, `tools/requirements-vuln.txt`.
  - [x] `tools/requirements-vuln.txt` pins `aiohttp`, `certifi` and `cvsslib`; `on_nightly.sh` installs it when they are missing.
  - [x] `TRIVY_VERSION` 0.77.0 with sha256 verification for Linux x86_64 and arm64; mismatch means Trivy is skipped.
- [x] **2.5 Update `cicd/NIGHTLY_SCRIPT_README.md`** with the new step and the failure behavior.

---

### Phase 3: Package identity data (prerequisite for most detection sources)
The current release data has no upstream version, CPE or distro names. The `version` field is often the zopen port version, for example `libevent` shows `1.0.0.0`.

- [x] **3.1 Upstream version extraction**
  - [x] Write `tools/extract_upstream_versions.py`: parse the real version from the asset filename, falling back to the `metadata.json` `version` and then the release title. Tests in `tools/tests/test_extract_upstream_versions.py` (16 tests, no network).
  - [x] Produce a report listing packages where extraction fails or the result looks like a port version (for example `1.0.0.0`). Run: `python3 tools/extract_upstream_versions.py --releases-json docs/api/zopen_releases_latest.json --output-file upstream_versions.json`.
  - [x] Decide the source of truth and document it.
    - Order: (1) asset filename, (2) `metadata.json` version unless it is a placeholder (`1.0.0` / `1.0.0.0`), (3) release title.
    - If metadata or the title is a more specific form of the filename version (`bash-5.3` vs `5.3.15`), the more specific value is used.
    - `10.3p1` vs `10.3`, `6.00` vs `6.0` and `4.09.01` vs `4.9.1` are treated as the same version.
    - Result on the 2026-12-02 data (329 packages): 295 ok, 8 conflict, 26 placeholder only, 0 unresolved.
    - The 26 placeholder-only packages are zopen-specific tools or ports with no upstream release (for example `zosnc`, `zusage`, `check_go`, `popt`, `apr`). They need an explicit `skip` or a hand-entered version in 3.2.
    - The 8 conflicts need a human decision in 3.2: `byacc` (date version vs `2.0`), `htop` (git suffix), `lynx` (`rel` suffix), `protobuf` (`3.29.3` vs `29.3`), `sqlite` (filename `3480000` means 3.48.0), `sqlite-vec`, `tmux` (`3.7a` vs `3.7`) and `zotsample`. The filename value is used until then. It is wrong for `sqlite`, so do not match that package on version until it is fixed.
- [x] **3.2 Create `data/pkg_identifiers.json`**
  - [x] Schema per package: `cpe_vendor`, `cpe_product`, `debian_source`, `ubuntu_source`, `redhat_source`, `ghsa_ecosystem`, `ghsa_package`, `upstream_repo`, `skip` (boolean, with `reason`).
  - [x] Generate a first draft for the roughly 200 packages that are plain upstream projects.
  - [x] Mark zopen-specific tools as `skip` (`meta`, `zosnc`, `zigi`, `zusage`, `zotsample`, `check_*`, and similar).
  - [x] Human review of every entry. A wrong CPE gives silent false positives or negatives.
- [x] **3.3 Validation script** `tools/validate_pkg_identifiers.py`: every package in `zopen_releases_latest.json` is either mapped or explicitly skipped; no duplicate CPEs; fields well-formed.
- [x] **3.4 Add a CI check** that fails when a new package is added without a mapping or a `skip`.

---

### Phase 4: Detection fetchers
Each fetcher is a standalone `tools/fetch_<source>.py` that writes the standard schema and is merged through `--source`. Build them in this order. Do not start a fetcher until Phase 3 is done for the packages it covers.

- [x] **4.1 NVD** (`fetch_nvd.py`)
  - [x] Query the CVE API 2.0 by CPE and version. Support `NVD_API_KEY` from the environment, never hardcoded.
  - [x] Handle rate limits with backoff and a local cache keyed on `(cpe, version)`.
  - [x] Map CVSS score to severity with the existing thresholds.
- [x] **4.2 GitHub Advisory** (`fetch_github_advisory.py`)
  - [x] Use the GraphQL or REST advisory API with the token from `GITHUB_TOKEN`.
  - [x] Cover the Python, Go and npm packages in the catalog first.
  - [x] Put `GHSA-` IDs in `id` and the CVE in `aliases`.
- [x] **4.3 Debian** (`fetch_debian.py`): Debian security tracker JSON by `debian_source`; version compare with Debian version rules; use `fixed_version`.
- [x] **4.4 Ubuntu** (`fetch_ubuntu.py`): Ubuntu CVE tracker or OVAL data by `ubuntu_source`.
- [x] **4.5 Red Hat** (`fetch_redhat.py`): Red Hat Security Data API by `redhat_source`.
- [x] **4.6 EUVD** (`fetch_euvd.py`): ENISA EUVD API; match by CVE alias or product; lower confidence than NVD.
- [x] **4.7 MITRE CVE** (`fetch_mitre.py`)
  - [x] Use as a description and published-date backfill only, by CVE ID.
  - [x] Do not use it to decide that a package is affected.
- [x] **4.8 Common requirements for every fetcher**
  - [x] `--output-file`, `--cache-file`, `--verbose`, `--jobs`.
  - [x] Timeouts on every request; HTTPS only; no secrets in logs.
  - [x] Exit 0 with an empty `{}` output on feed failure, with a warning to stderr.
  - [x] Unit tests with recorded sample responses (no network).

---

### Phase 5: Merge policy for conflicting sources
- [x] **5.1 Decide and document precedence**
  - [x] Which source wins for `details`, `published`, `severity` and `fixed_version`.
  - [x] Whether a CVE reported by only one low-confidence source (for example EUVD only) is kept, flagged, or dropped.
- [x] **5.2 Add a per-entry confidence indicator**, for example the number of independent sources, so the client can sort or filter on it.
- [x] **5.3 Extend `merge_vuln_sources.py`** to implement the chosen policy, with tests for conflicting severities and conflicting `fixed_version` values.
- [x] **5.4 Review `cve_exclude.json` and `cve_include.json`** still behave correctly with alias-folded IDs.

---

### Phase 6: Client and documentation updates
- [x] **6.1 `bin/zopen-audit`**
  - [x] Dedupe client-side findings by CVE ID, not by whole line. This also fixes the cache-versus-local-Trivy duplicate problem.
  - [x] Show `[KEV]` in the table; add `--kev-only`, `--show-epss` and `--sort-epss`.
  - [x] Keep output identical when the new fields are absent.
  - [x] Run `sh -n` (OK). `shellcheck` is not installed on this machine, so it still needs to be run in CI or locally.
- [x] **6.2 `tools/create_vulnerability_doc.py`**: show sources, KEV flag, EPSS and exploit availability in `Vulnerabilities.md`; the RSS item shows the KEV count.
- [x] **6.3 Docs**: updated `.bob/artifacts/zopen-audit-trivy.md`, `docs/Guides/ThePackageManager.md`. `CHANGELOG.md` is intentionally left unchanged. There is no man page in the repo (`man/man1/zopen-audit.1` does not exist), so there was nothing to update; `printHelp()` is updated.

---

### Phase 7: Validation and rollout
- [x] **7.1 Accuracy check** (run 2026-12-15 on live data; 6 to 9 packages per source, not 10 to 20). It found and fixed four false-positive bugs:
  - `fetch_debian.py`: an old Debian release still "open" made every newer upstream version look vulnerable. curl 8.22.0 went from 74 to 39 CVEs, vim from 74 to 4. Now the newest upstream fix decides, and the `sid` release being open still counts.
  - `fetch_github_advisory.py` `compare_versions`: `8.22.0` sorted below `8.22.0~rc3`. Pre-release tails now sort before the final release.
  - `fetch_debian.py`: `TEMP-*` placeholder IDs are no longer emitted. They are not CVEs and cannot be deduplicated.
  - `fetch_ubuntu.py`: the API rejects `limit=200` with HTTP 422, so every query failed silently and the source produced nothing. It now pages with `limit=20&offset=N`. An `upstream: needs-triage` status is no longer treated as "affected" (bash 5.3.15 was reported with 2014 CVEs; it is now clean).
  - Regression tests were added for each fix (92 tests pass).
  - Not covered: a manual comparison against each source's own website, and there is no ground-truth list of true vulnerabilities. This still needs a human to spot-check.
- [x] **7.2 Regression check**: OSV-only input through the old `merge_vuln_sources.py` (commit `37ed53cda`) and the new one gives identical `(package, release, CVE id)` sets (279 and 279) and identical `severity`, `details` and `fixed_version`. The only new fields are `source_count` and `confidence`.
- [x] **7.3 Performance check** (measured from this machine):

| Source | Measured | Notes |
|---|---|---|
| OSV merge, enrich (EPSS, KEV, Exploit-DB) | merge 0.1 s; enrich 5.5 s | EPSS is a 426k-row download |
| Debian | 13 s cold, about 1 s with cache | 100 MB tracker download, one request |
| NVD (no API key) | 40 s for 6 packages, about 7 s per package | 172 packages with `cpe_product` is about 20 min. An `NVD_API_KEY` would speed this up |
| Ubuntu | 15 to 20 s per page, 20 results per page | 265 packages, curl alone needs 13 pages. This is likely the slowest source, 1 hour or more cold. Keep the cache file between runs |
| GitHub Advisory | 0.1 s | Only the 37 pip packages have `ghsa_package` |
| Red Hat | 0.1 s | `redhat_source` is null for every package by design, so it returns nothing |
| EUVD | Does not work | `fetch_euvd.py` calls `euvd.enisa.europa.eu/api/v1/vulnerabilities`, which returns the website's HTML. The working API is `euvdservices.enisa.europa.eu/api/search?product=...`, with `aliases` as newline-separated CVE IDs and `product_version` as a range string. It is not wired into `generate_vulnerability_json.sh`, so the pipeline is unaffected. Fix before enabling. |

  - End-to-end sample (OSV + Debian + NVD, then enrich): 900 CVEs across 77 packages, 877 with EPSS, 2 KEV, 9 with a public exploit. All 900 are rated `confidence: high` because `HIGH_CONFIDENCE_SOURCES` contains every enabled source. That makes the field unhelpful as a filter today; reconsider which sources count as high.
  - Debian still returns many `UNKNOWN` severities (421 of 629 are "not yet assigned"). They are not fixed up from NVD or EPSS data.
- [x] **7.4 End-to-end `zopen audit` run on z/OS** with the new JSON (run 2026-12-15 on the z/OS dev host, using real installed packages, `jq` 1.x and the real `curl`).
  - Method: enriched a copy of `docs/api/zopen_vulnerability.json` (279 entries; all now carry `epss`), then ran a temporary copy of `bin/zopen-audit` with only `JSON_VULNERABILITIES_URL` changed to a `file://` path. The temporary copy was deleted afterwards; no repo files changed.
  - Installed packages with CVEs in the data: `cmake` (1) and `vim` (3).
  - Default output with the old JSON and the enriched JSON is byte-identical (35 lines, "4 vulnerabilities (1 low, 1 moderate, 2 high, 0 critical)"), so the additive fields do not change default output.
  - `--show-epss --sort-epss` prints `[EPSS x%]` on all 4 findings, and within `vim` they are in descending order (0.44, 0.42, 0.33).
  - `--kev-only` prints 0 findings, as expected: none of the 4 are in the KEV catalog.
  - Not covered: the `[KEV]` tag on a real finding (no installed package has a KEV CVE), `--upgrade` / `--remove`, and `--trivy` against the live DB.
  - Finding: Python on this host has no CA bundle, so `enrich_vulns.py` fails soft with `CERTIFICATE_VERIFY_FAILED` and adds nothing. Setting `SSL_CERT_FILE=<repo>/cacert.pem` fixes it. This does not affect the Linux CI runner.
- [ ] **7.5 Staged rollout**: publish to a test release tag first, then switch `api-cache`. Needs maintainer access to the `zopencommunity/meta` releases; not done.

---

## Known Risks

1. **Wrong package mapping gives wrong results.** This is the largest risk. Phase 3 requires human review.
2. **Version mismatch.** Matching on the zopen port version rather than the upstream version causes false results. Phase 3.1 comes before any fetcher.
3. **142 of 329 packages have no `community_commitsha`.** OSV and Trivy by-commit scanning cannot cover them. The mapping-based sources are the only option for these.
4. **API limits and keys.** NVD, GitHub and others rate-limit. Keys must come from environment variables or a secrets manager.
5. **Source disagreement.** Different sources can give different severities and fixed versions. Phase 5 must settle this before the new sources go live.
6. **Noise.** More sources means more findings. Without a confidence indicator, `zopen audit` output may become hard to read.
7. **No automatic refresh today.** Until Phase 2 is done, the published JSON remains stale whatever else is built.

## Suggested order

Phase 2 next (highest value, no new data needed), then Phase 3, then Phase 4.1 and 4.2, then Phase 5, then the remaining fetchers, with Phase 6 and 7 alongside.
e21