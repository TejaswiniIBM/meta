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

- [ ] **2.1 Confirm current state of the published file**
  - [ ] Run `gh release view api-cache --repo zopencommunity/meta --json assets` and record the `updatedAt` of `zopen_vulnerability.json`.
  - [ ] Find out what job, if any, currently uploads it.
- [ ] **2.2 Add a `GenerateVulnerabilityJson()` step to `cicd/on_nightly.sh`**
  - [ ] Run `create_cve_json.py` (OSV) to a temp file.
  - [ ] Run `create_trivy_json.py` with `--cache-file` (needs Trivy on the runner).
  - [ ] Run `merge_vuln_sources.py` with `--releases-json`, `--exclude-file` and `--include-file`.
  - [ ] Run `enrich_vulns.py`.
  - [ ] Write to `docs/api/zopen_vulnerability.json` so the existing upload loop picks it up.
- [ ] **2.3 Make the step safe**
  - [ ] If the merged output is empty or has far fewer entries than the previous release asset, skip the upload and keep the old file.
  - [ ] Keep the previous asset until the new one is validated as JSON.
- [ ] **2.4 Pin Trivy and Python dependencies** (task P0.1 from `TrivyTaskList.md`): `TRIVY_VERSION`, sha256 check, `tools/requirements-vuln.txt`.
- [ ] **2.5 Update `cicd/NIGHTLY_SCRIPT_README.md`** with the new step and the failure behavior.

---

### Phase 3: Package identity data (prerequisite for most detection sources)
The current release data has no upstream version, CPE or distro names. The `version` field is often the zopen port version, for example `libevent` shows `1.0.0.0`.

- [ ] **3.1 Upstream version extraction**
  - [ ] Write `tools/extract_upstream_versions.py`: parse the real version from the asset filename, falling back to `metadata.json`.
  - [ ] Produce a report listing packages where extraction fails or the result looks like a port version (for example `1.0.0.0`).
  - [ ] Decide the source of truth and document it.
- [ ] **3.2 Create `data/pkg_identifiers.json`**
  - [ ] Schema per package: `cpe_vendor`, `cpe_product`, `debian_source`, `ubuntu_source`, `redhat_source`, `ghsa_ecosystem`, `ghsa_package`, `upstream_repo`, `skip` (boolean, with `reason`).
  - [ ] Generate a first draft for the roughly 200 packages that are plain upstream projects.
  - [ ] Mark zopen-specific tools as `skip` (`meta`, `zosnc`, `zigi`, `zusage`, `zotsample`, `check_*`, and similar).
  - [ ] Human review of every entry. A wrong CPE gives silent false positives or negatives.
- [ ] **3.3 Validation script** `tools/validate_pkg_identifiers.py`: every package in `zopen_releases_latest.json` is either mapped or explicitly skipped; no duplicate CPEs; fields well-formed.
- [ ] **3.4 Add a CI check** that fails when a new package is added without a mapping or a `skip`.

---

### Phase 4: Detection fetchers
Each fetcher is a standalone `tools/fetch_<source>.py` that writes the standard schema and is merged through `--source`. Build them in this order. Do not start a fetcher until Phase 3 is done for the packages it covers.

- [ ] **4.1 NVD** (`fetch_nvd.py`)
  - [ ] Query the CVE API 2.0 by CPE and version. Support `NVD_API_KEY` from the environment, never hardcoded.
  - [ ] Handle rate limits with backoff and a local cache keyed on `(cpe, version)`.
  - [ ] Map CVSS score to severity with the existing thresholds.
- [ ] **4.2 GitHub Advisory** (`fetch_github_advisory.py`)
  - [ ] Use the GraphQL or REST advisory API with the token from `GITHUB_TOKEN`.
  - [ ] Cover the Python, Go and npm packages in the catalog first.
  - [ ] Put `GHSA-` IDs in `id` and the CVE in `aliases`.
- [ ] **4.3 Debian** (`fetch_debian.py`): Debian security tracker JSON by `debian_source`; version compare with Debian version rules; use `fixed_version`.
- [ ] **4.4 Ubuntu** (`fetch_ubuntu.py`): Ubuntu CVE tracker or OVAL data by `ubuntu_source`.
- [ ] **4.5 Red Hat** (`fetch_redhat.py`): Red Hat Security Data API by `redhat_source`.
- [ ] **4.6 EUVD** (`fetch_euvd.py`): ENISA EUVD API; match by CVE alias or product; lower confidence than NVD.
- [ ] **4.7 MITRE CVE** (`fetch_mitre.py`)
  - [ ] Use as a description and published-date backfill only, by CVE ID.
  - [ ] Do not use it to decide that a package is affected.
- [ ] **4.8 Common requirements for every fetcher**
  - [ ] `--output-file`, `--cache-file`, `--verbose`, `--jobs`.
  - [ ] Timeouts on every request; HTTPS only; no secrets in logs.
  - [ ] Exit 0 with an empty `{}` output on feed failure, with a warning to stderr.
  - [ ] Unit tests with recorded sample responses (no network).

---

### Phase 5: Merge policy for conflicting sources
- [ ] **5.1 Decide and document precedence**
  - [ ] Which source wins for `details`, `published`, `severity` and `fixed_version`.
  - [ ] Whether a CVE reported by only one low-confidence source (for example EUVD only) is kept, flagged, or dropped.
- [ ] **5.2 Add a per-entry confidence indicator**, for example the number of independent sources, so the client can sort or filter on it.
- [ ] **5.3 Extend `merge_vuln_sources.py`** to implement the chosen policy, with tests for conflicting severities and conflicting `fixed_version` values.
- [ ] **5.4 Review `cve_exclude.json` and `cve_include.json`** still behave correctly with alias-folded IDs.

---

### Phase 6: Client and documentation updates
- [ ] **6.1 `bin/zopen-audit`**
  - [ ] Dedupe client-side findings by CVE ID, not by whole line. This also fixes the cache-versus-local-Trivy duplicate problem.
  - [ ] Optionally show `KEV` and EPSS in the table, and add a flag to sort or filter on them.
  - [ ] Keep output identical when the new fields are absent.
  - [ ] Run `sh -n` and `shellcheck`.
- [ ] **6.2 `tools/create_vulnerability_doc.py`**: show sources, KEV flag, EPSS and exploit availability in `Vulnerabilities.md` and the RSS feed.
- [ ] **6.3 Docs**: update `.bob/artifacts/zopen-audit-trivy.md`, `ThePackageManager.md`, the man page and `CHANGELOG.md`.

---

### Phase 7: Validation and rollout
- [ ] **7.1 Accuracy check**: for 10 to 20 sample packages, compare results with each source's own site and record false positives and false negatives.
- [ ] **7.2 Regression check**: OSV-only input still produces the same output as before.
- [ ] **7.3 Performance check**: total nightly runtime and API quota use for each source.
- [ ] **7.4 End-to-end `zopen audit` run on z/OS** with the new JSON.
- [ ] **7.5 Staged rollout**: publish to a test release tag first, then switch `api-cache`.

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
