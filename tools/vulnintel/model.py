"""
Normalized vulnerability model shared by every provider.

Providers convert their native responses into `Vulnerability`. The correlation
engine and the report writers consume only this model.

`to_cache_entry()` / `from_cache_entry()` convert to and from the entry format
already published in zopen_vulnerability.json, so existing clients keep working.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def normalize_severity(raw: Optional[str]) -> str:
    """Maps any provider severity string to LOW/MEDIUM/HIGH/CRITICAL or UNKNOWN."""
    if not raw:
        return "UNKNOWN"
    sev = str(raw).strip().upper()
    if sev in ("MODERATE", "IMPORTANT"):
        sev = "MEDIUM" if sev == "MODERATE" else "HIGH"
    return sev if sev in SEVERITY_ORDER else "UNKNOWN"


def severity_from_cvss(score: Optional[float]) -> str:
    """CVSS v3 qualitative rating (same thresholds as create_cve_json.py)."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def higher_severity(a: Optional[str], b: Optional[str]) -> str:
    """Returns the more severe of two severities."""
    sa, sb = normalize_severity(a), normalize_severity(b)
    return sa if SEVERITY_ORDER[sa] >= SEVERITY_ORDER[sb] else sb


@dataclass
class Vulnerability:
    id: str
    package: str
    source: str
    severity: str = "UNKNOWN"
    aliases: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    description: str = ""
    affected_versions: List[str] = field(default_factory=list)
    fixed_versions: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    published: Optional[str] = None
    modified: Optional[str] = None
    epss_score: Optional[float] = None
    kev: bool = False
    exploit_available: bool = False
    # Filled by the correlation engine: per-source severity values.
    severity_sources: Dict[str, str] = field(default_factory=dict)
    # Original provider metadata kept for diagnostics; never published.
    raw: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        if self.source and not self.sources:
            self.sources = [self.source]
        if self.source and not self.severity_sources:
            self.severity_sources = {self.source: self.severity}

    @property
    def canonical_id(self) -> str:
        """The CVE ID if this entry is or aliases one, otherwise its own ID."""
        if CVE_RE.match(self.id):
            return self.id.upper()
        for alias in self.aliases:
            if CVE_RE.match(alias):
                return alias.upper()
        return self.id

    # ------------------------------------------------------------ cache format

    def to_cache_entry(self) -> Dict[str, Any]:
        """
        Entry in the zopen_vulnerability.json format read by bin/zopen-audit.

        Legacy keys (id, details, published, severity, source, package,
        installed_version, fixed_version, aliases, kev, epss, exploit_available)
        keep their meaning. New keys sit beside them; old readers ignore them.
        """
        entry: Dict[str, Any] = {
            "id": self.canonical_id,
            "details": self.description or "",
            "published": self.published or "",
            "severity": self.severity,
            "source": ",".join(s.lower() for s in self.sources),
        }
        aliases = [a for a in self.aliases if a != entry["id"]]
        if self.id != entry["id"] and self.id not in aliases:
            aliases.append(self.id)
        if aliases:
            entry["aliases"] = aliases
        if self.package:
            entry["package"] = self.package
        if self.fixed_versions:
            entry["fixed_version"] = ", ".join(self.fixed_versions)
        if self.affected_versions:
            entry["affected_versions"] = list(self.affected_versions)
        if self.references:
            entry["references"] = list(self.references)
        if self.cvss_score is not None:
            entry["cvss_score"] = self.cvss_score
        if self.modified:
            entry["modified"] = self.modified
        if len(self.severity_sources) > 1:
            entry["severity_sources"] = dict(self.severity_sources)
            if len(set(self.severity_sources.values())) > 1:
                entry["severity_conflict"] = True
        if self.kev:
            entry["kev"] = True
        if self.epss_score is not None:
            entry["epss"] = self.epss_score
        if self.exploit_available:
            entry["exploit_available"] = True
        for key, value in self.raw.get("publish", {}).items():
            entry[key] = value
        return entry

    @classmethod
    def from_cache_entry(cls, entry: Dict[str, Any], package: str = "") -> "Vulnerability":
        """Reads an entry from zopen_vulnerability.json, including legacy entries."""
        sources = [s.strip().upper() for s in str(entry.get("source") or "").split(",") if s.strip()]
        fixed = [v.strip() for v in str(entry.get("fixed_version") or "").split(",") if v.strip()]
        publish_keys = ("kev_date_added", "kev_ransomware", "epss_percentile", "exploit_db_ids", "installed_version")
        return cls(
            id=entry["id"],
            package=entry.get("package") or package,
            source=sources[0] if sources else "",
            sources=sources,
            severity=entry.get("severity", "UNKNOWN"),
            aliases=list(entry.get("aliases") or []),
            cvss_score=entry.get("cvss_score"),
            description=entry.get("details", entry.get("description", "")),
            affected_versions=list(entry.get("affected_versions") or []),
            fixed_versions=fixed,
            references=list(entry.get("references") or []),
            published=entry.get("published") or None,
            modified=entry.get("modified") or None,
            epss_score=entry.get("epss"),
            kev=bool(entry.get("kev")),
            exploit_available=bool(entry.get("exploit_available")),
            severity_sources=dict(entry.get("severity_sources") or {}),
            raw={"publish": {k: entry[k] for k in publish_keys if k in entry}},
        )

    # -------------------------------------------------------- vuln ID DB format

    def to_vuln_db_entry(self) -> Dict[str, Any]:
        """
        Serializes into the Vulnerability-ID-indexed database schema.
        Keyed at the top level by canonical vulnerability ID.
        """
        canonical_id = self.canonical_id
        entry: Dict[str, Any] = {
            "id": canonical_id,
            "severity": self.severity,
            "description": self.description or "",
            "sources": [s.lower() for s in self.sources] if self.sources else ([self.source.lower()] if self.source else []),
            "source": ",".join(s.lower() for s in self.sources),
        }
        aliases = [a for a in self.aliases if a != canonical_id]
        if self.id != canonical_id and self.id not in aliases:
            aliases.append(self.id)
        if aliases:
            entry["aliases"] = aliases
        if self.cvss_score is not None:
            entry["cvss_score"] = self.cvss_score
        if self.published:
            entry["published"] = self.published
        if self.modified:
            entry["modified"] = self.modified
        if self.references:
            entry["references"] = list(self.references)
        if len(self.severity_sources) > 1:
            entry["severity_sources"] = dict(self.severity_sources)
            if len(set(self.severity_sources.values())) > 1:
                entry["severity_conflict"] = True
        if self.kev:
            entry["kev"] = True
        if self.epss_score is not None:
            entry["epss"] = self.epss_score
        if self.exploit_available:
            entry["exploit_available"] = True
        for key, value in self.raw.get("publish", {}).items():
            entry[key] = value

        affected_pkg: Dict[str, Any] = {}
        if self.package:
            affected_pkg["package"] = self.package
        if self.fixed_versions:
            affected_pkg["fixed_version"] = ", ".join(self.fixed_versions)
        if self.affected_versions:
            affected_pkg["affected_versions"] = list(self.affected_versions)

        entry["affected"] = [affected_pkg] if affected_pkg else []
        return entry

    @classmethod
    def from_vuln_db_entry(cls, entry: Dict[str, Any], package: str = "") -> "Vulnerability":
        """Reads an entry from the Vulnerability-ID-indexed database schema."""
        sources = [s.strip().upper() for s in str(entry.get("source") or "").split(",") if s.strip()]
        if not sources and isinstance(entry.get("sources"), list):
            sources = [str(s).strip().upper() for s in entry["sources"] if s]

        affected = entry.get("affected", [])
        pkg_name = package
        affected_vers: List[str] = list(entry.get("affected_versions") or [])
        fixed_vers: List[str] = []
        if entry.get("fixed_version"):
            fixed_vers.extend([v.strip() for v in str(entry["fixed_version"]).split(",") if v.strip()])

        for aff in affected:
            if isinstance(aff, dict):
                if not pkg_name and aff.get("package"):
                    pkg_name = aff["package"]
                if aff.get("affected_versions"):
                    affected_vers.extend(aff["affected_versions"])
                if aff.get("fixed_version"):
                    fixed_vers.extend([v.strip() for v in str(aff["fixed_version"]).split(",") if v.strip()])

        publish_keys = ("kev_date_added", "kev_ransomware", "epss_percentile", "exploit_db_ids", "installed_version")
        return cls(
            id=entry["id"],
            package=pkg_name,
            source=sources[0] if sources else "",
            sources=sources,
            severity=entry.get("severity", "UNKNOWN"),
            aliases=list(entry.get("aliases") or []),
            cvss_score=entry.get("cvss_score"),
            description=entry.get("description", entry.get("details", "")),
            affected_versions=list(dict.fromkeys(affected_vers)),
            fixed_versions=list(dict.fromkeys(fixed_vers)),
            references=list(entry.get("references") or []),
            published=entry.get("published") or None,
            modified=entry.get("modified") or None,
            epss_score=entry.get("epss"),
            kev=bool(entry.get("kev")),
            exploit_available=bool(entry.get("exploit_available")),
            severity_sources=dict(entry.get("severity_sources") or {}),
            raw={"publish": {k: entry[k] for k in publish_keys if k in entry}},
        )


def convert_legacy_to_vuln_id_db(legacy_data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """
    Converts legacy project -> release -> CVEs dataset into Vulnerability-ID-indexed database.
    Combines affected packages and merges multi-source vulnerability definitions.
    """
    db: Dict[str, Dict[str, Any]] = {}
    for project, releases in legacy_data.items():
        if not isinstance(releases, dict):
            continue
        for rel_ts, rel_info in releases.items():
            for cve in rel_info.get("CVEs", []):
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                canonical_id = cve_id.upper() if CVE_RE.match(cve_id) else cve_id
                for alias in cve.get("aliases") or []:
                    if isinstance(alias, str) and CVE_RE.match(alias):
                        canonical_id = alias.upper()
                        break

                if canonical_id not in db:
                    db[canonical_id] = {
                        "id": canonical_id,
                        "severity": (cve.get("severity") or "UNKNOWN").strip().upper(),
                        "description": (cve.get("details") or cve.get("description") or "").strip(),
                        "sources": [s.strip().lower() for s in str(cve.get("source") or "").split(",") if s.strip()],
                        "source": cve.get("source") or "",
                        "published": cve.get("published") or "",
                        "affected": [],
                    }
                    if cve.get("aliases"):
                        db[canonical_id]["aliases"] = list(cve["aliases"])
                    if cve.get("references"):
                        db[canonical_id]["references"] = list(cve["references"])
                    if cve.get("cvss_score") is not None:
                        db[canonical_id]["cvss_score"] = cve["cvss_score"]
                    if cve.get("kev"):
                        db[canonical_id]["kev"] = True
                    if cve.get("epss") is not None:
                        db[canonical_id]["epss"] = cve["epss"]
                    if cve.get("exploit_available"):
                        db[canonical_id]["exploit_available"] = True
                    for k in ("kev_date_added", "kev_ransomware", "epss_percentile", "exploit_db_ids"):
                        if k in cve:
                            db[canonical_id][k] = cve[k]
                else:
                    existing = db[canonical_id]
                    existing_sev = existing.get("severity", "UNKNOWN")
                    new_sev = (cve.get("severity") or "UNKNOWN").strip().upper()
                    existing["severity"] = higher_severity(existing_sev, new_sev)

                    existing_desc = existing.get("description", "")
                    new_desc = (cve.get("details") or cve.get("description") or "").strip()
                    if len(new_desc) > len(existing_desc):
                        existing["description"] = new_desc

                    for src in str(cve.get("source") or "").split(","):
                        src = src.strip().lower()
                        if src and src not in existing.get("sources", []):
                            existing.setdefault("sources", []).append(src)
                    existing["source"] = ",".join(existing.get("sources", []))

                # Add affected package information
                aff_entry: Dict[str, Any] = {"package": project}
                if cve.get("fixed_version"):
                    aff_entry["fixed_version"] = cve["fixed_version"]
                if cve.get("affected_versions"):
                    aff_entry["affected_versions"] = list(cve["affected_versions"])

                existing_affs = db[canonical_id].setdefault("affected", [])
                matching_aff = next((a for a in existing_affs if a.get("package") == project), None)
                if not matching_aff:
                    existing_affs.append(aff_entry)
                else:
                    if aff_entry.get("fixed_version") and not matching_aff.get("fixed_version"):
                        matching_aff["fixed_version"] = aff_entry["fixed_version"]
                    if aff_entry.get("affected_versions"):
                        comb = set(matching_aff.get("affected_versions", [])) | set(aff_entry["affected_versions"])
                        matching_aff["affected_versions"] = list(comb)

    return db
