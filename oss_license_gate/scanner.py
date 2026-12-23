"""Zero-dependency license classifier and policy gate for files, manifests, and SBOMs."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}
SEVERITY_PENALTY = {"high": 35, "medium": 15, "low": 5}

PERMISSIVE_SPDX = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "CC0-1.0", "Zlib"}
WEAK_COPYLEFT_SPDX = {"MPL-2.0", "LGPL-2.1", "LGPL-3.0", "EPL-2.0"}
STRONG_COPYLEFT_SPDX = {"GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0"}
SOURCE_AVAILABLE_SPDX = {"BSL-1.1", "BUSL-1.1", "Elastic-2.0"}

VENDOR_EXCLUSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("mitnc-clause", re.compile(r"\b(MITNC(?:-\d+\.\d+)?|MIT\s*\+\s*NO\s+CLAUDE)\b", re.I)),
    ("named-ai-vendor-ban", re.compile(r"\b(?:except|excluding|prohibited\s+for|not\s+licensed\s+to)\s+(?:anthropic|openai|google|meta|microsoft|claude)\b", re.I)),
    ("anthropic-pbc-exclusion", re.compile(r"\bAnthropic,?\s*PBC\b", re.I)),
    ("ai-training-ban", re.compile(r"\b(?:prohibited|forbidden|not\s+permitted)\s+(?:for|from)\s+(?:ai|ml|machine\s+learning)\s+training\b", re.I)),
    ("non-commercial-clause", re.compile(r"\b(?:non-?commercial\s+(?:use|purposes?)\s+only|no\s+commercial\s+use|commercial\s+license\s+required)\b", re.I)),
]

TEXT_SIGNATURES: list[tuple[str, list[re.Pattern[str]]]] = [
    ("AGPL-3.0", [re.compile(r"GNU AFFERO GENERAL PUBLIC LICENSE", re.I), re.compile(r"Version 3", re.I)]),
    ("SSPL-1.0", [re.compile(r"Server Side Public License", re.I)]),
    ("GPL-3.0", [re.compile(r"GNU GENERAL PUBLIC LICENSE", re.I), re.compile(r"Version 3", re.I)]),
    ("GPL-2.0", [re.compile(r"GNU GENERAL PUBLIC LICENSE", re.I), re.compile(r"Version 2", re.I)]),
    ("LGPL-3.0", [re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE", re.I), re.compile(r"Version 3", re.I)]),
    ("MPL-2.0", [re.compile(r"Mozilla Public License", re.I), re.compile(r"Version 2\.0", re.I)]),
    ("BSL-1.1", [re.compile(r"Business Source License", re.I)]),
    ("Elastic-2.0", [re.compile(r"Elastic License 2\.0", re.I)]),
    ("Apache-2.0", [re.compile(r"Apache License", re.I), re.compile(r"Version 2\.0", re.I)]),
    ("MIT", [re.compile(r"Permission is hereby granted, free of charge", re.I), re.compile(r"THE SOFTWARE IS PROVIDED \"AS IS\"", re.I)]),
    ("ISC", [re.compile(r"Permission to use, copy, modify, and/or distribute this software for any purpose", re.I)]),
    ("BSD-3-Clause", [re.compile(r"Neither the name of", re.I), re.compile(r"Redistribution and use in source and binary forms", re.I)]),
    ("BSD-2-Clause", [re.compile(r"Redistribution and use in source and binary forms", re.I)]),
    ("Unlicense", [re.compile(r"free and unencumbered software released into the public domain", re.I)]),
    ("CC0-1.0", [re.compile(r"CC0 1\.0 Universal", re.I)]),
]

POLICY_PROFILES: dict[str, dict[str, str]] = {
    "commercial": {
        "description": "Strict commercial adoption gate: blocks strong copyleft, source-available, and AI-vendor/non-commercial exclusions.",
        "strong_copyleft": "high",
        "weak_copyleft": "medium",
        "source_available": "high",
        "vendor_exclusion": "high",
        "missing": "medium",
        "unknown": "medium",
    },
    "permissive": {
        "description": "Open-source engineering gate: blocks vendor/commercial exclusions and flags copyleft as medium warnings.",
        "strong_copyleft": "medium",
        "weak_copyleft": "low",
        "source_available": "high",
        "vendor_exclusion": "high",
        "missing": "medium",
        "unknown": "low",
    },
    "audit": {
        "description": "Informational inventory mode: surfaces all clauses cleanly as low/medium notes without strict blocking.",
        "strong_copyleft": "low",
        "weak_copyleft": "low",
        "source_available": "low",
        "vendor_exclusion": "medium",
        "missing": "low",
        "unknown": "low",
    },
}

LICENSE_FILE_NAMES = {"license", "license.md", "license.txt", "copying", "copying.md", "copying.txt"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    source: str
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LicenseAudit:
    target: str
    spdx_id: str
    classification: str
    score: int
    verdict: str
    policy: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        top = 0
        lbl = "none"
        for f in self.findings:
            r = SEVERITY_RANK.get(f.severity, 0)
            if r > top:
                top = r
                lbl = f.severity
        return lbl

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["max_severity"] = self.max_severity
        return d


def _normalize_spdx(raw: str) -> str:
    s = raw.strip().strip("\"'")
    if not s:
        return "NONE"
    low = s.lower()
    mapping = {
        "mit": "MIT",
        "apache-2.0": "Apache-2.0",
        "apache 2.0": "Apache-2.0",
        "apache2": "Apache-2.0",
        "bsd-3-clause": "BSD-3-Clause",
        "bsd-2-clause": "BSD-2-Clause",
        "isc": "ISC",
        "unlicense": "Unlicense",
        "cc0-1.0": "CC0-1.0",
        "mpl-2.0": "MPL-2.0",
        "lgpl-2.1": "LGPL-2.1",
        "lgpl-2.1-only": "LGPL-2.1",
        "lgpl-3.0": "LGPL-3.0",
        "lgpl-3.0-only": "LGPL-3.0",
        "gpl-2.0": "GPL-2.0",
        "gpl-2.0-only": "GPL-2.0",
        "gpl-2.0-or-later": "GPL-2.0",
        "gpl-3.0": "GPL-3.0",
        "gpl-3.0-only": "GPL-3.0",
        "gpl-3.0-or-later": "GPL-3.0",
        "agpl-3.0": "AGPL-3.0",
        "agpl-3.0-only": "AGPL-3.0",
        "agpl-3.0-or-later": "AGPL-3.0",
        "sspl-1.0": "SSPL-1.0",
        "bsl-1.1": "BSL-1.1",
        "busl-1.1": "BUSL-1.1",
        "elastic-2.0": "Elastic-2.0",
        "mitnc-1.0": "MITNC-1.0",
        "mitnc": "MITNC-1.0",
    }
    return mapping.get(low, s)


def _finalize(target: str, spdx_id: str, classification: str, policy: str, findings: list[Finding]) -> LicenseAudit:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, min(100, 100 - penalty))
    has_high = any(f.severity == "high" for f in findings)
    verdict = "FAIL" if has_high or score < 55 else ("WARN" if findings else "PASS")
    return LicenseAudit(target=target, spdx_id=spdx_id, classification=classification, score=score, verdict=verdict, policy=policy, findings=findings)


def _evaluate_spdx(spdx_id: str, source: str, policy: str, findings: list[Finding]) -> str:
    prof = POLICY_PROFILES.get(policy, POLICY_PROFILES["commercial"])
    norm = _normalize_spdx(spdx_id)
    if norm in {"NONE", "None", "null", "NOASSERTION"}:
        findings.append(Finding("OLG104", prof["missing"], "missing-license", "No license declared — all rights default to reserved until clarified.", source))
        return "missing"
    if norm.upper().startswith("MITNC"):
        findings.append(Finding("OLG103", prof["vendor_exclusion"], "vendor-exclusion", f"Non-OSI vendor-exclusion license `{norm}` detected (excluded entities cannot use under MIT terms).", source))
        return "vendor-exclusion"
    if norm in STRONG_COPYLEFT_SPDX:
        findings.append(Finding("OLG101", prof["strong_copyleft"], "copyleft", f"Strong copyleft license `{norm}` may require disclosing derivative source code.", source))
        return "strong-copyleft"
    if norm in SOURCE_AVAILABLE_SPDX:
        findings.append(Finding("OLG102", prof["source_available"], "source-available", f"Source-available / non-OSI license `{norm}` restricts competing or commercial hosting.", source))
        return "source-available"
    if norm in WEAK_COPYLEFT_SPDX:
        findings.append(Finding("OLG106", prof["weak_copyleft"], "weak-copyleft", f"Weak copyleft license `{norm}` requires keeping modified library files under the same terms.", source))
        return "weak-copyleft"
    if norm in PERMISSIVE_SPDX:
        return "permissive"
    findings.append(Finding("OLG105", prof["unknown"], "custom-license", f"Unrecognized or custom license identifier `{norm}` — requires manual legal review.", source))
    return "unknown"


def classify_license_text(text: str, *, source: str = "LICENSE", policy: str = "commercial") -> LicenseAudit:
    """Classify raw LICENSE text and detect copyleft or custom vendor-exclusion clauses."""
    prof = POLICY_PROFILES.get(policy, POLICY_PROFILES["commercial"])
    findings: list[Finding] = []
    if not text.strip():
        findings.append(Finding("OLG104", prof["missing"], "missing-license", "Empty LICENSE text — cannot verify usage rights.", source))
        return _finalize(source, "NONE", "missing", policy, findings)

    # Check vendor / AI exclusion and non-commercial clauses BEFORE matching MIT body.
    exclusion_hits: list[str] = []
    for label, pat in VENDOR_EXCLUSION_PATTERNS:
        m = pat.search(text)
        if m:
            exclusion_hits.append(label)
            findings.append(Finding(
                "OLG103",
                prof["vendor_exclusion"],
                "vendor-exclusion",
                f"Restricted/non-OSI clause detected ({label}): `{m.group(0)[:60]}`.",
                source,
                m.group(0)[:90],
            ))

    matched_spdx = "CUSTOM"
    for spdx, pats in TEXT_SIGNATURES:
        if all(p.search(text) for p in pats):
            matched_spdx = spdx
            break

    if exclusion_hits:
        if matched_spdx == "MIT" and any("mitnc" in h or "anthropic" in h or "named-ai-vendor" in h for h in exclusion_hits):
            matched_spdx = "MITNC-1.0"
        return _finalize(source, matched_spdx, "vendor-exclusion", policy, findings)

    classification = _evaluate_spdx(matched_spdx if matched_spdx != "CUSTOM" else "Custom", source, policy, findings)
    return _finalize(source, matched_spdx, classification, policy, findings)


def _extract_manifest_license(path: Path) -> str | None:
    name = path.name.lower()
    raw = path.read_text(encoding="utf-8", errors="replace")
    if name == "package.json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        lic = data.get("license")
        if isinstance(lic, str):
            return lic
        if isinstance(lic, dict):
            return str(lic.get("type") or "")
        return ""
    if name == "pyproject.toml":
        m = re.search(r'^\s*license\s*=\s*\{\s*text\s*=\s*["\']([^"\']+)["\']', raw, re.M)
        if m:
            return m.group(1)
        m = re.search(r'^\s*license\s*=\s*["\']([^"\']+)["\']', raw, re.M)
        if m:
            return m.group(1)
        return ""
    if name == "cargo.toml":
        m = re.search(r'^\s*license\s*=\s*["\']([^"\']+)["\']', raw, re.M)
        return m.group(1) if m else ""
    return None


def _scan_sbom_json(path: Path, policy: str) -> list[LicenseAudit]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    audits: list[LicenseAudit] = []
    # CycloneDX
    if isinstance(data, dict) and isinstance(data.get("components"), list):
        for comp in data["components"]:
            cname = f"{path.name}:{comp.get('name', 'unknown')}"
            lics = comp.get("licenses") or []
            if not lics:
                findings: list[Finding] = []
                cls = _evaluate_spdx("NONE", cname, policy, findings)
                audits.append(_finalize(cname, "NONE", cls, policy, findings))
                continue
            for entry in lics:
                lic_obj = entry.get("license") or {}
                sid = str(entry.get("expression") or lic_obj.get("id") or lic_obj.get("name") or "NONE")
                findings = []
                cls = _evaluate_spdx(sid, cname, policy, findings)
                audits.append(_finalize(cname, _normalize_spdx(sid), cls, policy, findings))
        return audits
    # SPDX JSON
    if isinstance(data, dict) and isinstance(data.get("packages"), list):
        for pkg in data["packages"]:
            pname = f"{path.name}:{pkg.get('name', 'unknown')}"
            sid = str(pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or "NONE")
            findings = []
            cls = _evaluate_spdx(sid, pname, policy, findings)
            audits.append(_finalize(pname, _normalize_spdx(sid), cls, policy, findings))
        return audits
    return audits


def scan_path(target: str | Path, *, policy: str = "commercial") -> list[LicenseAudit]:
    """Scan a license file, manifest, SBOM JSON, or project directory."""
    if policy not in POLICY_PROFILES:
        raise ValueError(f"Unknown policy profile: {policy}")
    p = Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Path not found: {p}")

    if p.is_file():
        low = p.name.lower()
        if low.endswith(".json") and low != "package.json":
            sbom_audits = _scan_sbom_json(p, policy)
            if sbom_audits:
                return sbom_audits
        if low in {"package.json", "pyproject.toml", "cargo.toml"}:
            lic = _extract_manifest_license(p)
            findings: list[Finding] = []
            cls = _evaluate_spdx(lic or "NONE", str(p), policy, findings)
            return [_finalize(str(p), _normalize_spdx(lic or "NONE"), cls, policy, findings)]
        return [classify_license_text(p.read_text(encoding="utf-8", errors="replace"), source=str(p), policy=policy)]

    # Directory scan: inspect LICENSE files + manifests; flag missing license if directory has manifests/code only.
    audits: list[LicenseAudit] = []
    found_license_file = False
    for child in sorted(p.iterdir()):
        if child.name in SKIP_DIRS:
            continue
        if child.is_file() and child.name.lower() in LICENSE_FILE_NAMES:
            found_license_file = True
            audits.append(classify_license_text(child.read_text(encoding="utf-8", errors="replace"), source=str(child), policy=policy))
        elif child.is_file() and child.name.lower() in {"package.json", "pyproject.toml", "cargo.toml"}:
            lic = _extract_manifest_license(child)
            if lic:
                findings = []
                cls = _evaluate_spdx(lic, str(child), policy, findings)
                audits.append(_finalize(str(child), _normalize_spdx(lic), cls, policy, findings))
        elif child.is_file() and child.name.lower().endswith(("sbom.json", "bom.json", "spdx.json")):
            audits.extend(_scan_sbom_json(child, policy))

    if not found_license_file and not audits:
        findings = []
        cls = _evaluate_spdx("NONE", str(p), policy, findings)
        audits.append(_finalize(str(p), "NONE", cls, policy, findings))
    return audits
