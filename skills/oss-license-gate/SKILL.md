---
name: oss-license-gate
description: Audit repositories, LICENSE files, package manifests, and CycloneDX or SPDX SBOM JSON for missing licenses, strong copyleft terms, non-commercial restrictions, and AI-vendor exclusion clauses before commercial adoption.
---

# oss-license-gate Skill

Run deterministic, zero-dependency license compliance checks before adopting third-party code or dependencies.

## Quick Commands

```bash
python3 -m oss_license_gate scan . --policy commercial --fail-on high
python3 -m oss_license_gate scan sbom.json --format sarif > license-gate.sarif
python3 -m oss_license_gate classify-text LICENSE --policy permissive --format json
```

## Review Workflow

1. Scan target repositories or SBOM files with `--policy commercial` (or `permissive` for OSS projects).
2. Inspect `OLG101` (strong copyleft), `OLG102` (source-available), `OLG103` (vendor or non-commercial exclusion), and `OLG104` (missing license).
3. Escalate non-OSI or custom clauses (`OLG103`, `OLG105`) for explicit legal review before bundling into production software.
