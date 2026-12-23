"""Report renderers (Markdown EN/ZH, JSON, SARIF 2.1.0) for oss-license-gate."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .scanner import LicenseAudit


def render_json(audits: list[LicenseAudit]) -> str:
    summary = {
        "scanned": len(audits),
        "passed": sum(1 for a in audits if a.verdict == "PASS"),
        "warned": sum(1 for a in audits if a.verdict == "WARN"),
        "failed": sum(1 for a in audits if a.verdict == "FAIL"),
    }
    return json.dumps({"summary": summary, "results": [a.to_dict() for a in audits]}, indent=2, ensure_ascii=False) + "\n"


def render_sarif(audits: list[LicenseAudit]) -> str:
    level_map = {"high": "error", "medium": "warning", "low": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for audit in audits:
        for f in audit.findings:
            rules_seen.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f"{f.category} ({f.rule_id})"}})
            results.append({
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.source}}}],
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "oss-license-gate", "version": __version__, "rules": list(rules_seen.values())}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def render_markdown(audits: list[LicenseAudit], *, lang: str = "en") -> str:
    passed = sum(1 for a in audits if a.verdict == "PASS")
    warned = sum(1 for a in audits if a.verdict == "WARN")
    failed = sum(1 for a in audits if a.verdict == "FAIL")
    if lang == "zh":
        lines = [
            "# oss-license-gate 开源协议合规报告",
            "",
            f"> 已扫描：**{len(audits)}** · PASS：**{passed}** · WARN：**{warned}** · FAIL：**{failed}**",
            "",
            "| 目标 | 识别协议 | 分类 | 判定 | 合规分 | 风险项 |",
            "| --- | --- | --- | :---: | ---: | ---: |",
        ]
    else:
        lines = [
            "# oss-license-gate Compliance Report",
            "",
            f"> Scanned: **{len(audits)}** · PASS: **{passed}** · WARN: **{warned}** · FAIL: **{failed}**",
            "",
            "| Target | SPDX | Class | Verdict | Score | Findings |",
            "| --- | --- | --- | :---: | ---: | ---: |",
        ]
    for a in audits:
        lines.append(f"| `{a.target}` | `{a.spdx_id}` | `{a.classification}` | **{a.verdict}** | {a.score}/100 | {len(a.findings)} |")
    all_findings = [f for a in audits for f in a.findings]
    if all_findings:
        lines.extend(["", "## 风险详情" if lang == "zh" else "## Findings", ""])
        for f in all_findings:
            lines.append(f"- **[{f.severity.upper()}] `{f.rule_id}`** (`{f.source}`): {f.message}")
    return "\n".join(lines) + "\n"
