# oss-license-gate

[English](./README.md) · [中文文档](./README.zh-CN.md) · [Live Browser Gate](https://dengking-lab.github.io/oss-license-gate/)

**Zero-dependency license & AI-vendor-exclusion compliance scanner** for repositories, package manifests, and CycloneDX/SPDX SBOM JSON files — built in pure Python 3.10+ stdlib with CLI, stdio MCP server, reusable Agent Skill, and a zero-upload browser checker.

## Why

Viral open-source repositories increasingly ship with **missing licenses**, **strong copyleft (`AGPL-3.0`, `GPL-3.0`, `SSPL-1.0`)**, or **non-OSI AI-vendor exclusions** (for example, `MITNC-1.0` / "no Claude" clauses or non-commercial addenda). `oss-license-gate` flags risky terms deterministically in CI before code or dependencies are adopted.

## Features

- **Pure stdlib Python 3.10+** — zero third-party packages.
- **License & clause rules (`OLG101`–`OLG106`)**: strong copyleft, source-available restrictions, AI-vendor / non-commercial exclusions, missing license, unknown/custom license, weak copyleft.
- **Manifest & SBOM support**: `LICENSE`/`COPYING`, `pyproject.toml`, `package.json`, `Cargo.toml`, CycloneDX JSON, SPDX JSON.
- **Policy profiles**: `commercial` (default), `permissive`, `audit`.
- **Output formats**: Markdown (`--lang en|zh`), JSON, **SARIF 2.1.0** for GitHub Code Scanning.
- **stdio MCP Server**: 3 read-only tools (`audit_license_text`, `scan_license_path`, `list_policy_profiles`).
- **Zero-upload EN/ZH Web UI**: [`site/index.html`](./site/index.html) runs 100% locally in the browser.

## Quick Start

```bash
# Audit a repository or SBOM (exits 2 on high-severity findings)
python3 -m oss_license_gate scan . --policy commercial --fail-on high

# Emit SARIF 2.1.0 for GitHub Code Scanning
python3 -m oss_license_gate scan . --format sarif > license-gate.sarif

# Classify a standalone LICENSE file in Chinese Markdown
python3 -m oss_license_gate classify-text LICENSE --lang zh

# Run stdio MCP server
python3 -m oss_license_gate mcp
```

## Part of the `dengking-lab` Agent Reliability Stack

- [`oss-radar`](https://github.com/dengking-lab/oss-radar) — Weekly GitHub trending & noise filter
- [`skill-guard`](https://github.com/dengking-lab/skill-guard) — Security auditor for `SKILL.md` & `AGENTS.md`
- [`mcp-doctor`](https://github.com/dengking-lab/mcp-doctor) — Health & tool-poisoning probe for stdio MCP servers
- [`compose-sec-lint`](https://github.com/dengking-lab/compose-sec-lint) — Zero-dependency Dockerfile & Compose security linter

## Glama MCP Server Listing

[![dengking-lab/oss-license-gate MCP server](https://glama.ai/mcp/servers/dengking-lab/oss-license-gate/badges/score.svg)](https://glama.ai/mcp/servers/dengking-lab/oss-license-gate)

`oss-license-gate` is listed on [Glama MCP Servers](https://glama.ai/mcp/servers/dengking-lab/oss-license-gate), where you can:

- Browse the server's tools and check its quality score.
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector).

A hardened non-root `Dockerfile` and `glama.json` are included in the repository root.

## License

MIT © 2026 [dengking-lab](https://github.com/dengking-lab)
