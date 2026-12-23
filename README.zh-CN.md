# oss-license-gate

[English](./README.md) · [中文文档](./README.zh-CN.md) · [在线浏览器检测](https://dengking-lab.github.io/oss-license-gate/)

**零依赖开源协议与 AI 厂商排除条款合规门禁**，支持扫描代码仓库、`LICENSE`/`COPYING` 文件、`pyproject.toml`/`package.json`/`Cargo.toml` 以及 CycloneDX/SPDX SBOM JSON。纯 Python 3.10+ 标准库实现，内置 CLI、stdio MCP Server、可复用 Agent Skill 与零上传浏览器检测工具。

## 解决什么问题

近期热门开源项目中频繁出现**缺失许可证**、**强传染协议（`AGPL-3.0`、`GPL-3.0`、`SSPL-1.0`）**以及**非 OSI 定制/AI 厂商排除条款**（如 `MITNC-1.0` / 排除特定厂商或禁止商业使用）。`oss-license-gate` 可在引入依赖或合入代码前于 CI 中确定性阻断风险。

## 快速开始

```bash
# 扫描仓库或 SBOM（命中高危条款返回退出码 2）
python3 -m oss_license_gate scan . --policy commercial --fail-on high

# 输出 SARIF 2.1.0 供 GitHub Code Scanning 使用
python3 -m oss_license_gate scan . --format sarif > license-gate.sarif

# 检测单个 LICENSE 文件并输出中文 Markdown 报告
python3 -m oss_license_gate classify-text LICENSE --lang zh

# 启动 stdio MCP Server
python3 -m oss_license_gate mcp
```

## 许可协议

MIT © 2026 [dengking-lab](https://github.com/dengking-lab)
