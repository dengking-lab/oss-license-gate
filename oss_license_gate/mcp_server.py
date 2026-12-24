"""Zero-dependency stdio MCP server for oss-license-gate."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .scanner import POLICY_PROFILES, classify_license_text, scan_path

PROTOCOL_VERSION = "2024-11-05"

AUDIT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "target": {"type": "string", "description": "Scanned file path or logical target label."},
        "spdx_id": {"type": "string", "description": "Detected SPDX identifier, CUSTOM, or NONE."},
        "classification": {
            "type": "string",
            "enum": [
                "permissive",
                "weak-copyleft",
                "strong-copyleft",
                "source-available",
                "vendor-exclusion",
                "missing",
                "unknown",
            ],
            "description": "Normalized license category.",
        },
        "score": {"type": "integer", "description": "Compliance score from 0 to 100."},
        "verdict": {"type": "string", "enum": ["PASS", "WARN", "FAIL"], "description": "Policy gate verdict."},
        "policy": {"type": "string", "enum": ["commercial", "permissive", "audit"], "description": "Applied policy profile name."},
        "max_severity": {"type": "string", "enum": ["none", "low", "medium", "high"], "description": "Highest finding severity detected."},
        "findings": {
            "type": "array",
            "description": "License compliance findings with rule IDs and remediation messages.",
            "items": {
                "type": "object",
                "properties": {
                    "rule_id": {"type": "string"},
                    "severity": {"type": "string", "enum": ["low", "medium", "high"]},
                    "category": {"type": "string"},
                    "message": {"type": "string"},
                    "source": {"type": "string"},
                    "snippet": {"type": "string"},
                },
                "required": ["rule_id", "severity", "category", "message", "source"],
            },
        },
    },
    "required": ["target", "spdx_id", "classification", "score", "verdict", "policy", "max_severity", "findings"],
}

POLICY_PROFILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "description": {"type": "string"},
        "strong_copyleft": {"type": "string", "enum": ["low", "medium", "high"]},
        "weak_copyleft": {"type": "string", "enum": ["low", "medium", "high"]},
        "source_available": {"type": "string", "enum": ["low", "medium", "high"]},
        "vendor_exclusion": {"type": "string", "enum": ["low", "medium", "high"]},
        "missing": {"type": "string", "enum": ["low", "medium", "high"]},
        "unknown": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["description", "strong_copyleft", "weak_copyleft", "source_available", "vendor_exclusion", "missing", "unknown"],
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_license_text",
        "title": "Audit Raw License Text",
        "description": (
            "Classify raw LICENSE or COPYING text pasted inline and flag copyleft, source-available, non-commercial, "
            "or AI-vendor exclusion clauses (OLG101-OLG106) against a policy profile. Use this for inline license text; "
            "use scan_license_path for files, repositories, manifests, or SBOMs on disk, or list_policy_profiles to inspect severity rules. "
            "Read-only and deterministic with no network calls; returns an error for unsupported policy names."
        ),
        "annotations": {
            "title": "Audit Raw License Text",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Full text of a LICENSE, COPYING, or notice clause to classify.",
                },
                "policy": {
                    "type": "string",
                    "enum": ["commercial", "permissive", "audit"],
                    "default": "commercial",
                    "description": "Policy profile controlling severity mapping: 'commercial' (strictest), 'permissive', or 'audit'.",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "outputSchema": AUDIT_SCHEMA,
    },
    {
        "name": "scan_license_path",
        "title": "Scan Repository or SBOM Licenses",
        "description": (
            "Audit a local repository directory, dependency manifest (package.json, pyproject.toml, Cargo.toml), "
            "or CycloneDX/SPDX SBOM JSON file for license compliance risks and vendor exclusions. Use this for paths on disk; "
            "use audit_license_text for inline license snippets, or list_policy_profiles to compare policy severities. "
            "Read-only local scan; returns structured per-target audits or an error if the path does not exist or policy is invalid."
        ),
        "annotations": {
            "title": "Scan Repository or SBOM Licenses",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Local path to a repository directory, manifest file, LICENSE file, or CycloneDX/SPDX JSON SBOM.",
                },
                "policy": {
                    "type": "string",
                    "enum": ["commercial", "permissive", "audit"],
                    "default": "commercial",
                    "description": "Policy profile controlling severity mapping: 'commercial' (strictest), 'permissive', or 'audit'.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "audits": {"type": "array", "items": AUDIT_SCHEMA, "description": "Compliance audits for all discovered targets."}
            },
            "required": ["audits"],
        },
    },
    {
        "name": "list_policy_profiles",
        "title": "List License Gate Policy Profiles",
        "description": (
            "Return the built-in license gate policy profiles ('commercial', 'permissive', 'audit') with descriptions "
            "and severity mappings for each license class. Takes no arguments and modifies no files; use before calling "
            "audit_license_text or scan_license_path when choosing the right compliance threshold."
        ),
        "annotations": {
            "title": "List License Gate Policy Profiles",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "profiles": {
                    "type": "object",
                    "additionalProperties": POLICY_PROFILE_SCHEMA,
                    "description": "Map of policy profile name to description and severity rules.",
                }
            },
            "required": ["profiles"],
        },
    },
]


def _validate_policy(raw_policy: Any) -> str:
    policy = str(raw_policy or "commercial")
    if policy not in POLICY_PROFILES:
        valid = ", ".join(sorted(POLICY_PROFILES))
        raise ValueError(f"Unsupported policy '{policy}'; expected one of: {valid}.")
    return policy


def _text_res(text: str, *, is_error: bool = False, structured: dict[str, Any] | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None and not is_error:
        res["structuredContent"] = structured
    return res


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION, "capabilities": {"tools": {}}, "serverInfo": {"name": "oss-license-gate", "version": __version__}}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        try:
            if name == "audit_license_text":
                policy = _validate_policy(args.get("policy"))
                res_dict = classify_license_text(str(args["text"]), policy=policy).to_dict()
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(res_dict, indent=2), structured=res_dict)}
            if name == "scan_license_path":
                policy = _validate_policy(args.get("policy"))
                audits = [a.to_dict() for a in scan_path(str(args["path"]), policy=policy)]
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(audits, indent=2), structured={"audits": audits})}
            if name == "list_policy_profiles":
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(POLICY_PROFILES, indent=2), structured={"profiles": POLICY_PROFILES})}
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(f"Unknown tool: {name}", is_error=True)}
        except (KeyError, ValueError, FileNotFoundError, OSError) as exc:
            return {"jsonrpc": "2.0", "id": mid, "result": _text_res(str(exc), is_error=True)}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        if isinstance(msg, dict):
            resp = handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    return 0
