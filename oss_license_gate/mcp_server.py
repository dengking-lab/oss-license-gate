"""Zero-dependency stdio MCP server for oss-license-gate."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .scanner import POLICY_PROFILES, classify_license_text, scan_path

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_license_text",
        "description": "Classify raw LICENSE text and flag copyleft, source-available, non-commercial, or AI-vendor exclusion clauses.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Full text of a LICENSE or COPYING file."},
                "policy": {"type": "string", "enum": ["commercial", "permissive", "audit"], "default": "commercial"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "scan_license_path",
        "description": "Audit a local repository directory, manifest (package.json, pyproject.toml, Cargo.toml), or CycloneDX/SPDX SBOM JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "policy": {"type": "string", "enum": ["commercial", "permissive", "audit"], "default": "commercial"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_policy_profiles",
        "description": "List built-in license gate policy profiles and their severity mappings.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _text_res(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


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
                res = classify_license_text(str(args["text"]), policy=str(args.get("policy") or "commercial"))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(res.to_dict(), indent=2))}
            if name == "scan_license_path":
                audits = scan_path(str(args["path"]), policy=str(args.get("policy") or "commercial"))
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps([a.to_dict() for a in audits], indent=2))}
            if name == "list_policy_profiles":
                return {"jsonrpc": "2.0", "id": mid, "result": _text_res(json.dumps(POLICY_PROFILES, indent=2))}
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
