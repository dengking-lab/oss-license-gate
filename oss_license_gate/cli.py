"""CLI for oss-license-gate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .mcp_server import serve_stdio
from .report import render_json, render_markdown, render_sarif
from .scanner import SEVERITY_RANK, classify_license_text, scan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="oss-license-gate", description="Zero-dependency license & AI-vendor-exclusion compliance scanner.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scan", help="Scan directories, LICENSE files, manifests, or SBOM JSON files.")
    sc.add_argument("targets", nargs="*", default=["."], help="Files or directories to scan.")
    sc.add_argument("--policy", choices=["commercial", "permissive", "audit"], default="commercial")
    sc.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    sc.add_argument("--lang", choices=["en", "zh"], default="en")
    sc.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="high")

    ct = sub.add_parser("classify-text", help="Classify a standalone LICENSE text file or stdin ('-').")
    ct.add_argument("file", help="Path to LICENSE file, or '-' to read stdin.")
    ct.add_argument("--policy", choices=["commercial", "permissive", "audit"], default="commercial")
    ct.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ct.add_argument("--lang", choices=["en", "zh"], default="en")

    sub.add_parser("mcp", help="Run stdio MCP server.")
    args = parser.parse_args(argv)

    try:
        if args.command == "mcp":
            return serve_stdio()
        if args.command == "classify-text":
            raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="replace")
            audits = [classify_license_text(raw, source=args.file, policy=args.policy)]
            out = render_json(audits) if args.format == "json" else render_markdown(audits, lang=args.lang)
            sys.stdout.write(out)
            return 2 if audits[0].verdict == "FAIL" else 0
        if args.command == "scan":
            audits = []
            for t in args.targets:
                audits.extend(scan_path(t, policy=args.policy))
            if args.format == "json":
                sys.stdout.write(render_json(audits))
            elif args.format == "sarif":
                sys.stdout.write(render_sarif(audits))
            else:
                sys.stdout.write(render_markdown(audits, lang=args.lang))
            if args.fail_on != "none":
                thresh = SEVERITY_RANK[args.fail_on]
                if any(SEVERITY_RANK[a.max_severity] >= thresh for a in audits):
                    return 2
            return 0
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
