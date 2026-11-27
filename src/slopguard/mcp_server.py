"""Lightweight stdio JSON-RPC 2.0 MCP Server for AI coding agents."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from slopguard import __version__
from slopguard.analyzers.install_hooks import inspect_npm_scripts, inspect_setup_py
from slopguard.models import Ecosystem, PackageRef
from slopguard.scanner import scan_workspace, verify_package_refs

TOOLS = [
    {
        "name": "verify_package",
        "description": "Verify whether a PyPI or npm package exists, is safe from slopsquatting/typosquatting, and has clean install hooks before suggesting or installing it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "enum": ["pypi", "npm"]},
                "name": {"type": "string", "description": "Package name to verify"},
            },
            "required": ["ecosystem", "name"],
        },
    },
    {
        "name": "scan_workspace",
        "description": "Scan a project directory's manifests and imports for phantom, newly-squatted, or typosquatted packages.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory path to scan"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "inspect_install_hook",
        "description": "Statically AST-inspect setup.py or npm lifecycle scripts for malicious commands without executing code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["setup_py", "npm_scripts"]},
                "content": {"type": "string", "description": "setup.py source or JSON scripts object"},
            },
            "required": ["kind", "content"],
        },
    },
]


async def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "slopguard-mcp", "version": __version__},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if tool_name == "verify_package":
                eco = Ecosystem(args["ecosystem"].lower())
                ref = PackageRef(name=args["name"], ecosystem=eco, source="mcp")
                summary = await verify_package_refs([ref], target_label=f"mcp:{eco.value}:{ref.name}")
                payload = summary.to_dict()
            elif tool_name == "scan_workspace":
                summary = await scan_workspace(Path(args["path"]))
                payload = summary.to_dict()
            elif tool_name == "inspect_install_hook":
                kind = args["kind"]
                if kind == "setup_py":
                    findings = inspect_setup_py(args["content"])
                else:
                    scripts = json.loads(args["content"])
                    findings = inspect_npm_scripts(scripts)
                payload = {"findings": [
                    {
                        "file": f.file,
                        "line": f.line,
                        "category": f.category,
                        "snippet": f.snippet,
                        "weight": f.weight,
                    }
                    for f in findings
                ]}
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> None:
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        resp = asyncio.run(handle_rpc_request(req))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
