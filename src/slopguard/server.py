"""FastAPI server exposing SlopGuard REST endpoints and serving the Web UI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from slopguard import __version__
from slopguard.analyzers.install_hooks import inspect_npm_scripts, inspect_setup_py
from slopguard.models import Ecosystem
from slopguard.scanner import (
    parse_command_or_packages,
    scan_github_repo,
    scan_manifest_content,
    scan_workspace,
    verify_package_refs,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class VerifyRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    ecosystem: str = Field(default="pypi", pattern="^(pypi|npm)$")


class ScanRequest(BaseModel):
    path: str = Field(default=".")
    include_ast_imports: bool = True
    fail_on: str | None = None


class GitHubScanRequest(BaseModel):
    repo: str = Field(..., min_length=3, max_length=300)
    fail_on: str | None = None


class ManifestScanRequest(BaseModel):
    kind: str = Field(default="auto", pattern="^(auto|requirements_txt|pyproject_toml|uv_lock|package_json)$")
    content: str = Field(..., min_length=1, max_length=100000)
    fail_on: str | None = None


class HookInspectRequest(BaseModel):
    kind: str = Field(..., pattern="^(setup_py|npm_scripts)$")
    content: str = Field(..., min_length=1, max_length=50000)


def create_app(default_workspace: Path | None = None, public_mode: bool | None = None) -> FastAPI:
    app = FastAPI(title="SlopGuard Security Console", version=__version__)
    ws_default = (default_workspace or Path.cwd()).resolve()
    is_public = (
        public_mode
        if public_mode is not None
        else os.getenv("SLOPGUARD_PUBLIC_MODE", "").strip().lower() in {"1", "true", "yes"}
    )

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "default_workspace": str(ws_default),
            "public_mode": is_public,
        }

    @app.post("/api/verify")
    async def api_verify(req: VerifyRequest) -> dict[str, Any]:
        eco = Ecosystem(req.ecosystem)
        refs = parse_command_or_packages(req.query, default_ecosystem=eco)
        if not refs:
            raise HTTPException(status_code=400, detail="No valid package names parsed from input")
        summary = await verify_package_refs(refs, target_label=f"verify:{req.query[:60]}")
        return summary.to_dict()

    @app.post("/api/scan")
    async def api_scan(req: ScanRequest) -> dict[str, Any]:
        if is_public:
            raise HTTPException(
                status_code=403,
                detail="Local filesystem scanning is disabled in public hosted mode. Use GitHub Repo or Manifest Paste.",
            )
        target = Path(req.path).expanduser()
        if not target.is_absolute():
            target = (ws_default / target).resolve()
        if not target.exists():
            raise HTTPException(status_code=404, detail=f"Path not found: {target}")
        summary = await scan_workspace(
            target,
            include_ast_imports=req.include_ast_imports,
            fail_on_override=req.fail_on,
        )
        return summary.to_dict()

    @app.post("/api/scan-github")
    async def api_scan_github(req: GitHubScanRequest) -> dict[str, Any]:
        try:
            summary = await scan_github_repo(req.repo, fail_on_override=req.fail_on)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return summary.to_dict()

    @app.post("/api/scan-manifest")
    async def api_scan_manifest(req: ManifestScanRequest) -> dict[str, Any]:
        summary = await scan_manifest_content(req.kind, req.content, fail_on_override=req.fail_on)
        if summary.total_packages == 0:
            raise HTTPException(status_code=400, detail="No dependencies found in manifest content")
        return summary.to_dict()

    @app.post("/api/inspect-hook")
    async def api_inspect_hook(req: HookInspectRequest) -> dict[str, Any]:
        if req.kind == "setup_py":
            findings = inspect_setup_py(req.content)
        else:
            import json
            try:
                parsed = json.loads(req.content)
            except json.JSONDecodeError as exc:
                raise HTTPException(status_code=400, detail=f"Invalid JSON scripts object: {exc}") from exc
            if not isinstance(parsed, dict):
                raise HTTPException(status_code=400, detail="Expected JSON object mapping script names to commands")
            scripts = parsed.get("scripts", parsed)
            findings = inspect_npm_scripts({str(k): str(v) for k, v in scripts.items()})
        return {
            "count": len(findings),
            "findings": [
                {
                    "file": f.file,
                    "line": f.line,
                    "category": f.category,
                    "snippet": f.snippet,
                    "weight": f.weight,
                }
                for f in findings
            ],
        }

    if STATIC_DIR.is_dir() and (STATIC_DIR / "index.html").is_file():
        assets_dir = STATIC_DIR / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        async def serve_spa(full_path: str) -> FileResponse:
            candidate = (STATIC_DIR / full_path).resolve()
            if full_path and candidate.is_file() and str(candidate).startswith(str(STATIC_DIR.resolve())):
                return FileResponse(candidate)
            return FileResponse(STATIC_DIR / "index.html")

    return app
