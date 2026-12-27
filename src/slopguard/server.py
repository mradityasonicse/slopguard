"""FastAPI server exposing SlopGuard REST endpoints, billing webhooks, and the Web UI."""

from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from slopguard import __version__
from slopguard.analyzers.install_hooks import inspect_npm_scripts, inspect_setup_py
from slopguard.billing import (
    PLANS,
    BillingStore,
    parse_json_body,
    parse_razorpay_payment_event,
    parse_stripe_payment_event,
    seconds_until_utc_midnight,
    verify_razorpay_signature,
    verify_stripe_signature,
)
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


class IssueKeyRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    plan: str = Field(default="pro", pattern="^(pro|team)$")


class RevokeKeyRequest(BaseModel):
    key_prefix: str = Field(..., min_length=6, max_length=32)


class CheckoutLinkRequest(BaseModel):
    plan: str = Field(..., pattern="^(pro|team)$")
    provider: str = Field(default="razorpay", pattern="^(razorpay|stripe)$")


def _extract_api_key(request: Request) -> str | None:
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token:
            return token
    header_key = request.headers.get("x-api-key", "").strip()
    return header_key or None


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    return request.client.host if request.client else "unknown"


def _require_admin_secret(request: Request) -> None:
    configured = os.getenv("SLOPGUARD_ADMIN_SECRET", "").strip()
    if not configured:
        raise HTTPException(
            status_code=503,
            detail="Admin API is disabled: SLOPGUARD_ADMIN_SECRET is not configured.",
        )
    provided = request.headers.get("x-admin-secret", "").strip()
    if not provided or not hmac.compare_digest(provided, configured):
        raise HTTPException(status_code=401, detail="Invalid admin secret.")


def create_app(
    default_workspace: Path | None = None,
    public_mode: bool | None = None,
    billing_store: BillingStore | None = None,
) -> FastAPI:
    app = FastAPI(title="SlopGuard Security Console", version=__version__)
    ws_default = (default_workspace or Path.cwd()).resolve()
    is_public = (
        public_mode
        if public_mode is not None
        else os.getenv("SLOPGUARD_PUBLIC_MODE", "").strip().lower() in {"1", "true", "yes"}
    )
    store = billing_store or BillingStore()

    def enforce_quota(request: Request, response: Response) -> None:
        raw_key = _extract_api_key(request)
        if raw_key is not None:
            record = store.lookup_key(raw_key)
            if record is None:
                raise HTTPException(status_code=401, detail="Invalid or revoked SlopGuard API key.")
            subject = record["subject"]
            plan = record["plan"]
        else:
            subject = f"ip:{_client_ip(request)}"
            plan = "free"

        allowed, limit, remaining = store.consume_quota(subject=subject, plan=plan)
        response.headers["X-SlopGuard-Plan"] = plan
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail=(
                    f"Daily {plan} quota exhausted ({limit}/day). "
                    "Upgrade to SlopGuard Pro or Team via /api/plans for higher limits."
                ),
                headers={
                    "Retry-After": str(seconds_until_utc_midnight()),
                    "X-SlopGuard-Plan": plan,
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "default_workspace": str(ws_default),
            "public_mode": is_public,
        }

    @app.get("/api/plans")
    async def api_plans() -> dict[str, Any]:
        return {
            "plans": [PLANS[name].to_public_dict() for name in ("free", "pro", "team")],
            "auth_header": "Authorization: Bearer sg_live_... or X-API-Key: sg_live_...",
        }

    @app.post("/api/billing/checkout-link")
    async def api_checkout_link(req: CheckoutLinkRequest) -> dict[str, Any]:
        env_key = f"{req.provider.upper()}_{req.plan.upper()}_URL"
        url = os.getenv(env_key, "").strip()
        if not url:
            raise HTTPException(
                status_code=503,
                detail=f"Checkout link not configured yet. Set {env_key} in environment variables.",
            )
        spec = PLANS[req.plan]
        return {
            "plan": spec.id,
            "provider": req.provider,
            "price_inr_monthly": spec.price_inr_monthly,
            "price_usd_monthly": spec.price_usd_monthly,
            "daily_limit": spec.daily_limit,
            "checkout_url": url,
        }

    @app.get("/api/billing/me")
    async def api_billing_me(request: Request) -> dict[str, Any]:
        raw_key = _extract_api_key(request)
        if not raw_key:
            raise HTTPException(status_code=401, detail="API key required.")
        record = store.lookup_key(raw_key)
        if record is None:
            raise HTTPException(status_code=401, detail="Invalid or revoked SlopGuard API key.")
        usage = store.get_usage(subject=record["subject"], plan=record["plan"])
        return {
            "key_prefix": record["key_prefix"],
            "email": record["email"],
            "provider": record["provider"],
            **usage,
        }

    @app.post("/api/billing/keys")
    async def api_issue_key(req: IssueKeyRequest, request: Request) -> dict[str, Any]:
        _require_admin_secret(request)
        try:
            return store.issue_key(email=req.email, plan=req.plan, provider="admin")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/billing/keys/revoke")
    async def api_revoke_key(req: RevokeKeyRequest, request: Request) -> dict[str, Any]:
        _require_admin_secret(request)
        revoked = store.revoke_by_prefix(req.key_prefix)
        if not revoked:
            raise HTTPException(status_code=404, detail="Active API key prefix not found.")
        return {"revoked": True, "key_prefix": req.key_prefix}

    @app.post("/api/webhooks/razorpay")
    async def api_razorpay_webhook(request: Request) -> dict[str, Any]:
        secret = os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()
        if not secret:
            raise HTTPException(
                status_code=503,
                detail="Razorpay webhook is disabled: RAZORPAY_WEBHOOK_SECRET is not configured.",
            )
        raw_body = await request.body()
        sig = request.headers.get("x-razorpay-signature", "")
        if not verify_razorpay_signature(raw_body, sig, secret):
            raise HTTPException(status_code=401, detail="Invalid Razorpay webhook signature.")
        try:
            payload = parse_json_body(raw_body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        parsed = parse_razorpay_payment_event(payload)
        if parsed is None:
            return {"status": "ignored"}
        event_id, email, plan = parsed
        is_new, issued = store.record_webhook_and_issue(
            event_id=event_id,
            provider="razorpay",
            email=email,
            plan=plan,
        )
        if not is_new:
            return {"status": "duplicate", "event_id": event_id}
        assert issued is not None
        return {
            "status": "provisioned",
            "event_id": event_id,
            "plan": issued["plan"],
            "email": issued["email"],
            "key_prefix": issued["key_prefix"],
        }

    @app.post("/api/webhooks/stripe")
    async def api_stripe_webhook(request: Request) -> dict[str, Any]:
        secret = os.getenv("STRIPE_WEBHOOK_SECRET", "").strip()
        if not secret:
            raise HTTPException(
                status_code=503,
                detail="Stripe webhook is disabled: STRIPE_WEBHOOK_SECRET is not configured.",
            )
        raw_body = await request.body()
        sig = request.headers.get("stripe-signature", "")
        ok, err_msg = verify_stripe_signature(raw_body, sig, secret)
        if not ok:
            status = 400 if "header" in err_msg or "timestamp" in err_msg else 401
            raise HTTPException(status_code=status, detail=err_msg)
        try:
            payload = parse_json_body(raw_body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        parsed = parse_stripe_payment_event(payload)
        if parsed is None:
            return {"status": "ignored"}
        event_id, email, plan = parsed
        is_new, issued = store.record_webhook_and_issue(
            event_id=event_id,
            provider="stripe",
            email=email,
            plan=plan,
        )
        if not is_new:
            return {"status": "duplicate", "event_id": event_id}
        assert issued is not None
        return {
            "status": "provisioned",
            "event_id": event_id,
            "plan": issued["plan"],
            "email": issued["email"],
            "key_prefix": issued["key_prefix"],
        }

    @app.post("/api/verify")
    async def api_verify(req: VerifyRequest, request: Request, response: Response) -> dict[str, Any]:
        enforce_quota(request, response)
        eco = Ecosystem(req.ecosystem)
        refs = parse_command_or_packages(req.query, default_ecosystem=eco)
        if not refs:
            raise HTTPException(status_code=400, detail="No valid package names parsed from input")
        summary = await verify_package_refs(refs, target_label=f"verify:{req.query[:60]}")
        return summary.to_dict()

    @app.post("/api/scan")
    async def api_scan(req: ScanRequest, request: Request, response: Response) -> dict[str, Any]:
        if is_public:
            raise HTTPException(
                status_code=403,
                detail="Local filesystem scanning is disabled in public hosted mode. Use GitHub Repo or Manifest Paste.",
            )
        enforce_quota(request, response)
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
    async def api_scan_github(req: GitHubScanRequest, request: Request, response: Response) -> dict[str, Any]:
        enforce_quota(request, response)
        try:
            summary = await scan_github_repo(req.repo, fail_on_override=req.fail_on)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return summary.to_dict()

    @app.post("/api/scan-manifest")
    async def api_scan_manifest(req: ManifestScanRequest, request: Request, response: Response) -> dict[str, Any]:
        enforce_quota(request, response)
        summary = await scan_manifest_content(req.kind, req.content, fail_on_override=req.fail_on)
        if summary.total_packages == 0:
            raise HTTPException(status_code=400, detail="No dependencies found in manifest content")
        return summary.to_dict()

    @app.post("/api/inspect-hook")
    async def api_inspect_hook(req: HookInspectRequest, request: Request, response: Response) -> dict[str, Any]:
        enforce_quota(request, response)
        if req.kind == "setup_py":
            findings = inspect_setup_py(req.content)
        else:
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
