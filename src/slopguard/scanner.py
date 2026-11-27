"""Async scan orchestrator coordinating parsers, cache, registry clients, and scoring."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import httpx

from slopguard.analyzers.scorer import score_package, summarize_reports
from slopguard.models import Ecosystem, PackageRef, PolicyConfig, RegistryMetadata, ScanSummary
from slopguard.parsers import parse_git_diff, parse_node_project, parse_python_project
from slopguard.parsers.git_diff import get_git_diff_text
from slopguard.parsers.node_manifest import parse_package_json_text
from slopguard.parsers.python_manifest import (
    normalize_pypi_name,
    parse_pyproject_text,
    parse_requirements_text,
    parse_uv_lock_text,
)
from slopguard.policy import load_policy
from slopguard.registries import RegistryCache, fetch_npm_metadata, fetch_pypi_metadata

_CONCURRENCY = 12
_GH_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_MAX_GH_MANIFESTS = 12
_MAX_MANIFEST_BYTES = 256 * 1024


async def verify_package_refs(
    refs: list[PackageRef],
    target_label: str,
    policy: PolicyConfig | None = None,
    cache: RegistryCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ScanSummary:
    pol = policy or PolicyConfig()
    reg_cache = cache or RegistryCache(ttl_seconds=pol.cache_ttl_seconds)

    # Deduplicate by (ecosystem, normalized name), preserving first source reference
    unique: dict[tuple[Ecosystem, str], PackageRef] = {}
    for r in refs:
        norm = normalize_pypi_name(r.name) if r.ecosystem == Ecosystem.PYPI else r.name.strip().lower()
        key = (r.ecosystem, norm)
        if key not in unique:
            unique[key] = PackageRef(
                name=norm if r.ecosystem == Ecosystem.PYPI else r.name.strip(),
                ecosystem=r.ecosystem,
                source=r.source,
                spec=r.spec,
                line=r.line,
            )

    sem = asyncio.Semaphore(_CONCURRENCY)

    async def _check_one(ref: PackageRef, client: httpx.AsyncClient) -> RegistryMetadata:
        cached = reg_cache.get(ref.ecosystem, ref.name)
        if cached is not None:
            return cached
        async with sem:
            if ref.ecosystem == Ecosystem.PYPI:
                meta = await fetch_pypi_metadata(ref.name, client, inspect_sdist=pol.inspect_sdist)
            else:
                meta = await fetch_npm_metadata(ref.name, client)
        reg_cache.set(meta)
        return meta

    client_kwargs: dict = {"headers": {"User-Agent": "SlopGuard/0.1.0"}}
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        metas = await asyncio.gather(*(_check_one(ref, client) for ref in unique.values()))

    reports = [score_package(ref, meta, pol) for ref, meta in zip(unique.values(), metas, strict=True)]
    return summarize_reports(target_label, reports, pol.fail_on)


async def scan_workspace(
    root: Path,
    include_ast_imports: bool = True,
    fail_on_override: str | None = None,
    cache: RegistryCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ScanSummary:
    pol = load_policy(root, fail_on_override=fail_on_override)
    refs = parse_python_project(root, include_ast_imports=include_ast_imports) + parse_node_project(
        root, include_ast_imports=include_ast_imports
    )
    return await verify_package_refs(
        refs,
        target_label=str(root),
        policy=pol,
        cache=cache,
        transport=transport,
    )


async def scan_diff(
    root: Path,
    staged: bool = False,
    base: str | None = None,
    fail_on_override: str | None = None,
    cache: RegistryCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ScanSummary:
    pol = load_policy(root, fail_on_override=fail_on_override)
    diff_text = get_git_diff_text(root, staged=staged, base=base)
    refs = parse_git_diff(diff_text)
    label = f"git diff ({'staged' if staged else (base or 'working tree')})"
    return await verify_package_refs(
        refs,
        target_label=label,
        policy=pol,
        cache=cache,
        transport=transport,
    )


def parse_command_or_packages(raw_input: str, default_ecosystem: Ecosystem = Ecosystem.PYPI) -> list[PackageRef]:
    """Parse raw paste like 'pip install fastapi requests-jwt' or 'npm i chalk lodahs'."""
    text = raw_input.strip()
    if not text:
        return []

    tokens = re.split(r"[\s,]+", text)
    eco = default_ecosystem
    cleaned: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        low = tok.lower()
        if low in {"pip", "pip3", "uv"}:
            eco = Ecosystem.PYPI
            continue
        if low in {"npm", "pnpm", "yarn", "bun"}:
            eco = Ecosystem.NPM
            continue
        if low in {"install", "i", "add"}:
            continue
        if low in {"-r", "--requirement", "-c", "--constraint", "-e", "--editable"}:
            skip_next = True
            continue
        if low.startswith("-"):
            continue
        # Strip version specifier e.g. requests==2.32.0 or zod@^3.0
        pkg = re.split(r"[=<>!~;]", tok, maxsplit=1)[0].strip()
        if pkg.startswith("@") and "@" in pkg[1:]:
            pkg = "@" + pkg[1:].split("@", 1)[0]
        elif "@" in pkg and not pkg.startswith("@"):
            pkg = pkg.split("@", 1)[0]
        if pkg:
            cleaned.append(pkg)

    return [
        PackageRef(
            name=normalize_pypi_name(p) if eco == Ecosystem.PYPI else p,
            ecosystem=eco,
            source="manual-input",
        )
        for p in cleaned
    ]


def parse_manifest_text(kind: str, content: str, source: str | None = None) -> list[PackageRef]:
    """Parse pasted requirements.txt, pyproject.toml, uv.lock, or package.json content."""
    text = content.strip()
    if not text:
        return []

    resolved = kind.strip().lower()
    if resolved == "auto":
        if text.startswith("{"):
            resolved = "package_json"
        elif "[[package]]" in text and "name =" in text:
            resolved = "uv_lock"
        elif "[project]" in text or "[tool.poetry]" in text or "[dependency-groups]" in text:
            resolved = "pyproject_toml"
        else:
            resolved = "requirements_txt"

    if resolved == "package_json":
        return parse_package_json_text(text, source=source or "package.json")
    if resolved == "pyproject_toml":
        try:
            return parse_pyproject_text(text, source=source or "pyproject.toml")
        except Exception:
            return []
    if resolved == "uv_lock":
        try:
            return parse_uv_lock_text(text, source=source or "uv.lock")
        except Exception:
            return []
    return parse_requirements_text(text, source=source or "requirements.txt")


async def scan_manifest_content(
    kind: str,
    content: str,
    fail_on_override: str | None = None,
    cache: RegistryCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ScanSummary:
    pol = load_policy(None, fail_on_override=fail_on_override)
    refs = parse_manifest_text(kind, content)
    return await verify_package_refs(
        refs,
        target_label=f"manifest:{kind}",
        policy=pol,
        cache=cache,
        transport=transport,
    )


def normalize_github_repo(repo_input: str) -> tuple[str, str, str | None]:
    """Extract (owner, repo, branch) from owner/repo or https://github.com/owner/repo[/tree/branch]."""
    raw = repo_input.strip()
    if raw.startswith(("http://", "https://")):
        m = re.match(r"^https?://(?:www\.)?github\.com/([^/]+)/([^/?#]+?)(?:\.git)?(?:/tree/([^/?#]+).*)?/?$", raw)
        if not m:
            raise ValueError("Enter a valid GitHub repository URL or owner/repo slug")
        owner, repo, branch = m.group(1), m.group(2), m.group(3)
    else:
        slug = raw.removesuffix(".git").strip("/")
        if not _GH_SLUG_RE.match(slug):
            raise ValueError("Enter a valid GitHub repository URL or owner/repo slug")
        owner, repo = slug.split("/", 1)
        branch = None
    if not _GH_SLUG_RE.match(f"{owner}/{repo}"):
        raise ValueError("Invalid GitHub repository slug")
    return owner, repo, branch


def _is_manifest_path(path: str) -> str | None:
    low = path.lower()
    if any(seg in low.split("/") for seg in ("node_modules", ".venv", "venv", "dist", "build", "tests", "test", "fixtures")):
        return None
    name = low.rsplit("/", 1)[-1]
    if name == "package.json":
        return "package_json"
    if name == "pyproject.toml":
        return "pyproject_toml"
    if name == "uv.lock":
        return "uv_lock"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "requirements_txt"
    return None


async def scan_github_repo(
    repo_input: str,
    fail_on_override: str | None = None,
    cache: RegistryCache | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> ScanSummary:
    owner, repo, branch_override = normalize_github_repo(repo_input)
    pol = load_policy(None, fail_on_override=fail_on_override)
    client_kwargs: dict = {"headers": {"User-Agent": "SlopGuard/0.1.0"}, "timeout": 12.0}
    if transport is not None:
        client_kwargs["transport"] = transport

    manifest_candidates: list[tuple[str, str]] = []
    branch = branch_override

    async with httpx.AsyncClient(**client_kwargs) as client:
        if not branch:
            meta_resp = await client.get(f"https://api.github.com/repos/{owner}/{repo}")
            if meta_resp.status_code == 404:
                raise ValueError(f"GitHub repository not found: {owner}/{repo}")
            branch = meta_resp.json().get("default_branch") or "main" if meta_resp.status_code == 200 else "main"

        tree_resp = await client.get(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
        if tree_resp.status_code == 200:
            for item in tree_resp.json().get("tree", []):
                if item.get("type") != "blob":
                    continue
                path = str(item.get("path", ""))
                if path.count("/") > 2:
                    continue
                kind = _is_manifest_path(path)
                if kind:
                    manifest_candidates.append((path, kind))
                    if len(manifest_candidates) >= _MAX_GH_MANIFESTS:
                        break
        else:
            # Fallback if GitHub API rate-limited: probe standard root manifests on raw.githubusercontent.com
            manifest_candidates = [
                ("requirements.txt", "requirements_txt"),
                ("pyproject.toml", "pyproject_toml"),
                ("package.json", "package_json"),
            ]

        async def _fetch_raw(path: str, kind: str) -> list[PackageRef]:
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            resp = await client.get(url)
            if resp.status_code != 200 or len(resp.content) > _MAX_MANIFEST_BYTES:
                return []
            return parse_manifest_text(kind, resp.text, source=f"{owner}/{repo}:{path}")

        chunks = await asyncio.gather(*(_fetch_raw(p, k) for p, k in manifest_candidates))

    refs = [ref for chunk in chunks for ref in chunk]
    return await verify_package_refs(
        refs,
        target_label=f"github:{owner}/{repo}@{branch}",
        policy=pol,
        cache=cache,
        transport=transport,
    )
