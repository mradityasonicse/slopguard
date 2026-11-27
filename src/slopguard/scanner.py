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
from slopguard.parsers.python_manifest import normalize_pypi_name
from slopguard.policy import load_policy
from slopguard.registries import RegistryCache, fetch_npm_metadata, fetch_pypi_metadata

_CONCURRENCY = 12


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
