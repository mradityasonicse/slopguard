"""Async npm Registry + Downloads API client."""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import quote

import httpx

from slopguard.models import Ecosystem, RegistryMetadata


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


async def fetch_npm_metadata(name: str, client: httpx.AsyncClient) -> RegistryMetadata:
    encoded = quote(name, safe="@/")
    url = f"https://registry.npmjs.org/{encoded}"
    try:
        resp = await client.get(url, timeout=8.0)
    except httpx.HTTPError as exc:
        return RegistryMetadata(
            name=name,
            ecosystem=Ecosystem.NPM,
            exists=False,
            fetch_error=f"npm request failed: {exc}",
        )

    if resp.status_code == 404:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.NPM, exists=False)
    if resp.status_code != 200:
        return RegistryMetadata(
            name=name,
            ecosystem=Ecosystem.NPM,
            exists=False,
            fetch_error=f"npm returned HTTP {resp.status_code}",
        )

    data = resp.json()
    dist_tags = data.get("dist-tags") or {}
    latest_ver = dist_tags.get("latest")
    versions = data.get("versions") or {}
    latest_meta = versions.get(latest_ver, {}) if latest_ver else {}

    time_map = data.get("time") or {}
    created_dt = _parse_iso_dt(time_map.get("created"))
    age_days: int | None = None
    if created_dt is not None:
        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(tzinfo=UTC)
        age_days = max(0, (datetime.now(UTC) - created_dt).days)

    repo = latest_meta.get("repository") or data.get("repository")
    repo_url: str | None = None
    if isinstance(repo, dict):
        repo_url = repo.get("url")
    elif isinstance(repo, str):
        repo_url = repo
    if repo_url:
        repo_url = repo_url.replace("git+", "").removesuffix(".git")

    scripts = latest_meta.get("scripts") or {}
    install_scripts = {
        k: str(v)
        for k, v in scripts.items()
        if k in {"preinstall", "install", "postinstall", "prepare"} and isinstance(v, str)
    }

    weekly_dl: int | None = None
    try:
        dl_resp = await client.get(
            f"https://api.npmjs.org/downloads/point/last-week/{encoded}", timeout=5.0
        )
        if dl_resp.status_code == 200:
            weekly_dl = dl_resp.json().get("downloads")
    except httpx.HTTPError:
        pass

    author = latest_meta.get("author")
    author_name = author.get("name") if isinstance(author, dict) else (str(author) if author else None)

    return RegistryMetadata(
        name=name,
        ecosystem=Ecosystem.NPM,
        exists=True,
        created_at=created_dt.date().isoformat() if created_dt else None,
        age_days=age_days,
        release_count=len(versions),
        latest_version=latest_ver,
        author=author_name,
        repository_url=repo_url,
        weekly_downloads=weekly_dl,
        install_scripts=install_scripts,
    )
