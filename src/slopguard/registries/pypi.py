"""Async PyPI JSON client with safe in-memory sdist setup.py inspection."""

from __future__ import annotations

import io
import tarfile
from datetime import UTC, datetime

import httpx

from slopguard.analyzers.install_hooks import inspect_setup_py
from slopguard.models import Ecosystem, HookFinding, RegistryMetadata

_MAX_SDIST_BYTES = 2 * 1024 * 1024  # 2 MB cap for safe sdist inspection
_MAX_SETUP_PY_BYTES = 256 * 1024


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _extract_repo_url(info: dict) -> str | None:
    urls = info.get("project_urls") or {}
    if isinstance(urls, dict):
        for key in ("Source", "Repository", "GitHub", "Homepage", "Code"):
            for k, v in urls.items():
                if key.lower() in str(k).lower() and isinstance(v, str) and v.startswith("http"):
                    return v
    home = info.get("home_page")
    if isinstance(home, str) and home.startswith("http"):
        return home
    return None


def _inspect_sdist_tar_bytes(raw_bytes: bytes) -> list[HookFinding]:
    findings: list[HookFinding] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if member.name.endswith("/setup.py") or member.name == "setup.py":
                    if member.size > _MAX_SETUP_PY_BYTES:
                        continue
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        text = extracted.read().decode("utf-8", errors="ignore")
                        findings.extend(inspect_setup_py(text, filename="setup.py"))
                    break
    except (tarfile.TarError, EOFError, OSError):
        return findings
    return findings


async def fetch_pypi_metadata(
    name: str,
    client: httpx.AsyncClient,
    inspect_sdist: bool = True,
) -> RegistryMetadata:
    url = f"https://pypi.org/pypi/{name}/json"
    try:
        resp = await client.get(url, timeout=8.0)
    except httpx.HTTPError as exc:
        return RegistryMetadata(
            name=name,
            ecosystem=Ecosystem.PYPI,
            exists=False,
            fetch_error=f"PyPI request failed: {exc}",
        )

    if resp.status_code == 404:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.PYPI, exists=False)
    if resp.status_code != 200:
        return RegistryMetadata(
            name=name,
            ecosystem=Ecosystem.PYPI,
            exists=False,
            fetch_error=f"PyPI returned HTTP {resp.status_code}",
        )

    data = resp.json()
    info = data.get("info") or {}
    releases = data.get("releases") or {}
    urls = data.get("urls") or []

    earliest: datetime | None = None
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for f in files:
            dt = _parse_iso_dt(f.get("upload_time_iso_8601") or f.get("upload_time"))
            if dt and (earliest is None or dt < earliest):
                earliest = dt

    now = datetime.now(UTC)
    age_days: int | None = None
    if earliest is not None:
        if earliest.tzinfo is None:
            earliest = earliest.replace(tzinfo=UTC)
        age_days = max(0, (now - earliest).days)

    has_wheel = any(f.get("packagetype") == "bdist_wheel" for f in urls if isinstance(f, dict))
    sdist_url = next(
        (
            f.get("url")
            for f in urls
            if isinstance(f, dict)
            and f.get("packagetype") == "sdist"
            and isinstance(f.get("size"), int)
            and f["size"] <= _MAX_SDIST_BYTES
        ),
        None,
    )

    sdist_findings: list[HookFinding] = []
    if inspect_sdist and sdist_url and (not has_wheel or (age_days is not None and age_days < 90)):
        try:
            sdist_resp = await client.get(sdist_url, timeout=8.0)
            if sdist_resp.status_code == 200 and len(sdist_resp.content) <= _MAX_SDIST_BYTES:
                sdist_findings = _inspect_sdist_tar_bytes(sdist_resp.content)
        except httpx.HTTPError:
            pass

    return RegistryMetadata(
        name=name,
        ecosystem=Ecosystem.PYPI,
        exists=True,
        created_at=earliest.date().isoformat() if earliest else None,
        age_days=age_days,
        release_count=len(releases),
        latest_version=info.get("version"),
        author=info.get("author") or info.get("maintainer"),
        repository_url=_extract_repo_url(info),
        has_wheel=has_wheel,
        sdist_findings=sdist_findings,
    )
