"""Deterministic 6-signal risk scoring engine (0-100)."""

from __future__ import annotations

from slopguard.analyzers.install_hooks import inspect_npm_scripts
from slopguard.analyzers.typosquat import check_cross_ecosystem, find_typosquat_match
from slopguard.corpus import TOP_NPM_PACKAGES, TOP_PYPI_PACKAGES
from slopguard.models import (
    Ecosystem,
    HookFinding,
    PackageRef,
    PackageReport,
    PolicyConfig,
    RegistryMetadata,
    ScanSummary,
    Severity,
    SignalHit,
)


def _severity_for_score(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 55:
        return Severity.HIGH
    if score >= 25:
        return Severity.MEDIUM
    if score >= 10:
        return Severity.LOW
    return Severity.SAFE


def score_package(
    ref: PackageRef,
    meta: RegistryMetadata,
    policy: PolicyConfig,
) -> PackageReport:
    if policy.is_allowlisted(ref.ecosystem, ref.name):
        return PackageReport(
            name=ref.name,
            ecosystem=ref.ecosystem,
            source=ref.source,
            spec=ref.spec,
            score=0,
            severity=Severity.SAFE,
            blocked=False,
            signals=[SignalHit("ALLOWLIST", "Explicitly allowlisted", 0, "Allowed by .slopguard.toml")],
            age_days=meta.age_days,
            weekly_downloads=meta.weekly_downloads,
            repository_url=meta.repository_url,
            latest_version=meta.latest_version,
            allowlisted=True,
        )

    signals: list[SignalHit] = []
    hook_findings: list[HookFinding] = list(meta.sdist_findings)
    typosquat_target: str | None = None

    if meta.fetch_error and not meta.exists:
        return PackageReport(
            name=ref.name,
            ecosystem=ref.ecosystem,
            source=ref.source,
            spec=ref.spec,
            score=45,
            severity=Severity.MEDIUM,
            blocked=Severity.MEDIUM.rank >= policy.fail_on.rank,
            signals=[SignalHit("REGISTRY_ERR", "Registry lookup error", 45, meta.fetch_error)],
        )

    # Signal 1: Phantom 404 (unclaimed hallucinated name)
    if not meta.exists:
        signals.append(
            SignalHit(
                "PHANTOM_404",
                "Package does not exist in registry",
                100,
                f"{ref.name} returned 404 on {ref.ecosystem.value} — prime slopsquatting target.",
            )
        )
        typo = find_typosquat_match(ref.name, ref.ecosystem)
        if typo:
            typosquat_target = typo[0]
            signals.append(SignalHit("TYPOSQUAT_PHANTOM", "Likely hallucinated lookalike", 0, typo[2]))
        cross = check_cross_ecosystem(ref.name, ref.ecosystem)
        if cross:
            signals.append(SignalHit("CROSS_ECOSYSTEM", "Cross-ecosystem name borrowing", 0, cross))

        return PackageReport(
            name=ref.name,
            ecosystem=ref.ecosystem,
            source=ref.source,
            spec=ref.spec,
            score=100,
            severity=Severity.CRITICAL,
            blocked=True,
            signals=signals,
            typosquat_target=typosquat_target,
        )

    # Signal 2: Package Age
    if meta.age_days is not None:
        if meta.age_days < 14:
            signals.append(
                SignalHit(
                    "AGE_VERY_NEW",
                    "Brand-new package (<14 days)",
                    35,
                    f"First published {meta.age_days} day(s) ago ({meta.created_at or 'unknown'}).",
                )
            )
        elif meta.age_days < policy.min_age_days:
            signals.append(
                SignalHit(
                    "AGE_NEW",
                    f"Newly registered (<{policy.min_age_days} days)",
                    22,
                    f"First published {meta.age_days} day(s) ago.",
                )
            )

    # Signal 3: Install Hooks (PyPI setup.py AST + npm lifecycle scripts)
    if ref.ecosystem == Ecosystem.NPM and meta.install_scripts:
        hook_findings.extend(inspect_npm_scripts(meta.install_scripts))

    if hook_findings:
        max_hook_weight = min(45, max(h.weight for h in hook_findings) + (5 if len(hook_findings) > 1 else 0))
        # Established top corpus packages with clean lifecycle build hooks shouldn't falsely block alone
        is_top = ref.name.lower() in (
            TOP_PYPI_PACKAGES if ref.ecosystem == Ecosystem.PYPI else TOP_NPM_PACKAGES
        )
        if is_top and (meta.age_days is None or meta.age_days >= 180):
            max_hook_weight = min(max_hook_weight, 10)
        signals.append(
            SignalHit(
                "INSTALL_HOOK",
                f"Suspicious install-time hook ({len(hook_findings)} finding(s))",
                max_hook_weight,
                "; ".join(f"{h.file}:{h.line} {h.category}" for h in hook_findings[:3]),
            )
        )

    # Signal 4: Typosquatting against top corpus
    typo = find_typosquat_match(ref.name, ref.ecosystem)
    if typo:
        typosquat_target = typo[0]
        weight = 32 if typo[1] == 1 else 22
        signals.append(SignalHit("TYPOSQUAT", "Typosquatting similarity", weight, typo[2]))

    # Signal 5: Cross-ecosystem borrowing
    cross = check_cross_ecosystem(ref.name, ref.ecosystem)
    if cross:
        signals.append(SignalHit("CROSS_ECOSYSTEM", "Cross-ecosystem name borrowing", 20, cross))

    # Signal 6: Provenance & Adoption Volume
    prov_weight = 0
    prov_notes: list[str] = []
    is_established = meta.age_days is not None and meta.age_days >= 365
    if not meta.repository_url and not is_established:
        prov_weight += 10
        prov_notes.append("no source repository URL")
    if meta.release_count <= 1 and (meta.age_days is None or meta.age_days < 90):
        prov_weight += 10
        prov_notes.append(f"only {meta.release_count} release")
    if (
        ref.ecosystem == Ecosystem.NPM
        and meta.weekly_downloads is not None
        and meta.weekly_downloads < policy.min_npm_weekly_downloads
        and not is_established
    ):
        prov_weight += 12
        prov_notes.append(f"low weekly downloads ({meta.weekly_downloads})")
    if not meta.has_wheel and ref.ecosystem == Ecosystem.PYPI and not is_established:
        prov_weight += 8
        prov_notes.append("source-only sdist (no wheel)")

    if prov_weight > 0:
        signals.append(
            SignalHit(
                "PROVENANCE",
                "Weak package provenance / adoption",
                min(20, prov_weight),
                ", ".join(prov_notes),
            )
        )

    total = min(100, sum(s.weight for s in signals))
    sev = _severity_for_score(total)
    blocked = sev.rank >= policy.fail_on.rank

    return PackageReport(
        name=ref.name,
        ecosystem=ref.ecosystem,
        source=ref.source,
        spec=ref.spec,
        score=total,
        severity=sev,
        blocked=blocked,
        signals=signals,
        hook_findings=hook_findings,
        typosquat_target=typosquat_target,
        age_days=meta.age_days,
        weekly_downloads=meta.weekly_downloads,
        repository_url=meta.repository_url,
        latest_version=meta.latest_version,
    )


def summarize_reports(target: str, reports: list[PackageReport], fail_on: Severity) -> ScanSummary:
    counts = {s: 0 for s in Severity}
    for r in reports:
        counts[r.severity] += 1
    blocked = any(r.blocked for r in reports)
    return ScanSummary(
        target=target,
        total_packages=len(reports),
        critical_count=counts[Severity.CRITICAL],
        high_count=counts[Severity.HIGH],
        medium_count=counts[Severity.MEDIUM],
        low_count=counts[Severity.LOW],
        safe_count=counts[Severity.SAFE],
        blocked=blocked,
        fail_on=fail_on,
        reports=sorted(reports, key=lambda r: (-r.score, r.name)),
    )
