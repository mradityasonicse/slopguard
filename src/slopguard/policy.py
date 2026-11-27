"""Policy loader for .slopguard.toml."""

from __future__ import annotations

import tomllib
from pathlib import Path

from slopguard.models import PolicyConfig, Severity


def load_policy(root: Path | None = None, fail_on_override: str | None = None) -> PolicyConfig:
    cfg = PolicyConfig()
    search_root = root or Path.cwd()
    policy_file = search_root / ".slopguard.toml"
    if policy_file.is_file():
        data = tomllib.loads(policy_file.read_text(encoding="utf-8"))
        pol = data.get("policy", {})
        if isinstance(pol, dict):
            if "fail_on" in pol:
                cfg.fail_on = _parse_severity(str(pol["fail_on"]), cfg.fail_on)
            if "min_age_days" in pol:
                cfg.min_age_days = max(1, int(pol["min_age_days"]))
            if "min_npm_weekly_downloads" in pol:
                cfg.min_npm_weekly_downloads = max(0, int(pol["min_npm_weekly_downloads"]))
            if "cache_ttl_seconds" in pol:
                cfg.cache_ttl_seconds = max(0, int(pol["cache_ttl_seconds"]))
            if "inspect_sdist" in pol:
                cfg.inspect_sdist = bool(pol["inspect_sdist"])
        allow = data.get("allowlist", {})
        if isinstance(allow, dict):
            cfg.allow_pypi = {str(x).strip().lower() for x in allow.get("pypi", [])}
            cfg.allow_npm = {str(x).strip().lower() for x in allow.get("npm", [])}

    if fail_on_override:
        cfg.fail_on = _parse_severity(fail_on_override, cfg.fail_on)
    return cfg


def _parse_severity(value: str, default: Severity) -> Severity:
    val = value.strip().lower()
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        if sev.value == val:
            return sev
    return default
