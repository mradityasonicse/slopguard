"""Analyzers for install hooks, typosquatting, and deterministic risk scoring."""

from slopguard.analyzers.install_hooks import inspect_npm_scripts, inspect_setup_py
from slopguard.analyzers.scorer import score_package, summarize_reports
from slopguard.analyzers.typosquat import check_cross_ecosystem, find_typosquat_match

__all__ = [
    "check_cross_ecosystem",
    "find_typosquat_match",
    "inspect_npm_scripts",
    "inspect_setup_py",
    "score_package",
    "summarize_reports",
]
