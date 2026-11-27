"""SARIF v2.1.0 reporter for GitHub Code Scanning integration."""

from __future__ import annotations

import json
from typing import Any

from slopguard import __version__
from slopguard.models import ScanSummary, Severity


def _sarif_level(sev: Severity) -> str:
    if sev in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def to_sarif(summary: ScanSummary) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for r in summary.reports:
        if r.score == 0 and not r.signals:
            continue
        for sig in r.signals:
            if sig.code == "ALLOWLIST":
                continue
            rule_id = f"SLOPGUARD-{sig.code}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": sig.title,
                    "shortDescription": {"text": sig.title},
                    "defaultConfiguration": {"level": _sarif_level(r.severity)},
                }
            uri = r.source.split(" (", 1)[0].removeprefix("diff:")
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _sarif_level(r.severity),
                    "message": {
                        "text": f"[{r.ecosystem.value}] {r.name} (risk {r.score}/100): {sig.detail}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri or "requirements.txt"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SlopGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/mradityasonicse/slopguard",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def to_sarif_json(summary: ScanSummary) -> str:
    return json.dumps(to_sarif(summary), indent=2)
