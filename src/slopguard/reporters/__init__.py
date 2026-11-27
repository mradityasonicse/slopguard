"""Output reporters for terminal and SARIF v2.1.0."""

from slopguard.reporters.console import print_scan_summary
from slopguard.reporters.sarif import to_sarif

__all__ = ["print_scan_summary", "to_sarif"]
