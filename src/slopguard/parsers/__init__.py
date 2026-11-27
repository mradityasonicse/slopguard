"""Dependency and source import parsers for Python, Node/TS, and git diffs."""

from slopguard.parsers.git_diff import parse_git_diff
from slopguard.parsers.node_manifest import parse_node_project
from slopguard.parsers.python_manifest import parse_python_project

__all__ = ["parse_git_diff", "parse_node_project", "parse_python_project"]
