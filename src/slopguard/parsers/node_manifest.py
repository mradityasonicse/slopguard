"""Parsers for Node/TypeScript manifests (package.json, package-lock.json) & imports."""

from __future__ import annotations

import json
import re
from pathlib import Path

from slopguard.corpus import NODE_BUILTINS
from slopguard.models import Ecosystem, PackageRef

_SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", ".venv"}
_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*|import\s*\(\s*)["']([^"']+)["']"""
)


def _canonical_npm_spec(raw_spec: str) -> str | None:
    s = raw_spec.strip()
    if not s or s.startswith((".", "/", "node:", "http://", "https://", "virtual:", "@/", "~/")):
        return None
    if s.startswith("@"):
        parts = s.split("/")
        if len(parts) < 2:
            return None
        return f"{parts[0]}/{parts[1]}"
    return s.split("/", 1)[0]


def parse_package_json_text(text: str, source: str = "package.json") -> list[PackageRef]:
    refs: list[PackageRef] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return refs
    if not isinstance(data, dict):
        return refs

    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(section, {})
        if not isinstance(block, dict):
            continue
        for pkg_name, ver in block.items():
            refs.append(
                PackageRef(
                    name=str(pkg_name).strip(),
                    ecosystem=Ecosystem.NPM,
                    source=f"{source} ({section})",
                    spec=str(ver),
                )
            )
    return refs


def parse_js_ts_imports(text: str, source: str) -> list[PackageRef]:
    refs: list[PackageRef] = []
    seen: set[str] = set()
    for m in _IMPORT_RE.finditer(text):
        pkg = _canonical_npm_spec(m.group(1))
        if not pkg or pkg in NODE_BUILTINS or pkg in seen:
            continue
        seen.add(pkg)
        lineno = text.count("\n", 0, m.start()) + 1
        refs.append(
            PackageRef(
                name=pkg,
                ecosystem=Ecosystem.NPM,
                source=source,
                spec="",
                line=lineno,
            )
        )
    return refs


def parse_node_project(root: Path, include_ast_imports: bool = True) -> list[PackageRef]:
    refs: list[PackageRef] = []
    if not root.exists():
        return refs

    for path in sorted(root.rglob("package.json")):
        if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
            continue
        rel = str(path.relative_to(root))
        refs.extend(parse_package_json_text(path.read_text(encoding="utf-8", errors="ignore"), rel))

    if include_ast_imports:
        declared = {r.name for r in refs}
        for ext in ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs"):
            for path in sorted(root.rglob(ext)):
                if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
                    continue
                rel = str(path.relative_to(root))
                for imp in parse_js_ts_imports(
                    path.read_text(encoding="utf-8", errors="ignore"), rel
                ):
                    if imp.name not in declared:
                        refs.append(imp)
    return refs
