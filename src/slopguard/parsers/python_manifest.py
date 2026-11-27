"""Parsers for Python manifests (requirements.txt, pyproject.toml, uv.lock) & AST imports."""

from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from slopguard.corpus import PYTHON_IMPORT_ALIASES
from slopguard.models import Ecosystem, PackageRef

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tox"}


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def parse_requirements_text(text: str, source: str = "requirements.txt") -> list[PackageRef]:
    refs: list[PackageRef] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Strip inline comment
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if line.startswith(("http://", "https://", "git+", "file:", "./", "../")):
            continue
        try:
            req = Requirement(line)
            refs.append(
                PackageRef(
                    name=normalize_pypi_name(req.name),
                    ecosystem=Ecosystem.PYPI,
                    source=source,
                    spec=str(req.specifier) or "",
                    line=lineno,
                )
            )
        except InvalidRequirement:
            m = re.match(r"^([A-Za-z0-9._-]+)", line)
            if m:
                refs.append(
                    PackageRef(
                        name=normalize_pypi_name(m.group(1)),
                        ecosystem=Ecosystem.PYPI,
                        source=source,
                        spec="",
                        line=lineno,
                    )
                )
    return refs


def parse_pyproject_text(text: str, source: str = "pyproject.toml") -> list[PackageRef]:
    refs: list[PackageRef] = []
    data = tomllib.loads(text)
    project = data.get("project", {})
    raw_reqs: list[str] = []
    if isinstance(project, dict):
        deps = project.get("dependencies", [])
        if isinstance(deps, list):
            raw_reqs.extend(str(d) for d in deps)
        opt = project.get("optional-dependencies", {})
        if isinstance(opt, dict):
            for group_deps in opt.values():
                if isinstance(group_deps, list):
                    raw_reqs.extend(str(d) for d in group_deps)

    dep_groups = data.get("dependency-groups", {})
    if isinstance(dep_groups, dict):
        for group_deps in dep_groups.values():
            if isinstance(group_deps, list):
                raw_reqs.extend(str(d) for d in group_deps if isinstance(d, str))

    # Poetry support
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for k, v in poetry_deps.items():
            if str(k).lower() == "python":
                continue
            spec = v if isinstance(v, str) else ""
            refs.append(
                PackageRef(
                    name=normalize_pypi_name(str(k)),
                    ecosystem=Ecosystem.PYPI,
                    source=source,
                    spec=spec,
                )
            )

    for raw in raw_reqs:
        try:
            req = Requirement(raw)
            refs.append(
                PackageRef(
                    name=normalize_pypi_name(req.name),
                    ecosystem=Ecosystem.PYPI,
                    source=source,
                    spec=str(req.specifier) or "",
                )
            )
        except InvalidRequirement:
            continue
    return refs


def parse_uv_lock_text(text: str, source: str = "uv.lock") -> list[PackageRef]:
    data = tomllib.loads(text)
    refs: list[PackageRef] = []
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        src = pkg.get("source", {})
        if isinstance(src, dict) and src.get("editable") == ".":
            continue
        name = pkg.get("name")
        version = pkg.get("version", "")
        if name:
            refs.append(
                PackageRef(
                    name=normalize_pypi_name(str(name)),
                    ecosystem=Ecosystem.PYPI,
                    source=source,
                    spec=f"=={version}" if version else "",
                )
            )
    return refs


def _discover_local_python_modules(root: Path) -> set[str]:
    local: set[str] = set()
    for p in root.rglob("*"):
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if p.is_file() and p.suffix == ".py":
            local.add(p.stem.lower())
        elif p.is_dir() and (p / "__init__.py").exists():
            local.add(p.name.lower())
    # Also add src/<pkg> directories
    src_dir = root / "src"
    if src_dir.is_dir():
        for child in src_dir.iterdir():
            if child.is_dir():
                local.add(child.name.lower())
    return local


def parse_python_imports(text: str, source: str, local_modules: set[str] | None = None) -> list[PackageRef]:
    refs: list[PackageRef] = []
    try:
        tree = ast.parse(text, filename=source)
    except SyntaxError:
        return refs

    stdlib = sys.stdlib_module_names
    local = local_modules or set()
    seen: set[str] = set()

    for node in ast.walk(tree):
        top_mod: str | None = None
        lineno: int | None = getattr(node, "lineno", None)
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_mod = alias.name.split(".", 1)[0]
                _maybe_add_import(top_mod, lineno, source, stdlib, local, seen, refs)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            if node.module:
                top_mod = node.module.split(".", 1)[0]
                _maybe_add_import(top_mod, lineno, source, stdlib, local, seen, refs)
    return refs


def _maybe_add_import(
    top_mod: str,
    lineno: int | None,
    source: str,
    stdlib: frozenset[str],
    local: set[str],
    seen: set[str],
    refs: list[PackageRef],
) -> None:
    low = top_mod.lower()
    if low in stdlib or low in local or low.startswith("_"):
        return
    dist = PYTHON_IMPORT_ALIASES.get(low, normalize_pypi_name(top_mod))
    if dist not in seen:
        seen.add(dist)
        refs.append(
            PackageRef(
                name=dist,
                ecosystem=Ecosystem.PYPI,
                source=source,
                spec="",
                line=lineno,
            )
        )


def parse_python_project(root: Path, include_ast_imports: bool = True) -> list[PackageRef]:
    refs: list[PackageRef] = []
    if not root.exists():
        return refs

    for path in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
            continue
        rel = str(path.relative_to(root))
        fname = path.name.lower()
        if fname.startswith("requirements") and fname.endswith(".txt"):
            refs.extend(parse_requirements_text(path.read_text(encoding="utf-8", errors="ignore"), rel))
        elif fname == "pyproject.toml":
            refs.extend(parse_pyproject_text(path.read_text(encoding="utf-8", errors="ignore"), rel))
        elif fname == "uv.lock":
            refs.extend(parse_uv_lock_text(path.read_text(encoding="utf-8", errors="ignore"), rel))

    if include_ast_imports:
        local_mods = _discover_local_python_modules(root)
        # Do not duplicate packages already declared in manifests unless they are unique
        declared = {r.name for r in refs}
        for path in sorted(root.rglob("*.py")):
            if any(part in _SKIP_DIRS for part in path.parts) or not path.is_file():
                continue
            rel = str(path.relative_to(root))
            for imp in parse_python_imports(
                path.read_text(encoding="utf-8", errors="ignore"), rel, local_mods
            ):
                if imp.name not in declared:
                    refs.append(imp)
    return refs
