"""Parse newly added dependencies from git diffs."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from slopguard.corpus import NODE_BUILTINS, PYTHON_IMPORT_ALIASES
from slopguard.models import Ecosystem, PackageRef
from slopguard.parsers.node_manifest import _canonical_npm_spec
from slopguard.parsers.python_manifest import normalize_pypi_name, parse_requirements_text

_PY_IMP_LINE = re.compile(r"^\s*(?:import|from)\s+([A-Za-z0-9_]+)")
_JS_IMP_LINE = re.compile(r"""(?:from\s+|require\s*\(\s*|import\s+)["']([^"']+)["']""")
_PKG_JSON_DEP = re.compile(r'^\s*"([@A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)"\s*:\s*"([^"]+)"')


def parse_git_diff(diff_text: str) -> list[PackageRef]:
    refs: list[PackageRef] = []
    current_file = "<diff>"
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        added = line[1:]
        fname = Path(current_file).name.lower()

        if fname.startswith("requirements") and fname.endswith(".txt"):
            refs.extend(parse_requirements_text(added, source=f"diff:{current_file}"))
        elif fname == "package.json":
            m = _PKG_JSON_DEP.match(added)
            if m:
                key, val = m.group(1), m.group(2)
                if (
                    key not in {"name", "version", "description", "main", "module", "license", "author", "type", "private"}
                    and re.search(r"[\d^*~x]|workspace:|latest", val)
                ):
                        refs.append(
                            PackageRef(
                                name=key,
                                ecosystem=Ecosystem.NPM,
                                source=f"diff:{current_file}",
                                spec=val,
                            )
                        )
        elif current_file.endswith(".py"):
            m = _PY_IMP_LINE.match(added)
            if m:
                mod = m.group(1).lower()
                if mod not in sys.stdlib_module_names and not mod.startswith("_"):
                    dist = PYTHON_IMPORT_ALIASES.get(mod, normalize_pypi_name(mod))
                    refs.append(
                        PackageRef(
                            name=dist,
                            ecosystem=Ecosystem.PYPI,
                            source=f"diff:{current_file}",
                        )
                    )
        elif current_file.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
            m = _JS_IMP_LINE.search(added)
            if m:
                pkg = _canonical_npm_spec(m.group(1))
                if pkg and pkg not in NODE_BUILTINS:
                    refs.append(
                        PackageRef(
                            name=pkg,
                            ecosystem=Ecosystem.NPM,
                            source=f"diff:{current_file}",
                        )
                    )
    return _dedupe(refs)


def get_git_diff_text(root: Path, staged: bool = False, base: str | None = None) -> str:
    cmd = ["git", "-C", str(root), "diff"]
    if staged:
        cmd.append("--cached")
    elif base:
        cmd.append(base)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "Failed to run git diff")
    return proc.stdout


def _dedupe(refs: list[PackageRef]) -> list[PackageRef]:
    seen: set[tuple[Ecosystem, str]] = set()
    out: list[PackageRef] = []
    for r in refs:
        k = (r.ecosystem, r.name.lower())
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out
