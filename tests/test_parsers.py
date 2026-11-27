"""Tests for Python, Node/TS, and git diff dependency parsers."""

import textwrap
from pathlib import Path

from slopguard.models import Ecosystem
from slopguard.parsers.git_diff import parse_git_diff
from slopguard.parsers.node_manifest import parse_js_ts_imports, parse_package_json_text
from slopguard.parsers.python_manifest import (
    parse_pyproject_text,
    parse_python_imports,
    parse_python_project,
    parse_requirements_text,
    parse_uv_lock_text,
)


def test_parse_requirements_text() -> None:
    req = """
    # comment
    requests>=2.32.0
    pydantic_core==2.20.0 # inline comment
    -r base.txt
    git+https://github.com/example/repo.git
    fastapi-jwt-guard
    """
    refs = parse_requirements_text(req)
    names = [r.name for r in refs]
    assert names == ["requests", "pydantic-core", "fastapi-jwt-guard"]


def test_parse_pyproject_and_uv_lock() -> None:
    pyp = """
    [project]
    name = "demo"
    dependencies = ["httpx>=0.27", "PyYAML>=6.0"]

    [project.optional-dependencies]
    dev = ["pytest>=8.0"]
    """
    refs = parse_pyproject_text(pyp)
    assert [r.name for r in refs] == ["httpx", "pyyaml", "pytest"]

    lock = """
    [[package]]
    name = "demo"
    version = "0.1.0"
    source = { editable = "." }

    [[package]]
    name = "rich"
    version = "13.9.0"
    """
    lock_refs = parse_uv_lock_text(lock)
    assert [r.name for r in lock_refs] == ["rich"]
    assert lock_refs[0].spec == "==13.9.0"


def test_parse_python_imports_skips_stdlib_and_local() -> None:
    code = textwrap.dedent("""
        import os
        import json
        from pathlib import Path
        import yaml
        from PIL import Image
        import my_local_mod
        import fastapi_phantom_helper
    """)
    refs = parse_python_imports(code, "app.py", local_modules={"my_local_mod"})
    assert [r.name for r in refs] == ["pyyaml", "pillow", "fastapi-phantom-helper"]


def test_parse_package_json_and_ts_imports() -> None:
    pkg = """
    {
      "name": "app",
      "dependencies": { "react": "^19.0.0", "@radix-ui/react-dialog": "^1.0.0" },
      "devDependencies": { "vite": "^6.0.0" }
    }
    """
    refs = parse_package_json_text(pkg)
    assert [(r.name, r.ecosystem) for r in refs] == [
        ("react", Ecosystem.NPM),
        ("@radix-ui/react-dialog", Ecosystem.NPM),
        ("vite", Ecosystem.NPM),
    ]

    ts_code = """
    import fs from "node:fs";
    import path from "path";
    import { z } from "zod";
    import Dialog from "@radix-ui/react-dialog/dist";
    import local from "./local";
    const x = require("chalk-fake-slop");
    """
    imp_refs = parse_js_ts_imports(ts_code, "index.ts")
    assert [r.name for r in imp_refs] == ["zod", "@radix-ui/react-dialog", "chalk-fake-slop"]


def test_parse_git_diff() -> None:
    diff = """diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,1 +1,2 @@
 requests==2.32.0
+reqeusts==2.32.0
diff --git a/src/index.ts b/src/index.ts
+++ b/src/index.ts
+import { x } from "zod-phantom-ai";
"""
    refs = parse_git_diff(diff)
    assert {(r.ecosystem, r.name) for r in refs} == {
        (Ecosystem.PYPI, "reqeusts"),
        (Ecosystem.NPM, "zod-phantom-ai"),
    }


def test_parse_python_project_discovers_all(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("httpx>=0.27\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("import httpx\nimport fake_slop_pkg\n", encoding="utf-8")
    refs = parse_python_project(tmp_path, include_ast_imports=True)
    assert [r.name for r in refs] == ["httpx", "fake-slop-pkg"]
