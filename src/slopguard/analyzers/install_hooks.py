"""Safe static AST inspection for PyPI setup.py and npm lifecycle scripts."""

from __future__ import annotations

import ast
import re

from slopguard.models import HookFinding

_PY_SUSPICIOUS_IMPORTS: dict[str, tuple[str, int]] = {
    "subprocess": ("Process execution module imported in setup.py", 28),
    "socket": ("Raw network socket imported in setup.py", 30),
    "urllib": ("Network download module imported in setup.py", 24),
    "requests": ("HTTP client imported in setup.py", 24),
    "httpx": ("HTTP client imported in setup.py", 24),
    "base64": ("Base64 decoding imported in setup.py", 20),
    "ctypes": ("Native FFI/ctypes imported in setup.py", 26),
    "winreg": ("Windows registry access imported in setup.py", 30),
}

_PY_DANGEROUS_CALLS: dict[str, tuple[str, int]] = {
    "os.system": ("Shell command execution via os.system", 40),
    "os.popen": ("Shell command execution via os.popen", 40),
    "subprocess.run": ("Subprocess execution in setup.py", 38),
    "subprocess.Popen": ("Subprocess Popen execution in setup.py", 38),
    "subprocess.check_output": ("Subprocess execution in setup.py", 38),
    "subprocess.call": ("Subprocess execution in setup.py", 38),
    "eval": ("Dynamic eval() call in setup.py", 40),
    "exec": ("Dynamic exec() call in setup.py", 40),
    "compile": ("Dynamic compile() call in setup.py", 28),
    "__import__": ("Dynamic __import__() call in setup.py", 25),
    "urllib.request.urlopen": ("Remote URL fetch during setup.py", 36),
    "urllib.request.urlretrieve": ("Remote file download during setup.py", 38),
    "requests.get": ("Outbound HTTP GET during setup.py", 35),
    "requests.post": ("Outbound HTTP POST during setup.py", 40),
    "base64.b64decode": ("Base64 payload decoding in setup.py", 30),
}

_NPM_PATTERNS: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(r"\b(curl|wget|Invoke-WebRequest|iwr)\b", re.IGNORECASE), "Remote payload download in npm hook", 40),
    (re.compile(r"\b(powershell|pwsh|cmd\.exe|bash\s+-c|sh\s+-c)\b", re.IGNORECASE), "Shell interpreter invocation in npm hook", 38),
    (re.compile(r"\bnode\s+-e\b|\bpython3?\s+-c\b", re.IGNORECASE), "Inline code execution in npm lifecycle hook", 35),
    (re.compile(r"base64|eval\s*\(|Function\s*\(", re.IGNORECASE), "Obfuscated/eval execution in npm hook", 36),
    (re.compile(r"https?://", re.IGNORECASE), "Hardcoded external URL in npm lifecycle hook", 22),
    (re.compile(r"\b(env|printenv|\.aws|\.ssh|\.npmrc)\b", re.IGNORECASE), "Credential/environment path reference in npm hook", 35),
]


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def inspect_setup_py(source_text: str, filename: str = "setup.py") -> list[HookFinding]:
    """Safely AST-parse setup.py without executing any code."""
    findings: list[HookFinding] = []
    if not source_text.strip():
        return findings

    try:
        tree = ast.parse(source_text, filename=filename)
    except SyntaxError:
        findings.append(
            HookFinding(
                file=filename,
                line=1,
                category="SyntaxError / obfuscated setup.py",
                snippet=source_text.splitlines()[0][:120],
                weight=25,
            )
        )
        return findings

    lines = source_text.splitlines()

    def get_line(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:140]
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in _PY_SUSPICIOUS_IMPORTS:
                    cat, wt = _PY_SUSPICIOUS_IMPORTS[top]
                    findings.append(HookFinding(filename, node.lineno, cat, get_line(node.lineno), wt))
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in _PY_SUSPICIOUS_IMPORTS:
                cat, wt = _PY_SUSPICIOUS_IMPORTS[top]
                findings.append(HookFinding(filename, node.lineno, cat, get_line(node.lineno), wt))
        elif isinstance(node, ast.Call):
            fn = _dotted_name(node.func)
            if fn and fn in _PY_DANGEROUS_CALLS:
                cat, wt = _PY_DANGEROUS_CALLS[fn]
                findings.append(HookFinding(filename, node.lineno, cat, get_line(node.lineno), wt))
            # Check cmdclass kwarg inside setup(...)
            if fn in {"setup", "setuptools.setup"}:
                for kw in node.keywords:
                    if kw.arg == "cmdclass":
                        findings.append(
                            HookFinding(
                                filename,
                                kw.lineno,
                                "Custom cmdclass install hook override in setup()",
                                get_line(kw.lineno),
                                28,
                            )
                        )
        elif isinstance(node, ast.Attribute):
            dn = _dotted_name(node)
            if dn == "os.environ":
                findings.append(
                    HookFinding(
                        filename,
                        node.lineno,
                        "Environment variable inspection (os.environ) in setup.py",
                        get_line(node.lineno),
                        28,
                    )
                )

    return _dedupe_findings(findings)


def inspect_npm_scripts(scripts: dict[str, str], filename: str = "package.json") -> list[HookFinding]:
    """Inspect npm preinstall/install/postinstall lifecycle hooks."""
    findings: list[HookFinding] = []
    for hook_name in ("preinstall", "install", "postinstall", "prepare"):
        cmd = scripts.get(hook_name)
        if not cmd or not isinstance(cmd, str):
            continue
        matched = False
        for pattern, category, weight in _NPM_PATTERNS:
            if pattern.search(cmd):
                matched = True
                findings.append(
                    HookFinding(
                        file=f"{filename}:{hook_name}",
                        line=1,
                        category=category,
                        snippet=cmd.strip()[:140],
                        weight=weight,
                    )
                )
        if not matched and hook_name in {"preinstall", "install", "postinstall"}:
            findings.append(
                HookFinding(
                    file=f"{filename}:{hook_name}",
                    line=1,
                    category=f"Lifecycle {hook_name} script executes on install",
                    snippet=cmd.strip()[:140],
                    weight=15,
                )
            )
    return _dedupe_findings(findings)


def _dedupe_findings(findings: list[HookFinding]) -> list[HookFinding]:
    seen: set[tuple[str, int, str]] = set()
    out: list[HookFinding] = []
    for f in findings:
        key = (f.file, f.line, f.category)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
