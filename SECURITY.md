# Security Policy

## Reporting a Vulnerability
If you discover a security flaw in SlopGuard (for example, a parser bypass, SSRF vector, or unsafe archive handling during sdist inspection), please report it privately to **mradityasoni.cse@gmail.com**.

## Security Guarantees
- **Zero Code Execution:** SlopGuard never runs `pip install`, `npm install`, `eval()`, or `exec()` on inspected packages.
- **Safe AST Inspection:** `setup.py` files extracted from PyPI source tarballs are read in memory (strictly size-capped at 2 MB archive / 256 KB file) and parsed exclusively with Python's `ast.parse()`.
- **Minimal Network Surface:** Only public package metadata endpoints on `pypi.org`, `registry.npmjs.org`, and `api.npmjs.org` are queried.
