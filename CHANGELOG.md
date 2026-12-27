# Changelog

All notable changes to SlopGuard are documented in this file.

## [0.1.0] - 2026-12-08

### Added
- Pre-install slopsquatting and typosquatting defense across **PyPI** and **npm**.
- Manifest & AST parsers for `requirements*.txt`, `pyproject.toml`, `uv.lock`, `package.json`, `git diff`, and Python/JS/TS imports.
- 6-signal deterministic risk engine (`0–100`) with `ALLOW` / `BLOCK` policy gate and safe `setup.py` `ast.parse()` + npm install-hook inspection.
- Local SQLite TTL cache (`~/.cache/slopguard/cache.db`) with serverless fallback.
- CLI (`check`, `verify`, `diff`, `install`, `ui`, `mcp`), **SARIF** output, FastAPI + React web console, and stdio MCP server for AI coding agents.
- GitHub Action (`action.yml`), `.pre-commit-hooks.yaml`, `Dockerfile`, and `docker-compose.yml`.

### Hardening (Unreleased)
- Added least-privilege `permissions: contents: read` GitHub Actions CI (`ci.yml`), tag release workflow (`release.yml`), locked `uv.lock`, `CONTRIBUTING.md`, and `CHANGELOG.md`.
