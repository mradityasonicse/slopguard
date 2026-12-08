<div align="center">
  <img src="docs/architecture.svg" width="100%" alt="SlopGuard Architecture">
  <h1>SlopGuard</h1>
  <p><strong>Pre-install supply-chain defense against slopsquatting and AI-hallucinated packages across PyPI, npm, and coding agents.</strong></p>

  <p>
    <a href="https://slopguard-fawn.vercel.app"><img src="https://img.shields.io/badge/Live_Console-Vercel-0ea5e9?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Console" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/MCP-Supported-10b981?style=for-the-badge" alt="MCP Supported" />
    <a href="https://github.com/mradityasonicse/slopguard/stargazers"><img src="https://img.shields.io/github/stars/mradityasonicse/slopguard?style=for-the-badge&color=2563eb" alt="GitHub Stars" /></a>
  </p>
</div>

---

## Why SlopGuard?

AI coding assistants hallucinate non-existent package names in over 20% of suggestions. Attackers harvest these recurring phantom names, register them on **PyPI** or **npm**, and embed credential-stealing payloads inside `setup.py` or `postinstall` hooks.

Traditional CVE scanners (`pip-audit`, `npm audit`, Dependabot) fail here because **a newly squatted package has zero published CVEs** at the moment an engineer or autonomous agent runs `pip install` or `npm install`.

SlopGuard intercepts dependencies **before installation** using deterministic registry signals, typosquatting distance, cross-ecosystem borrowing checks, and safe static AST inspection—without ever executing target package code.

---

## Live Security Console

<div align="center">
  <a href="https://slopguard-fawn.vercel.app">
    <img src="docs/live-console.png" width="100%" alt="SlopGuard Live Web Console" />
  </a>
</div>

---

## Architecture

```mermaid
flowchart LR
    Input["CLI / Git Diff / MCP / Web UI"] --> Parser["Manifest & AST Import Parser"]
    Parser --> Cache["SQLite Local TTL Cache"]
    Cache --> Reg["Async Registry Intel (PyPI + npm)"]
    Reg --> AST["Safe setup.py ast.parse() & postinstall Inspector"]
    AST --> Risk["6-Signal Deterministic Risk Engine (0-100)"]
    Risk --> Gate{"Policy Gate"}
    Gate -->|ALLOW| Install["Proceed to pip / uv / npm"]
    Gate -->|BLOCK| Report["SARIF / JSON / Console Verdict"]
```

---

## Quick Start (Run Anywhere in 10 Seconds)

### Option 0: Zero-Install Live Web Console (Browser)
Open **[https://slopguard-fawn.vercel.app](https://slopguard-fawn.vercel.app)** to:
- Verify `pip` / `uv` / `npm` install commands live against PyPI & npm
- Scan any public GitHub repository URL (`https://github.com/owner/repo`) or pasted `requirements.txt` / `pyproject.toml` / `package.json`
- Inspect `setup.py` ASTs & `package.json` install scripts safely in memory

### Option 1: Zero-Clone Instant Run (`uvx`)
```bash
# macOS / Linux (launch Security Console Web UI)
uvx --from git+https://github.com/mradityasonicse/slopguard.git slopguard ui --open

# Windows-safe (works even with Windows Application Control policies)
uvx --from git+https://github.com/mradityasonicse/slopguard.git python -m slopguard ui --open

# Verify an install command before running it
uvx --from git+https://github.com/mradityasonicse/slopguard.git python -m slopguard verify "pip install fastapi-jwt-guard reqeusts httpx"

# Scan any local repository
uvx --from git+https://github.com/mradityasonicse/slopguard.git python -m slopguard check .
```

### Option 2: Install via `pip`
```bash
pip install git+https://github.com/mradityasonicse/slopguard.git

slopguard check .
slopguard verify "npm install express-ai-magic lodahs zod"
slopguard diff --staged
slopguard ui --open
```

### Option 3: Docker (`docker compose up`)
```bash
docker compose up --build
# Console opens at http://127.0.0.1:8765
```

### Option 4: Connect to AI Coding Agents (MCP)
Add to your Claude Desktop, Cursor, or Antigravity MCP config:
```json
{
  "mcpServers": {
    "slopguard": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/mradityasonicse/slopguard.git", "slopguard", "mcp"]
    }
  }
}
```

---

## Key Capabilities

- **Multi-Format & AST Parsing:** Scans `requirements*.txt`, `pyproject.toml`, `uv.lock`, `package.json`, `git diff`, plus Python (`ast`) and JS/TS `import`/`require` statements.
- **6-Signal Deterministic Risk Engine (0–100):**
  1. **Phantom 404 Detection (`+100`):** Flags unclaimed hallucinated package names before attackers squat them.
  2. **Package Age (`+22` to `+35`):** Flags freshly registered packages (`<14d` / `<30d`).
  3. **Safe Install-Hook Inspection (`+15` to `+45`):** Parses PyPI `setup.py` via `ast.parse()` (never `eval`/`exec`) for `subprocess`, `os.system`, `os.environ`, `cmdclass`, and network calls; inspects npm `preinstall`/`install`/`postinstall` scripts.
  4. **Typosquatting & Homoglyphs (`+22` to `+32`):** Damerau-Levenshtein distance, delimiter collapse, and homoglyph normalization against curated PyPI & npm corpora.
  5. **Cross-Ecosystem Borrowing (`+20`):** Catches LLM confusion (e.g., requesting npm's `chalk` in PyPI).
  6. **Provenance & Volume (`+8` to `+20`):** Checks source repository URLs, release count, wheel availability, and weekly npm downloads.
- **Local SQLite TTL Cache:** Caches registry responses at `~/.cache/slopguard/cache.db` for fast repeated scans.
- **MCP Server for Coding Agents:** Run `slopguard mcp` to expose `verify_package`, `scan_workspace`, and `inspect_install_hook` over stdio JSON-RPC 2.0.
- **CI/CD & GitHub Code Scanning:** Includes `.pre-commit-hooks.yaml`, `action.yml`, `Dockerfile`, `.slopguard.toml.example` policy config, and `--sarif` export.

---

## CLI Commands

| Command | Purpose |
| :--- | :--- |
| `slopguard check [PATH]` | Scan manifests and source imports (`--no-ast`, `--fail-on`, `--sarif`, `--json`, `--verbose`) |
| `slopguard verify "<CMD>"` | Verify pasted `pip`/`npm` install commands or package names before running them |
| `slopguard diff [--staged]` | Check newly added dependencies in git diffs |
| `slopguard install <pip\|uv\|npm> <PKGS...>` | Verify packages first, then run package manager only if allowed |
| `slopguard ui` | Start FastAPI + React Security Console on `http://127.0.0.1:8765` |
| `slopguard mcp` | Start stdio MCP server for Claude Code, Cursor, Codex, and Antigravity |

---

## Security Guarantees

- **Zero Arbitrary Code Execution:** Target packages are never installed or executed during analysis. `setup.py` inspection is strictly size-capped (`2 MB` sdist / `256 KB` file) and parsed via `ast.parse()`.
- **No Secret Leakage:** Only public package names are queried against `pypi.org`, `registry.npmjs.org`, and `api.npmjs.org`.

See [SECURITY.md](SECURITY.md) and [docs/SlopGuard_Technical_Brief.pdf](docs/SlopGuard_Technical_Brief.pdf) for full architectural details.

---

## License

MIT © [Aditya Soni](https://github.com/mradityasonicse)
