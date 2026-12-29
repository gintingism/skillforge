<div align="center">

<img src="docs/assets/logo.svg" alt="SkillForge Logo" width="128" height="128" />

# SkillForge

Offline security auditor, token profiler, and lockfile tool for portable AI agent skills (`SKILL.md`) and MCP configs (`mcp.json`).

[![PyPI version](https://img.shields.io/pypi/v/agent-skillforge.svg?color=blue&style=flat-square)](https://pypi.org/project/agent-skillforge/)
[![Python versions](https://img.shields.io/pypi/pyversions/agent-skillforge.svg?style=flat-square)](https://pypi.org/project/agent-skillforge/)
[![CI](https://img.shields.io/github/actions/workflow/status/gintingism/skillforge/ci.yml?style=flat-square)](https://github.com/gintingism/skillforge/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![HOL Guard](https://img.shields.io/endpoint?url=https%3A%2F%2Fhol.org%2Fapi%2Fregistry%2Fbadges%2Fplugin%3Fslug%3Dgintingism%252Fskillforge%26metric%3Drelease)](https://hol.org/registry/plugins/gintingism%2Fskillforge)

</div>

Most teams find skills through [vercel-labs/skills](https://github.com/vercel-labs/skills) (`skills.sh`) or copy folders from GitHub. SkillForge runs offline in CI or on your laptop to check those skills and MCP configs before an agent loads them, measure how many tokens they burn per turn, and pin their hashes in a lockfile.

No API keys or cloud accounts are required.

## Quickstart

Start with three commands using `uvx` (or install permanently with `pip install agent-skillforge`):

```bash
# 1. Audit SKILL.md files and bundled scripts offline
uvx agent-skillforge audit ./skills

# 2. Audit mcp.json for secrets, unpinned packages, poisoning, and OAuth misconfigs
uvx agent-skillforge audit-mcp ./mcp.json

# 3. Measure startup pointer tokens vs on-demand body tokens
uvx agent-skillforge budget
```

### Using SkillForge alongside `npx skills`

If you already install skills with `vercel-labs/skills`, keep using it for discovery and run SkillForge as the security and lockfile gate:

```bash
# Install from skills.sh as usual
npx skills add vercel-labs/agent-skills

# Audit what landed in .agents/skills/ and migrate skills-lock.json to SHA-256 pins
skillforge audit .agents/skills
skillforge migrate-lock skills-lock.json
skillforge verify
```

## Public repo audit snapshot

Measured on 2026-12-29 against fresh shallow clones (`git clone --depth 1`) with default rules and no custom policy:

| Repository | `SKILL.md` found | Loaded | Passed | Flagged | Blocking findings |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `anthropics/skills` | 20 | 19 | 14 | 5 | 3 `SEC-008` (`soffice.py`), 1 `SEC-008` (`with_server.py`), 1 `SEC-017` (`init-artifact.sh`) |
| `vercel-labs/agent-skills` | 9 | 9 | 7 | 2 | 3 `SEC-017` (unpinned `npm install -g vercel`) |
| SkillForge `builtin_skills` + `.agents/skills` | 40 | 40 | 40 | 0 | None |

One `SKILL.md` in `anthropics/skills` (`claude-api`) was skipped at load time because its description exceeds the 1,024-character limit in the `agentskills.io` spec.

The blocking findings in the two public repos break down honestly: zero prompt-injection, unicode, or hardcoded-secret false positives triggered after fixing leading UTF-8 BOM handling in `SEC-001`. `with_server.py` uses `subprocess.Popen(..., shell=True)` and four entries run unpinned `npm install -g`. The three `SEC-008` flags on `soffice.py` are conservative warnings because the script calls `os.environ.copy()` in the same file that imports `socket` for an `AF_UNIX` probe; SkillForge keeps that rule strict rather than guessing intent.

To reproduce this check:

```bash
git clone --depth 1 https://github.com/vercel-labs/agent-skills.git /tmp/vercel-skills
git clone --depth 1 https://github.com/anthropics/skills.git /tmp/anthropic-skills
skillforge audit /tmp/vercel-skills/skills
skillforge audit /tmp/anthropic-skills/skills
```

## GitHub Actions CI

Drop this workflow into a repository to audit skills, MCP configs, context rules, and upload SARIF results to GitHub Code Scanning:

```yaml
name: Audit Agent Skills
on: [pull_request, push]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: gintingism/skillforge@v0.12.1
        with:
          path: '.'
          policy: '.skillforge-policy.yaml'
          audit-mcp: 'mcp.json'
          sync-rules-check: 'true'
          lint-context: 'true'
          sarif: 'skillforge-findings.sarif'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'skillforge-findings.sarif'
```

## Supported assistants

SkillForge reads and writes skill folders for Google Antigravity (`.gemini/config/skills/`), Gemini CLI (`.gemini/skills/`), Claude Code (`.claude/skills/`), Cursor (`.cursor/skills/`), Windsurf (`.windsurf/skills/`), Cline (`.cline/skills/`), Roo Code (`.roo/skills/`), OpenCode (`.opencode/skills/`), Codex CLI (`.codex/skills/`), universal `.agents/skills/` (`npx skills`), `AGENTS.md`, and GitHub Copilot (`.github/copilot-instructions.md`).

## Advanced workflows

Beyond the three core commands, SkillForge also ships:

- **Lockfile installs and sync:** `skillforge add owner/repo:skill@ref --dry-run`, `sync`, `verify`, `diff`, `check`, and `update`.
- **Context linting and optimization:** `lint-context` (scans `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `llms.txt`, and `llms-full.txt`), `sync-rules --check`, `optimize`, and `budget --mcp --live`.
- **Runtime MCP firewall:** `firewall-mcp` proxies stdio or Streamable-HTTP MCP servers with `FW-001`–`FW-011` checks (JWT verification, rate limits, cross-call exfiltration blocking) and SHA-256 hash-chained audit logs (`--verify-log`).
- **Sandboxed script execution:** `run-sandboxed --backend auto|local|bwrap|docker|opensandbox`. Note that `local` fallback only monkey-patches Python calls; use `bwrap`, `docker`, or `opensandbox` for OS isolation.
- **Organization governance and supply chain:** `org-registry` (`init`, `validate`, `sign`, `sync`, `quarantine-untrusted`), `scan-all --org-registry`, `keygen`, `sign`, `verify-signature`, `provenance`, `sbom`, and `audit-a2a`.
- **Servers and editor tooling:** `serve-mcp` (native MCP server with SEP-2640 skill endpoints), `lsp` (VS Code, Cursor, Neovim, and JetBrains LSP4IJ), and `tui`.

Full flags and examples live in [`docs/cli.md`](docs/cli.md).

## Scope and limitations

Static analysis catches deterministic patterns: shell pipelines, hidden unicode, credential path reads, hardcoded tokens, unpinned or typosquatted installs, remote instruction fetches, Python AST taint flows, MCP config mistakes, and oversized instruction files. It cannot reliably detect subtle natural-language manipulation that avoids executable code or known directives. Pair static audits with OS sandboxing and human review for sensitive changes.

## Documentation

- [Docs site](https://gintingism.github.io/skillforge/)
- [`docs/cli.md`](docs/cli.md) — command reference
- [`docs/security.md`](docs/security.md) — rule reference (`SEC-001`–`023`, `MCP-001`–`014`, `FW-001`–`011`, `CTX-001`–`005`, `SHADOW-001`–`002`)
- [`docs/mcp.md`](docs/mcp.md) — MCP server setup
- [`docs/skills.md`](docs/skills.md) — 37 built-in skills
- [`docs/architecture.md`](docs/architecture.md) — module boundaries
- [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), [`LICENSE`](LICENSE) (MIT)
