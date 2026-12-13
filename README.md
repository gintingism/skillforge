<div align="center">

<img src="docs/assets/logo.svg" alt="SkillForge Logo" width="128" height="128" />

# SkillForge

Package manager, offline security auditor, MCP firewall, and token profiler for portable AI agent skills (`SKILL.md`).

[![PyPI version](https://img.shields.io/pypi/v/agent-skillforge.svg?color=blue&style=flat-square)](https://pypi.org/project/agent-skillforge/)
[![Python versions](https://img.shields.io/pypi/pyversions/agent-skillforge.svg?style=flat-square)](https://pypi.org/project/agent-skillforge/)
[![CI](https://img.shields.io/github/actions/workflow/status/gintingism/skillforge/ci.yml?style=flat-square)](https://github.com/gintingism/skillforge/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![HOL Guard](https://img.shields.io/endpoint?url=https%3A%2F%2Fhol.org%2Fapi%2Fregistry%2Fbadges%2Fplugin%3Fslug%3Dgintingism%252Fskillforge%26metric%3Drelease)](https://hol.org/registry/plugins/gintingism%2Fskillforge)

Supports Claude Code, Cursor, Google Antigravity, Gemini CLI, Codex CLI, OpenCode, Windsurf, GitHub Copilot, Cline, Roo Code, and JetBrains (LSP4IJ).

</div>

## Quickstart

Run directly with `uvx` or install with `pip`:

```bash
# Check workspace health, installed skills, and token overhead
uvx agent-skillforge doctor

# Audit a skill directory or repository offline
uvx agent-skillforge audit ./skills/my-skill

# Profile startup pointer tokens vs on-demand body tokens
uvx agent-skillforge budget

# Or install permanently
pip install agent-skillforge
```

## Why SkillForge exists

When teams adopt the open `SKILL.md` format (`agentskills.io`) and MCP servers across coding assistants, two recurring issues show up:

1. **Supply-chain risk:** Third-party skills combine prompt instructions with shell or Python scripts. Unreviewed packages can embed prompt injections, hidden zero-width or bidi unicode, unpinned or typosquatted dependencies, or credential exfiltration against `~/.ssh` and `~/.aws`.
2. **Startup token overhead:** Skill descriptions and MCP tool schemas load into context on every turn. Unmeasured skills and verbose MCP tool definitions burn thousands of tokens before the agent begins working.

## Core workflows

### Audit skills, MCP configs, and context files

```bash
# Audit skills (SEC-001..023, Python AST taint, optional sandbox, SARIF export)
skillforge audit ./skills --policy .skillforge-policy.yaml --sarif results.sarif
skillforge audit ./skills/my-skill --sandbox

# Audit mcp.json (MCP-001..014), pin tool schemas against rug-pulls, or probe live servers
skillforge audit-mcp ./mcp.json --pin-lock ./mcp-lock.json
skillforge audit-mcp ./mcp.json --verify-lock ./mcp-lock.json
skillforge audit-mcp ./mcp.json --live

# Sweep workspace and home IDE directories, flagging unapproved shadow skills/MCP servers
skillforge scan-all . --home --org-registry ./registry-policy.yaml

# Lint AGENTS.md, CLAUDE.md, GEMINI.md, llms.txt, and llms-full.txt (CTX-001..005)
skillforge lint-context
```

### Profile token load and optimize oversized skills

```bash
# Profile installed skills or the 37 built-in skills
skillforge budget
skillforge budget --builtin

# Profile MCP tool schema startup token overhead from mcp.json (or live servers)
skillforge budget --mcp ./mcp.json
skillforge budget --mcp ./mcp.json --live

# Split oversized SKILL.md bodies into references/ for progressive disclosure
skillforge optimize ./skills/bloated-skill --max-lines 400
```

### Install, pin, and verify skills across assistants

```bash
# Preview audit score, allowed-tools, bundled files, and token cost before installing
skillforge add anthropics/skills:pdf@v1.2.0 --dry-run

# Audit, install into detected assistant directories, and pin SHA-256 + Git commit in skillforge.lock
skillforge add anthropics/skills:pdf@v1.2.0

# Verify local files against skillforge.lock offline
skillforge verify
```

### Runtime MCP firewall and sandboxed script runner

```bash
# Wrap stdio servers in mcp.json or proxy a Streamable-HTTP MCP server
skillforge firewall-mcp --wrap-config ./mcp.json
skillforge firewall-mcp --http-upstream https://mcp.example.com/mcp --port 8787 \
  --rate-limit 60 --expected-audience https://mcp.example.com --jwt-public-key ./idp.pub.pem

# Execute bundled Python, shell, or Node scripts in an isolated jail (bwrap, docker, opensandbox, or local)
skillforge run-sandboxed ./skills/my-skill/scripts/helper.py --backend auto
```

### Organization registry governance and signing

```bash
# Initialize, sign, sync from a signed HTTPS mirror, and quarantine untrusted updates
skillforge org-registry init ./registry-policy.yaml --org acme --namespace com.acme
skillforge keygen --algorithm ed25519 --out ./registry-key.pem
skillforge org-registry sign ./registry-policy.yaml --key-file ./registry-key.pem
skillforge org-registry sync ./registry-policy.yaml \
  --url https://registry.example/policy.yaml \
  --signature-url https://registry.example/policy.yaml.sig \
  --key-file ./registry-key.pem.pub
skillforge org-registry quarantine-untrusted ./registry-policy.yaml \
  --candidate ./pr-policy.yaml --report-md ./quarantine.md --write
```

### Native MCP server and IDE language server (LSP)

```bash
# Expose search_skills, get_skill, validate_skill, audit_skill, audit_mcp_config, and SEP-2640 endpoints
skillforge serve-mcp --transport stdio

# Start LSP daemon for SKILL.md, AGENTS.md, CLAUDE.md, and llms.txt (VS Code, Cursor, Neovim, JetBrains LSP4IJ)
skillforge lsp
```

## GitHub Actions CI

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
      - uses: gintingism/skillforge@v0.11.0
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

| Assistant | Detected by | Installed location |
| :--- | :--- | :--- |
| Google Antigravity | `.gemini/` | `.gemini/config/skills/<name>/SKILL.md` |
| Gemini CLI | `.gemini/skills/`, `GEMINI.md` | `.gemini/skills/<name>/SKILL.md` |
| Claude Code & Desktop | `.claude/` | `.claude/skills/<name>/SKILL.md` |
| Cursor | `.cursor/` | `.cursor/skills/<name>/SKILL.md` |
| Windsurf | `.windsurf/`, `.windsurfrules` | `.windsurf/skills/<name>/SKILL.md` |
| Cline | `.cline/`, `.roomodes` | `.cline/skills/<name>/SKILL.md` |
| Roo Code | `.roo/`, `.roomodes` | `.roo/skills/<name>/SKILL.md` |
| OpenCode | `.opencode/`, `opencode.json` | `.opencode/skills/<name>/SKILL.md` |
| Codex CLI | `.codex/` | `.codex/skills/<name>/SKILL.md` |
| Universal Agents (`npx skills`) | `.agents/` | `.agents/skills/<name>/SKILL.md` |
| AGENTS.md Catalog | `AGENTS.md` | Appended to `AGENTS.md` |
| GitHub Copilot | `.github/` | `.github/copilot-instructions.md` |

## Static scanner scope and limitations

- **Covered offline:** Malicious shell pipelines, reverse shells, unauthorized credential path access (`~/.ssh`, `~/.aws`), persistent memory and git hook writes (`SEC-013`), compound exfiltration chains (`SEC-014`), encoded payloads (`SEC-015`, `SEC-021`), fork bombs (`SEC-016`), unpinned or typosquatted package installs (`SEC-017`, `SEC-023`), remote instruction indirection (`SEC-022`), Python AST taint flows (`SEC-008`), hidden unicode and link spoofing (`SEC-001`, `SEC-007`), MCP configuration and rug-pull rules (`MCP-001`–`MCP-014`), and context token bloat (`QUAL-001`–`QUAL-006`, `CTX-001`–`CTX-005`).
- **Requires human review and sandboxes:** Pure natural-language persuasion without executable code or known injection directives cannot be reliably caught by static rules alone. Pair static audits with OS sandboxing (`run-sandboxed`) and human approval for irreversible external actions.

## Documentation and development

- **Docs site:** [gintingism.github.io/skillforge](https://gintingism.github.io/skillforge/)
- **CLI reference:** [`docs/cli.md`](docs/cli.md)
- **Security rules & SARIF:** [`docs/security.md`](docs/security.md)
- **MCP integration:** [`docs/mcp.md`](docs/mcp.md)
- **Built-in skills catalog (37 skills):** [`docs/skills.md`](docs/skills.md)
- **Architecture:** [`docs/architecture.md`](docs/architecture.md)
- **Contributing & Security Policy:** [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md)
- **License:** MIT ([`LICENSE`](LICENSE))
