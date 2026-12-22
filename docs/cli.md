# CLI Reference

SkillForge provides a CLI powered by Typer. Run `skillforge --help` to see all commands.

## Commands

### `skillforge add <spec>`
Fetch, security-audit, and install a skill directly from a GitHub repository into your active project, recording its SHA-256 digest in `skillforge.lock`:
```bash
skillforge add anthropics/skills:pdf
skillforge add gintingism/skillforge:systematic-debugging
```
Options:
- `-p, --project PATH`: Target project root (defaults to `.`).
- `-g, --global`: Install into user-level assistant configs.
- `--dry-run`: Preview source, SHA-256 digest, security audit score, token budget, and target adapters without writing files.
- `--skip-audit`: Skip security auditing before installation.

### `skillforge sync`
Deterministically install and verify all skills pinned in `skillforge.lock` (verifying SHA-256 integrity and security audit rules before installing):
```bash
skillforge sync
skillforge sync --project ./my-repo
```

### `skillforge doctor`
Run a full health, security, and context budget diagnostic across installed skills:
```bash
skillforge doctor
skillforge doctor --global
skillforge doctor --json
```

### `skillforge diff <target_a> [target_b]`
Compare changes between a local skill and an upstream repo, or between two skill directories:
```bash
skillforge diff ./skills/my-skill
skillforge diff my-skill gintingism/skillforge:my-skill
```

### `skillforge budget`
Profile context window token usage across installed skills, built-in skills, or MCP server tool schemas (`--mcp`), separating startup overhead from on-demand bodies:
```bash
skillforge budget
skillforge budget --builtin
skillforge budget --mcp ./mcp.json
skillforge budget --mcp ./mcp.json --live
skillforge budget --json
```

### `skillforge audit <path>`
Scan a skill file or directory for prompt injections, zero-width unicode, dangerous shell commands, broken `references/` or `scripts/` pointers, and progressive disclosure token limits:
```bash
skillforge audit ./skills/my-skill
skillforge audit ./skills/my-skill --strict
skillforge audit ./skills/my-skill --sandbox
skillforge audit ./skills/my-skill --sarif findings.sarif
skillforge audit ./skills/my-skill --json
```

### `skillforge audit-mcp [path]`
Audit an MCP configuration file (`mcp.json` or `claude_desktop_config.json`) for hardcoded secrets, shell wrappers, unpinned packages, and overbroad directory grants:
```bash
skillforge audit-mcp ./mcp.json
skillforge audit-mcp ./mcp.json --strict
skillforge audit-mcp ./mcp.json --json
```

### `skillforge list`
List all installed skills across detected assistants:
```bash
skillforge list
skillforge list --global
```

### `skillforge remove <name>`
Remove an installed skill from all detected assistants and update `skillforge.lock`:
```bash
skillforge remove my-skill
```

### `skillforge create <name>`
Create a new skill file or modular directory structure:
```bash
skillforge create code-review -d "Review code carefully. Use when auditing PRs."
skillforge create full-tool -d "Complete tool. Use when automating workflows." --full
```

### `skillforge validate <path>`
Validate a `SKILL.md` file against schema standards:
```bash
skillforge validate ./skills/my-skill/SKILL.md
skillforge validate ./skills/my-skill/SKILL.md --json
```

### `skillforge pack <path>` / `skillforge unpack <archive>`
Package a skill directory into a zip file or safely unpack one:
```bash
skillforge pack ./skills/my-skill --output ./my-skill.zip
skillforge unpack ./my-skill.zip --output ./skills
```

### `skillforge search <query>`
Search for skills across local and built-in registries:
```bash
skillforge search debugging
```

### `skillforge install <name>`
Install a local or built-in skill into detected assistant targets:
```bash
skillforge install systematic-debugging
skillforge install systematic-debugging --global

# With custom security audit gate score
skillforge install custom-skill --min-score 85

# Bypass security gate (insecure)
skillforge install legacy-skill --insecure
```

### `skillforge search-remote [query]`
Search the remote community skills catalog:
```bash
skillforge search-remote "trifecta"
skillforge search-remote "" --tag security
```

### `skillforge index [repo_dir]`
Scan and index all skills from a repository into the local discovery cache:
```bash
skillforge index ./community-skills --url https://github.com/org/repo
```

### `skillforge lsp`
Start the Language Server Protocol (LSP) daemon over standard I/O:
```bash
skillforge lsp
```

### `skillforge keygen`
Generate a high-entropy 256-bit signing key for skill releases:
```bash
skillforge keygen --out skill.key
```

### `skillforge sign <path>`
Sign a skill directory or `skillforge.lock` with an HMAC-SHA256 manifest signature:
```bash
skillforge sign ./skills/my-skill --key-file skill.key --signer "release-bot"
skillforge sign ./skillforge.lock --key-file skill.key
```

### `skillforge verify-signature <path>`
Verify that all files in a skill or lockfile match their signed digests and cryptographic signature (offline Sigstore-format bundles require `--key-file` unless `--allow-embedded-key` is passed explicitly):
```bash
skillforge verify-signature ./skills/my-skill --key-file skill.key
skillforge verify-signature ./skillforge.lock --key-file skill.key
skillforge verify-signature ./skills/my-skill --sigstore-bundle ./skills/my-skill/SKILL.sigstore.json --key-file pub.pem
```

### `skillforge tui`
Launch the terminal user interface dashboard:
```bash
skillforge tui --static
skillforge tui --watch
```

### `skillforge firewall-mcp`
Run the inline MCP JSON-RPC security firewall (stdio or Streamable-HTTP), inspect a JSONL traffic capture, or verify a SHA-256 hash-chained audit log (`--verify-log`). Supports per-tool rate limiting, cross-call exfiltration chain blocking (`FW-011`), JWT audience and `exp`/`nbf` checks, and public-key signature verification (`EdDSA`, `RS256`, `ES256`):
```bash
skillforge firewall-mcp --audit-log ./mcp-audit.jsonl -- npx -y @modelcontextprotocol/server-postgres
skillforge firewall-mcp --verify-log ./mcp-audit.jsonl
skillforge firewall-mcp --http-upstream https://mcp.example.com --rate-limit 60 --expected-audience https://mcp.example.com --jwt-public-key ./pub.pem
skillforge firewall-mcp --check ./captured-traffic.jsonl --json
```

### `skillforge bench [path]`
Run offline lexical and bigram trigger heuristics (`weighted-bigram`, `lexical-stem`, `strict-overlap`) measuring Precision, Recall, F1, and False Positive Rate:
```bash
skillforge bench ./skills/my-skill
skillforge bench . --output ./benchmark_scorecard.json
```

### `skillforge scan-all`
Scan workspace skills, MCP configs, and agent instruction files in one pass, optionally flagging shadow skills (`SHADOW-001`) and shadow MCP servers (`SHADOW-002`) against an organization registry policy:
```bash
skillforge scan-all
skillforge scan-all --org-registry ./registry-policy.yaml --json
```

### `skillforge org-registry`
Manage curated organization allowlists, signed registry mirrors, and quarantine workflows:
```bash
skillforge org-registry sign ./registry-policy.yaml --key-file org.key
skillforge org-registry sync --url https://registry.example.com/policy.yaml --public-key org.pub
skillforge org-registry quarantine-untrusted ./registry-policy.yaml --json
```

### `skillforge lint-context`
Audit repository instruction and context files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `llms.txt`, `llms-full.txt`) for token bloat, broken references, and `CTX-005` prompt injection:
```bash
skillforge lint-context
skillforge lint-context --json
```

### `skillforge refactor-progressive <path>`
Split a large `SKILL.md` into progressive disclosure references while checking semantic preservation:
```bash
skillforge refactor-progressive ./skills/bloated-skill --target-tokens 500
```

### `skillforge run-sandboxed <script>`
Execute a bundled Python or shell script inside an isolated sandbox (`local`, `bwrap`, `docker`, or `opensandbox`):
```bash
skillforge run-sandboxed ./skills/my-skill/scripts/helper.py --timeout 5.0
```
