# SkillForge IDE Extension (VS Code / Cursor / Open VSX)

Thin Language Server Protocol (LSP) client wrapping `skillforge lsp` over stdio.

## Features

- Live diagnostics on `SKILL.md` files (security score, prompt injection, AAIF 6-field frontmatter checks).
- Inline CodeLens showing the current security score plus Pointer and Body token counts.
- Quick-Fix CodeAction to normalize non-portable frontmatter into the 6-field AAIF standard.
- Hover documentation and frontmatter key autocompletion.
- Commands: `SkillForge: Audit Active SKILL.md` and `SkillForge: Normalize SKILL.md to AAIF 6-Field Standard`.

## Prerequisites

Install the SkillForge CLI in your active environment:

```bash
pip install agent-skillforge
```

If `skillforge` is not on your `PATH`, set `skillforge.executablePath` in VS Code or Cursor settings.

## Packaging Locally

```bash
cd editors/vscode
npm ci
npm run package
code --install-extension skillforge-vscode-0.11.0.vsix
```

GitHub releases package the extension and publish it when repository secrets `VSCE_PAT` and `OVSX_PAT` are configured. Without those secrets, the workflow uploads the VSIX artifact without publishing.

## JetBrains IDEs

Install the LSP4IJ plugin, then import the SkillForge template from [`../jetbrains/lsp4ij/skillforge/template.json`](../jetbrains/lsp4ij/skillforge/template.json). Install the SkillForge CLI in the environment used by the IDE:

```bash
pip install agent-skillforge
```

The template starts `skillforge lsp` for files named `SKILL.md`.
