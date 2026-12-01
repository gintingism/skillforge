# JetBrains IDE support

SkillForge works in IntelliJ IDEA and PyCharm through the LSP4IJ plugin.

1. Install the SkillForge CLI in the environment available to the IDE:

   ```bash
   pip install agent-skillforge
   ```

2. Install [LSP4IJ](https://plugins.jetbrains.com/plugin/23257-lsp4ij).
3. Import `lsp4ij/skillforge/template.json` as a user-defined language server template.
4. Open a `SKILL.md` file. LSP4IJ starts `skillforge lsp` and provides SkillForge diagnostics and language features.

If the IDE cannot find `skillforge`, add its installation directory to the IDE's `PATH` before starting it.
