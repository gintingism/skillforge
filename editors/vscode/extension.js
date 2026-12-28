"use strict";

const vscode = require("vscode");
const { LanguageClient, TransportKind } = require("vscode-languageclient/node");

let client;

function getExecutable() {
  const cfg = vscode.workspace.getConfiguration("skillforge");
  return cfg.get("executablePath") || "skillforge";
}

function activate(context) {
  const command = getExecutable();
  const serverOptions = {
    command,
    args: ["lsp"],
    transport: TransportKind.stdio,
  };

  const clientOptions = {
    documentSelector: [
      { scheme: "file", language: "markdown", pattern: "**/SKILL.md" },
      { scheme: "file", language: "markdown", pattern: "**/.agents/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.claude/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.cursor/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.gemini/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.windsurf/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.opencode/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.codex/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.roo/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/.cline/skills/**/*.md" },
      { scheme: "file", language: "markdown", pattern: "**/AGENTS.md" },
      { scheme: "file", language: "markdown", pattern: "**/CLAUDE.md" },
      { scheme: "file", language: "markdown", pattern: "**/GEMINI.md" },
      { scheme: "file", language: "plaintext", pattern: "**/llms.txt" },
      { scheme: "file", language: "plaintext", pattern: "**/llms-full.txt" },
    ],
  };

  client = new LanguageClient(
    "skillforgeLsp",
    "SkillForge Language Server",
    serverOptions,
    clientOptions
  );

  function runSkillforgeTask(name, args) {
    const exec = new vscode.ProcessExecution(getExecutable(), args);
    const task = new vscode.Task(
      { type: "skillforge", command: args[0] },
      vscode.TaskScope.Workspace,
      name,
      "SkillForge",
      exec
    );
    return vscode.tasks.executeTask(task);
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("skillforge.audit", (uri) => {
      const target = uri ? vscode.Uri.parse(String(uri)).fsPath : vscode.window.activeTextEditor?.document.uri.fsPath;
      if (!target) return;
      runSkillforgeTask("Audit SKILL.md", ["audit", target]);
    }),
    vscode.commands.registerCommand("skillforge.normalize", () => {
      const target = vscode.window.activeTextEditor?.document.uri.fsPath;
      if (!target || !/SKILL\.md$/i.test(target)) {
        vscode.window.showWarningMessage("SkillForge Normalize only applies to SKILL.md files.");
        return;
      }
      runSkillforgeTask("Normalize SKILL.md", ["normalize", target, "--write"]);
    })
  );

  client.start();
}

function deactivate() {
  if (!client) return undefined;
  return client.stop();
}

module.exports = { activate, deactivate };
